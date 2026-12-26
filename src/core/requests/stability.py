#!/usr/bin/env python
# encoding: UTF-8

"""
This file is part of Commix Project (https://commixproject.com).
Copyright (c) 2014-2026 Anastasios Stasinopoulos (@ancst).

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

For more see the file 'readme/COPYING' for copying permission.
"""

import re
import time
import errno
import socket
import calendar
import email.utils
import threading
import contextlib
from src.utils import settings

"""
Connection-level resilience: retry transient failures instead of aborting,
and detect retries that inflate timing measurements.
"""

"""
Whether a failure is one to reach the other end at all - refused, no route to it, a name that does not
resolve. Told by the type of the error, since its text differs by system and by the proxy it is wrapped in.
"""
def could_not_connect(err):
  inner = err
  while isinstance(inner, BaseException):
    if isinstance(inner, (ConnectionRefusedError, socket.gaierror)):
      return True
    if isinstance(inner, OSError) and inner.errno in (errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH):
      return True
    # What the error itself was given: an HTTP status is an answer, and asking one without a body raises on older Pythons.
    inner = vars(inner).get("socket_err") or vars(inner).get("reason")
  return bool(re.search(r"(connection\s*refused|no\s*route|unreachable|tunnel)", str(err), re.IGNORECASE))

"""
Reset the connection-error budget after a clean success.
"""
def reset_connection_error_budget():
  settings.CONNECTION_ERROR_RETRIES = 0

"""
True and warns if the connection-error budget allows another attempt; False once exhausted.
"""
def should_retry_connection_error(err):
  if settings.CONNECTION_ERROR_RETRIES < settings.MAX_CONNECTION_ERROR_RETRIES:
    settings.CONNECTION_ERROR_RETRIES = settings.CONNECTION_ERROR_RETRIES + 1
    warn_msg = "Connection dropped (" + str(getattr(err, "reason", err)) + "), reconnecting (" + str(settings.CONNECTION_ERROR_RETRIES) + "/" + str(settings.MAX_CONNECTION_ERROR_RETRIES) + ")."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.VISIBLE_CONNECTION_ERRORS += 1
    return True
  return False

"""
True once the connection-error budget is used up.
"""
def connection_error_budget_exhausted():
  return settings.CONNECTION_ERROR_RETRIES >= settings.MAX_CONNECTION_ERROR_RETRIES

"""
Retry delay in seconds; 0 during timing attacks to avoid inflating exec_time.
"""
"""
Seconds to wait, read from a 'Retry-After' header given either as a number of them or as a date.
None where the target sent no such header, or sent one that cannot be read.
"""
def retry_after_seconds(err):
  try:
    value = (err.headers.get("Retry-After") or "").strip()
  except Exception:
    return None
  if not value:
    return None
  if value.isdigit():
    return float(value)
  try:
    parsed = email.utils.parsedate(value)
    return max(0.0, calendar.timegm(parsed) - time.time()) if parsed else None
  except Exception:
    return None

"""
Whether the target is asking to be paced: a '429', or a '503' that names its own wait.
"""
def rate_limited(err):
  code = str(getattr(err, "code", None))
  return code == settings.TOO_MANY_REQUESTS or (code == settings.SERVICE_UNAVAILABLE and retry_after_seconds(err) is not None)

"""
Pace the run and wait before the request is put again: the wait the target named, capped, or a short one
where it named none.
"""
def wait_rate_limit(err):
  adapt_delay(blocked=True)
  requested = retry_after_seconds(err)
  waited = min(requested if requested is not None else settings.RATE_LIMIT_DEFAULT_DELAY, settings.RATE_LIMIT_MAX_DELAY)
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Waiting " + str(round(waited, 1)) + " second" + "s"[waited == 1:] + " before the request is put again."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  time.sleep(waited)

"""
Back off when the target answers as if it has had enough of us, and creep back once it stops.
A time-related technique measures the very delay this changes, so it is left alone while one runs.
"""
def adapt_delay(blocked):
  if settings.TIME_RELATED_ATTACK:
    # Left alone only while one runs, so its baseline and its measurements stay comparable.
    return

  if blocked:
    settings.ADAPTIVE_DELAY_STREAK = 0
    if settings.ADAPTIVE_DELAY < settings.MAX_ADAPTIVE_DELAY:
      settings.ADAPTIVE_DELAY = min(settings.MAX_ADAPTIVE_DELAY, (settings.ADAPTIVE_DELAY * 2) or 1)
      warn_msg = "The target is answering as if it is rate-limiting, so waiting "
      warn_msg += str(settings.ADAPTIVE_DELAY) + " second" + "s"[settings.ADAPTIVE_DELAY == 1:] + " between requests."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  elif settings.ADAPTIVE_DELAY:
    settings.ADAPTIVE_DELAY_STREAK += 1
    if settings.ADAPTIVE_DELAY_STREAK >= settings.ADAPTIVE_DELAY_RECOVERY:
      settings.ADAPTIVE_DELAY_STREAK = 0
      settings.ADAPTIVE_DELAY -= 1

# How long to wait before trying again, which a timed payload cannot afford at all.
def retry_delay_seconds():
  return 0 if settings.TIME_RELATED_ATTACK else settings.DELAY_RETRY

"""
Requests this thread has sent.

Counted per thread rather than off the run-wide total: several workers share that total, so a
thread asking whether its own request was retried would be answered with everyone else's traffic -
under '--threads' always "yes", and every measurement taken the maximum number of times.
"""
_thread_state = threading.local()

"""
Time this thread spent on what the run does around a request rather than to the target: the pacing it
keeps between requests, and the side requests it makes first (an anti-CSRF token, a keep-alive visit).

A request's own time is what a delay is read from, so it has to be told apart from these - and from
the very same sleep on every request, which would otherwise make every undelayed probe look like the
payload had asked for it. Kept per thread, as the tally above is, and counted at the outermost span
only: a side request paced in its turn is one stretch of time, not two.
"""
@contextlib.contextmanager
def excluded_span():
  depth = getattr(_thread_state, "excluded_depth", 0)
  _thread_state.excluded_depth = depth + 1
  began = time.time()
  try:
    yield
  finally:
    _thread_state.excluded_depth = depth
    if depth == 0:
      _thread_state.excluded = getattr(_thread_state, "excluded", 0.0) + (time.time() - began)

# Everything excluded_span() has counted on this thread so far.
def excluded_seconds():
  return getattr(_thread_state, "excluded", 0.0)

# How long a request took on its own: the stretch between two readings of the clock, less what was spent around it.
def own_time(start, excluded_before):
  return max(0.0, (time.time() - start) - (excluded_seconds() - excluded_before))

# Count one request against this thread's own tally.
def note_request_sent():
  # A request the run makes around the measured one - the page a second-order result shows up on,
  # the visit that keeps a session alive, the fetch of an anti-CSRF token - is part of that
  # measurement rather than a second attempt at it. Counting one would read as a retry, and every
  # timing taken with those options in play would be thrown away as untrustworthy. Asked of this
  # thread alone, for the same reason the tally above is kept per thread.
  if settings.in_side_request():
    return
  # The one send that answers a Digest challenge completes the request it interrupted; a send after it is a retry and is counted.
  if getattr(_thread_state, "challenge_answer", False):
    _thread_state.challenge_answer = False
    return
  _thread_state.sent = getattr(_thread_state, "sent", 0) + 1

# Expect, or stop expecting, the send that answers a Digest challenge on this thread.
def expect_challenge_answer(expected):
  _thread_state.challenge_answer = expected

# How many requests this thread has sent.
def requests_sent():
  return getattr(_thread_state, "sent", 0)

"""
True if a transport-level retry happened mid-measurement, making exec_time untrustworthy.
"""
def request_was_retried(requests_before):
  return requests_sent() - requests_before > 1

"""
True when the last request reached the target and was answered - with an error status, but answered, so its elapsed time is as good a measurement as a 200's.
"""
def answered_with_http_error():
  return last_http_error() is not None

# The error status this thread's last request came back with, kept per thread so that another thread's request cannot clear or replace it.
def set_last_http_error(error):
  _thread_state.last_http_error = error

# What set_last_http_error() was last given on this thread.
def last_http_error():
  return getattr(_thread_state, "last_http_error", None)

"""
A request this thread gave up on without an answer of any kind - '--ignore-timeouts' on a target
that never responded within the (possibly delay-widened) connection timeout. That is a request the
target was never read to have answered, not one it answered slowly: the wall-clock time such a
request took is the timeout's own length, not the target's, and reading it as a delay would credit
the target with having run a command it was never shown to have run at all.
"""
def note_gave_up_on_timeout():
  _thread_state.gave_up_on_timeout = True

# Whether this thread's last request ended that way. Cleared once per request by apply_request_policy().
def gave_up_on_timeout():
  return getattr(_thread_state, "gave_up_on_timeout", False)

def clear_gave_up_on_timeout():
  _thread_state.gave_up_on_timeout = False

"""
The attempts made at the request this thread is sending: '--retries' is how many times one is sent
again, counted for that request alone rather than against every request the run has made so far.
"""
def begin_request():
  _thread_state.attempts = 0
  _thread_state.given_up = False
  _thread_state.transport_error = None

def note_attempt():
  _thread_state.attempts = getattr(_thread_state, "attempts", 0) + 1

def attempts_made():
  return getattr(_thread_state, "attempts", 0)

# Whether each request is sent once only: a target among many, in a run not given its own '--retries'.
def single_attempt_target():
  return bool(settings.MULTI_TARGETS and not settings.USER_APPLIED_RETRIES)

# How many times a request is sent again: none for a target among many that was not given its own '--retries'.
def request_retries():
  from src.core.parse import cmdline as menu
  if single_attempt_target():
    return 0
  return max(int(menu.options.retries or 0), 0)

def retries_left():
  return attempts_made() <= request_retries()

# Given up on without an answer, so it is not sent again.
def give_up_request():
  _thread_state.given_up = True

# Set while a payload that needs no answer (an out-of-band one) is sent: its lateness is expected, not a target gone quiet.
def note_answer_not_needed(state):
  _thread_state.answer_not_needed = state

def answer_not_needed():
  return getattr(_thread_state, "answer_not_needed", False)

# The target answered (a response, or an error status it sent back): the run of lateness starts again.
def note_answered():
  with settings.REQUESTS_LOCK:
    settings.CONSECUTIVE_TIMEOUTS = 0

def request_given_up():
  return getattr(_thread_state, "given_up", False)

# What actually went wrong on the wire, kept where the handler that met it reports nothing more than a missing answer.
def note_transport_error(err):
  _thread_state.transport_error = err

def take_transport_error():
  err = getattr(_thread_state, "transport_error", None)
  _thread_state.transport_error = None
  return err

"""
True while the request loop should keep retrying: not succeeded, not unauthorized, not given up, and
this request still has an attempt left.
"""
def should_keep_retrying(succeeded, unauthorized):
  return not succeeded and not unauthorized and not request_given_up() and retries_left()

"""
Grow the retry budget after progress.
"""
def expand_retry_budget():
  settings.MAX_RETRIES = settings.TOTAL_OF_REQUESTS * 2

"""
Stop growing the retry budget once retries won't help.
"""
def freeze_retry_budget():
  settings.MAX_RETRIES = settings.TOTAL_OF_REQUESTS

"""
Cut retries to one for clearly fatal errors.
"""
def disable_retries():
  settings.MAX_RETRIES = 1
  give_up_request()

"""
True once a single-target scan has exhausted retries and the connection-error budget.
"""
def should_abandon_target():
  # At or past it: the counter is raised from several places, so it can step over the budget
  # between two checks and an equality would never hold.
  return settings.TOTAL_OF_REQUESTS >= settings.MAX_RETRIES and not settings.MULTI_TARGETS and connection_error_budget_exhausted()

"""
Mark the target URL unreachable.
"""
def mark_url_invalid():
  settings.VALID_URL = False

"""
Mark the target URL reachable.
"""
def mark_url_valid():
  settings.VALID_URL = True
  # An answered request is the evidence that the backing off can start being given back.
  adapt_delay(blocked=False)

# eof
