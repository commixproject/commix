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

import threading

from src.core.parse import cmdline as menu
from src.core.requests import requests
from src.core.requests import stability
from src.utils import settings
from src.core.controller import checks

# Compression is one flag for the whole run, so requests that need it off take turns holding it: the first saves it, the last puts it back.
_COMPRESSION_LOCK = threading.Lock()
_COMPRESSION_HOLDERS = 0
_COMPRESSION_SAVED = None

def _compression_off():
  global _COMPRESSION_HOLDERS, _COMPRESSION_SAVED
  with _COMPRESSION_LOCK:
    if _COMPRESSION_HOLDERS == 0:
      _COMPRESSION_SAVED = settings.PAGE_COMPRESSION
      settings.PAGE_COMPRESSION = False
    _COMPRESSION_HOLDERS += 1

def _compression_restore():
  global _COMPRESSION_HOLDERS
  with _COMPRESSION_LOCK:
    _COMPRESSION_HOLDERS -= 1
    if _COMPRESSION_HOLDERS == 0:
      settings.PAGE_COMPRESSION = _COMPRESSION_SAVED

"""
Send one question and read the answer off the page the target renders.

None where the answer cannot be read at all - a request that never arrived, or an oracle the run was
never given - which is not the same as a no and must not be bisected on.
"""
"""
Under '--code' an answer that came as an error status is the target's answer, read by its status like
any other - the way the code is read whatever the page. Without it the request is one that went
unanswered, as before. The status of this request, never of an earlier one.
"""
def _answered_with_error():
  if not menu.options.code:
    return None
  return getattr(stability.last_http_error(), "code", None)

def ask(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter):
  return answer(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)[0]

"""
The same question, with the name of the parameter the payload turned out to land in.

Worked out by the request rather than guessed at here, which is what lets a finding be reported
against the parameter it was actually found on.
"""
def answer(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter):
  """
  '--null-connection': the length off the 'Content-Length' header is read back without the body -
  worth it only once the page itself is large enough that a fresh connection per request costs
  less than the transfer it avoids (settled once, in 'calibrate_boolean_oracle'). 'Content-Length'
  has to name the same (uncompressed) size the calibration lengths were measured on, so compression
  is turned off for this one request - asked for it, a compressed response would carry the size on
  the wire instead, which is not what the two reference lengths were measured against.
  """
  use_null_connection = menu.options.null_connection and settings.NULL_CONNECTION_WORTHWHILE
  if use_null_connection:
    _compression_off()
  stability.set_last_http_error(None)
  try:
    response, vuln_parameter, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
  finally:
    if use_null_connection:
      _compression_restore()
  if response is False or response is None:
    code = _answered_with_error()
    return (None if code is None else checks.boolean_oracle("", code)), vuln_parameter
  if use_null_connection:
    try:
      length = int(response.info().get(settings.CONTENT_LENGTH))
      code = response.getcode()
    except (TypeError, ValueError):
      length = None
    else:
      response.close()
      return checks.boolean_oracle(None, code, page_length=length, headers=response.info()), vuln_parameter
  try:
    page = checks.remove_reflected_values(checks.decode_page_body(response.read(), response), payload)
    code = response.getcode()
    answered_headers = response.info()
  except Exception:
    return None, vuln_parameter
  return checks.boolean_oracle(page, code, headers=answered_headers), vuln_parameter

"""
The page a question came back with, for learning what a yes and a no look like on this target.

The payload comes back as it was actually sent, which is not always as it was passed in: the
parameter's own value is folded into it on the way out, and a finding reported without that fold
reads as a payload that replaces the value instead of following it.
"""
def page_of(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter):
  stability.set_last_http_error(None)
  response, vuln_parameter, sent_payload, prefix, suffix = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
  if response is False or response is None:
    # The status goes back either way, for calibration to say what told the two answers apart; the
    # answer is read by it only under '--code'.
    code = getattr(stability.last_http_error(), "code", None)
    return ("" if _answered_with_error() is not None else None), code, vuln_parameter, prefix, suffix, sent_payload, None
  try:
    # The payload's own text is taken back out of the answer: a page that echoes what it was given
    # differs between two questions because of the questions, not because of what ran.
    page = checks.remove_reflected_values(checks.decode_page_body(response.read(), response), payload)
    return page, response.getcode(), vuln_parameter, prefix, suffix, sent_payload, response.info()
  except Exception:
    return None, None, vuln_parameter, prefix, suffix, sent_payload, None

"""
Run a command and hand back what it printed, read a byte at a time off the page.

The same shape the out-of-band injector answers to, so that everything built on top - the enumeration
checks, the file access, '--os-cmd' and the shell - reaches this technique the way it reaches that one.
"""
def injection(separator, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter):
  from src.core.techniques.boolean_based import bb_handler as handler
  # Read against this finding's own calibration, whatever has calibrated since.
  checks.restore_oracle((url, vuln_parameter, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, separator))
  channel = handler.Channel(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
  # A pipe written with backticks is asked for one known character first, once per finding, and given up on only when that does not come back.
  if checks.blind_retrieval_unavailable(separator):
    key = (url, vuln_parameter, separator)
    if key not in settings.PIPE_RETRIEVAL_PROBED:
      settings.PIPE_RETRIEVAL_PROBED[key] = handler.reads_back(channel)
    if not settings.PIPE_RETRIEVAL_PROBED[key]:
      checks.output_unavailable_notice(vuln_parameter)
      return ""
  return handler.retrieve(channel, cmd)

# eof
