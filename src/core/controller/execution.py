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

from src.core.parse import cmdline as menu
from src.utils import settings
from src.utils import session_handler
from src.core.requests import requests
from src.core.controller import checks

"""
Select the injector module for the given technique.
"""
def select_injector(technique):
  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED:
    from src.core.techniques.results_based import rb_injector as injector
  elif technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    from src.core.eval import eb_injector as injector
  elif technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    from src.core.techniques.time_based import tb_injector as injector
  elif technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
    from src.core.techniques.file_based import fb_injector as injector
  elif technique == settings.INJECTION_TECHNIQUE.BOOLEAN_BASED:
    from src.core.techniques.boolean_based import bb_injector as injector
  elif technique == settings.INJECTION_TECHNIQUE.OOB:
    from src.core.techniques.oob import oob_injector as injector
  else:
    from src.core.techniques.tempfile_based import tfb_injector as injector
  return injector

"""
Select the payloads module for the given time-related technique.
"""
def select_payloads_module(technique):
  if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    payloads = checks.time_based_payloads()
  else:
    payloads = checks.tempfile_based_payloads()
  return payloads

"""
Build the Windows-specific command variant for time-related techniques, returning (cmd, previous_cmd).
"""
def windows_transform_cmd(cmd, technique, interpreter):
  previous_cmd = cmd
  if interpreter:
    if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
      cmd = settings.WIN_PYTHON_INTERPRETER + " -c \"import os; print(len(os.popen('cmd /c " + cmd + "').read().strip()))\""
    else:
      cmd = checks.quoted_cmd(cmd)
  # The time-based length is the size of the file the output is written to, so the command is
  # handed over as it is.
  # The tempfile-based payloads wrap the command themselves, in the one PowerShell they already
  # start - wrapping it here as well would cost a second process per probe, and the timing
  # measurement pays for every one of them.
  return cmd, previous_cmd

"""
Build a cache-less execute_cmd(cmd) -> output callback around the injector model, for callers (e.g. file writes) where re-running the command every time is required, not an optimization to skip.
"""
def make_simple_execute_cmd(injector, separator, maxlen, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique, OUTPUT_TEXTFILE, postprocess_time=lambda shell: shell, catch_time_error=False, results_based_injector=False):
  """
  'results_based_injector' is for a caller that has swapped in the classic injector under a
  time-related technique - the Windows file write does. How the command is sent is the injector's
  to say, and calling a results-based one with the time-related argument list raises TypeError.
  """
  def execute_cmd(cmd):
    if technique in (settings.INJECTION_TECHNIQUE.OOB, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED):
      return injector.injection(separator, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
    # Tried first here too - every caller built on this (hostname, '--os-cmd', file read/write,
    # '--all') otherwise reached straight past the interactive shell's own oracle-first check and
    # into the delay-based reading beneath it.
    if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and not results_based_injector:
      from src.core.techniques.tempfile_based import tfb_handler as oracle_handler
      oracle_shell = oracle_handler.oracle_extract(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, TAG, cmd)
      if oracle_shell is not None:
        return postprocess_time(oracle_shell)
    if settings.TIME_RELATED_ATTACK and not results_based_injector:
      try:
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
          check_exec_time, shell = injector.injection(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique)
        else:
          check_exec_time, shell = injector.injection(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique)
      except TypeError:
        if not catch_time_error:
          raise
        shell = ""
      return postprocess_time(shell)
    else:
      def send(command=None):
        command = cmd if command is None else command
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED and not results_based_injector:
          response = injector.injection(separator, TAG, command, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
        else:
          response = injector.injection(separator, TAG, command, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique)
          if settings.URL_RELOAD:
            response = requests.url_reload(url, timesec)
        return injector.injection_results(response, TAG, command, technique, url, OUTPUT_TEXTFILE, timesec)
      return read_command_output(send, technique, cmd)
  return execute_cmd

"""
What a results-based answer says, as text - or None where the markers never came back at all.

Only that technique reads its answer from between markers, and only it can tell an output that
was empty from a payload that was never answered: the markers come back around nothing in the
first case and not at all in the second. Every other answer is text already.
"""
def _answer_text(found, technique):
  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED and isinstance(found, list) and not found:
    return None
  # The same output shown at several places on a page is the one output, not each copy in turn.
  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED and isinstance(found, list) and len(found) > 1 and len(set(found)) == 1:
    found = found[:1]
  return "".join(str(part) for part in found) if found else ""

"""
Read one command's output through the confirmed injection point, the command run once.

How the output is read is settled before the first command the user asked for, not after it: told
over an output already read, the only way to read it again is to run the command again. The one
request sent twice is a more complex payload that was not answered at all - no markers came back,
so it never ran, and sending the plain one instead runs the command for the first time, not the
second. The rest of the target is then kept to the plain reading, and the user is told why.
"""
def read_command_output(send, technique, cmd):
  def check(command):
    applied = settings.USER_APPLIED_CMD
    try:
      return _answer_text(send(command), technique) or ""
    finally:
      settings.USER_APPLIED_CMD = applied
  checks.decide_exact_output(technique, check)
  shell = _answer_text(send(cmd), technique)
  if shell is None and settings.RESULTS_BASED_EXACT_OUTPUT:
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    warn_msg = "The more complex payload went unanswered, so command output is read the plain way."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    shell = _answer_text(send(cmd), technique)
  # The plain reading as it was before pathname expansion was turned off in it, where that is what went unanswered.
  if shell is None and settings.RESULTS_BASED_NOGLOB and technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED and settings.TARGET_OS != settings.OS.WINDOWS:
    settings.RESULTS_BASED_NOGLOB = False
    warn_msg = "The payload that turns pathname expansion off went unanswered, so command output is read without it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    shell = _answer_text(send(cmd), technique)
  # The output file is as it was, so nothing ran: a filter may refuse the brackets, and the last part's output is still an answer.
  if not shell and technique == settings.INJECTION_TECHNIQUE.FILE_BASED and settings.FILE_BASED_GROUPED and settings.OUTPUT_FILE_UNTOUCHED:
    settings.FILE_BASED_GROUPING = False
    shell = _answer_text(send(cmd), technique)
    if shell:
      warn_msg = "The payload that keeps the output of each part of the command went unanswered, so only the last part's output is read."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    else:
      settings.FILE_BASED_GROUPING = True
  return shell or ""

"""
Build an execute_cmd(cmd) -> (output, fresh) callback around the injector model, with session caching unless 'resume' is off - the shared logic behind every enumeration.py check.
"""
def make_execute_cmd(injector, separator, maxlen, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique, OUTPUT_TEXTFILE, postprocess=lambda shell: shell, postprocess_time=lambda shell: shell, catch_time_error=False, resume=True):
  fire = make_simple_execute_cmd(injector, separator, maxlen, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique, OUTPUT_TEXTFILE, postprocess_time, catch_time_error)
  said = []
  # Run one command, reusing a stored answer where the session already holds one.
  def execute_cmd(cmd):
    stored = session_handler.export_stored_cmd(url, cmd, vuln_parameter) if resume else None
    fresh = not checks.usable_stored_cmd(stored) or menu.options.ignore_session
    if fresh:
      settings.RESUME_PARTIAL_OUTPUT = resume
      try:
        shell = fire(cmd)
      finally:
        settings.RESUME_PARTIAL_OUTPUT = True
      if not settings.TIME_RELATED_ATTACK:
        shell = postprocess(shell)
      # An output with characters left unread is not the command's answer; stored, a later run would serve it as one.
      if shell and not settings.INCOMPLETE_OUTPUT:
        session_handler.store_cmd(url, cmd, shell, vuln_parameter)
    else:
      shell = stored
      # Said once per check, so an answer read back from the session is not taken for one just fetched.
      if not said:
        said.append(True)
        info_msg = "Resumed from the session file of an earlier run (use '--ignore-session' to fetch it again)."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    return shell, fresh
  return execute_cmd

# eof
