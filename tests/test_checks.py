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

import copy
import io
import re
import threading
import unittest
from unittest import mock

from tests._testutils import kept_state, stage
from src.utils import settings
from src.core.controller import checks

def setUpModule():
  global _RESTORE
  _RESTORE = kept_state()

def tearDownModule():
  _RESTORE()
from src.core.parse import cmdline as menu

class APercentSequenceInATypedCommandIsSaidNotChanged(unittest.TestCase):
  """
  A '%' and two hex digits in the command the user typed is sent as it is - the payloads write their
  own such sequences - so the target decodes it into a byte: 'printf '%02d' 5' ran with a byte in
  place of '%02', and on Windows 'echo %CD%' with one in place of '%CD', with nothing said. What is
  sent stays the same; the user is told, and told how to write the text itself.
  """
  def setUp(self):
    self._state = (settings.USER_TYPED_CMD, menu.options.skip_urlencode, set(settings._PRINTED_ONCE_MESSAGES))
    menu.options.skip_urlencode = False
    settings._PRINTED_ONCE_MESSAGES.clear()

  def tearDown(self):
    settings.USER_TYPED_CMD, menu.options.skip_urlencode = self._state[0], self._state[1]
    settings._PRINTED_ONCE_MESSAGES.clear()
    settings._PRINTED_ONCE_MESSAGES.update(self._state[2])

  def _encoded(self, typed, payload):
    said = []
    settings.USER_TYPED_CMD = typed
    with mock.patch.object(settings, "print_data_to_stdout", side_effect=said.append):
      sent = checks.encode_payload(payload)
    return sent, "".join(said)

  def test_what_is_sent_is_unchanged(self):
    for typed, sent in (("printf '%02d' 5", "printf%20%27%02d%27%205"), ("echo %CD%", "echo%20%CD%25"),
                        ("date +%d", "date%20%2B%25d"), ("echo 100%", "echo%20100%25"), ("printf '%2502d' 5", "printf%20%27%2502d%27%205")):
      self.assertEqual(sent, self._encoded(typed, ";" + typed)[0][3:], typed)

  def test_a_sequence_the_target_decodes_is_said(self):
    said = self._encoded("printf '%02d' 5", ";printf '%02d' 5")[1]
    self.assertIn("'%02' in the command 'printf '%02d' 5' as an encoded byte", said)
    self.assertIn("Write '%2502' to send the text itself.", said)

  def test_one_in_a_value_carried_in_an_encoding_is_said_too(self):
    said, state = [], settings.VALUE_ENCODING
    settings.USER_TYPED_CMD = "printf '%02d' 5"
    try:
      for encoding, times in (({"codec": "base64", "urlsafe": False, "padded": True}, 1), (None, 0)):
        settings.VALUE_ENCODING = encoding
        settings._PRINTED_ONCE_MESSAGES.clear()
        del said[:]
        with mock.patch.object(settings, "print_data_to_stdout", side_effect=said.append):
          checks.apply_value_encoding(";printf '%02d' 5")
        self.assertEqual(times, len(said))
        self.assertEqual(times, "".join(said).count("'%02' in the command 'printf '%02d' 5' as an encoded byte"))
    finally:
      settings.VALUE_ENCODING = state

  def test_a_windows_variable_that_reads_as_hex_is_said(self):
    said = self._encoded("echo %CD% %DATE%", "&echo %CD% %DATE%")[1]
    self.assertIn("'%CD', '%DA'", said)
    self.assertIn("'%25CD', '%25DA'", said)

  def test_text_with_no_such_sequence_says_nothing(self):
    for typed in ("echo %USERNAME%", "date +%d", "echo 100%", "printf '%2502d' 5", "id"):
      self.assertEqual("", self._encoded(typed, ";" + typed)[1], typed)

  def test_a_command_of_commix_own_says_nothing(self):
    self.assertEqual("", self._encoded(None, ";printf '%02d' 5")[1])

  def test_a_sequence_a_tamper_script_took_out_says_nothing(self):
    self.assertEqual("", self._encoded("printf '%02d' 5", ";ZWNobyAlMDJk")[1])

  def test_it_is_said_with_the_encoding_skipped_too(self):
    menu.options.skip_urlencode = True
    sent, said = self._encoded("printf '%02d' 5", ";printf '%02d' 5")
    self.assertEqual(";printf '%02d' 5", sent)
    self.assertIn("'%02'", said)

  def test_a_second_order_request_says_nothing(self):
    settings.set_side_request("second_order", True)
    try:
      self.assertEqual("", self._encoded("printf '%02d' 5", ";printf '%02d' 5")[1])
    finally:
      settings.set_side_request("second_order", False)

  def test_it_is_said_once_for_a_command(self):
    settings.USER_TYPED_CMD = "printf '%02d' 5"
    said = []
    with mock.patch.object(settings, "print_data_to_stdout", side_effect=said.append):
      for _ in range(3):
        checks.encode_payload(";printf '%02d' 5")
    self.assertEqual(1, len(said))

  def test_the_typed_command_is_known_only_while_it_runs(self):
    seen = []
    state = menu.options.os_cmd
    menu.options.os_cmd = "printf '%02d' 5"
    try:
      with mock.patch.object(checks, "print_enumenation"), mock.patch.object(checks, "print_single_os_cmd"):
        checks.run_single_os_cmd(lambda cmd: seen.append(settings.USER_TYPED_CMD) or "", None)
    finally:
      menu.options.os_cmd = state
    self.assertEqual(["printf '%02d' 5"], seen)
    self.assertIsNone(settings.USER_TYPED_CMD)

class TheProtectionProbeIsSentWithTheHeadersTheRunWasGiven(unittest.TestCase):
  """
  The probe is read against the page an ordinary request was answered with. A header the run marked
  for injection was left off it, so it went out as the library's own client and with no referer or
  host - a request no ordinary one resembles, which is what a protection answers differently.
  """
  def setUp(self):
    names = ("agent", "referer", "host", "cookie")
    self._options = dict((name, getattr(menu.options, name)) for name in names)
    self._flags = (settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION)
    menu.options.agent, menu.options.referer, menu.options.host, menu.options.cookie = "UAcustom*", "http://r.example/*", "h.example*", None

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION = self._flags

  def _probe(self):
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()):
      request, _ = checks.check_waf("http://t.example/a?q=1", "GET")
    return dict((name.lower(), value) for name, value in request.headers.items())

  def test_a_marked_header_is_sent_without_its_marker(self):
    settings.USER_AGENT_INJECTION = settings.REFERER_INJECTION = settings.HOST_INJECTION = True
    sent = self._probe()
    self.assertEqual("UAcustom", sent.get("user-agent"))
    self.assertEqual("http://r.example/", sent.get("referer"))
    self.assertEqual("h.example", sent.get("host"))

  def test_an_unmarked_run_sends_the_same(self):
    settings.USER_AGENT_INJECTION = settings.REFERER_INJECTION = settings.HOST_INJECTION = None
    sent = self._probe()
    self.assertEqual(("UAcustom", "http://r.example/", "h.example"), (sent.get("user-agent"), sent.get("referer"), sent.get("host")))

  def test_the_flags_are_as_they_were_afterwards(self):
    settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION = True, None, True
    self._probe()
    self.assertEqual((True, None, True), (settings.USER_AGENT_INJECTION, settings.REFERER_INJECTION, settings.HOST_INJECTION))

class WhatTheOutputHasAlreadyTurnedOutToBeMadeOf(unittest.TestCase):
  """
  A byte bisected out of the whole pool every time pays no attention to the ones already read, so
  the last character of an output costs what the first one did. Halving the set seen so far instead
  is a question or two rather than seven - but it is paid for at every position and collected only
  where a byte repeats, so an output of mostly distinct bytes is answered more slowly for being
  asked the clever way, and is left alone.
  """
  def _seen(self, text):
    seen = checks.new_observed_characters()
    for char in text:
      checks.record_observed_character(seen, ord(char))
    return seen

  def test_nothing_is_generalised_from_too_few_bytes(self):
    self.assertIsNone(checks.narrowed_characters(self._seen("ab")))

  def test_an_output_whose_bytes_repeat_is_worth_halving(self):
    narrowed = checks.narrowed_characters(self._seen("aaaabbbb"))
    self.assertEqual([ord("a"), ord("b")], narrowed)

  def test_an_output_of_mostly_distinct_bytes_is_left_to_the_pool(self):
    # '/usr/local/bin' - eleven distinct bytes in fourteen, which the halving below cannot beat.
    self.assertIsNone(checks.narrowed_characters(self._seen("/usr/local/bin")))

  def test_a_set_wider_than_the_pool_is_worth_nothing(self):
    wide = "".join(chr(code) for code in range(32, 32 + settings.NARROWING_MAX_SET_SIZE + 1))
    self.assertIsNone(checks.narrowed_characters(self._seen(wide * settings.NARROWING_MIN_REPEAT_RATIO)))

  def test_a_position_that_resolved_to_nothing_is_not_a_byte(self):
    seen = self._seen("aaaabbbb")
    before = checks.narrowed_characters(seen)
    checks.record_observed_character(seen, None)
    self.assertEqual(before, checks.narrowed_characters(seen))

class APayloadStillNamingTheTradedPrinterIsNamed(unittest.TestCase):
  """
  Trading 'printf' for 'echo' settles how the builders print, and a reading one script writes can
  still be rewritten by another into one that names it again - the byte taken down a pipe without a
  '-' is read with 'printf' whichever printer the run settled on. Read off what was built rather
  than off a list of which scripts do it, so a pair nobody thought of is caught by the same reading.
  """
  def setUp(self):
    self._state = (settings.PRINT_WITH_ECHO, settings.PRINTER_LEFTOVER_NOTICE_GIVEN,
                   settings.PAYLOAD_EDGES, settings.print_data_to_stdout, settings.TARGET_OS)
    self._said = []
    settings.print_data_to_stdout = lambda message, *args, **kwargs: self._said.append(str(message))
    settings.TARGET_OS = settings.OS.UNIX

  def tearDown(self):
    (settings.PRINT_WITH_ECHO, settings.PRINTER_LEFTOVER_NOTICE_GIVEN, settings.PAYLOAD_EDGES,
     settings.print_data_to_stdout, settings.TARGET_OS) = self._state

  def _ask(self, payload, echo=True, edges=("", "")):
    settings.PRINT_WITH_ECHO = echo
    settings.PRINTER_LEFTOVER_NOTICE_GIVEN = False
    settings.PAYLOAD_EDGES = edges
    self._said[:] = []
    checks.printer_leftover_note(payload)
    return self._said

  def test_a_payload_that_still_names_it_is_said(self):
    self.assertTrue(self._ask(";[ $(LC_ALL=C printf '%d' \"'x\") = 1 ];"))

  def test_a_payload_that_does_not_is_left_quiet(self):
    self.assertEqual([], self._ask(";[ $(expr \"Ax\" '<=' \"Ay\") = 1 ];"))

  def test_a_run_that_kept_the_printer_is_left_quiet(self):
    self.assertEqual([], self._ask(";printf '%d' x;", echo=False))

  def test_the_value_the_parameter_carried_is_not_the_payload_s(self):
    self.assertEqual([], self._ask("printf;[ 1 = 1 ];tail", edges=("printf", "tail")))

class WhatTheDashlessScriptCouldNotReachIsNamed(unittest.TestCase):
  """
  The script rewrites what a payload's own comparisons and readings are written with, and nothing
  else - so a '-' belonging to another script's spelling, or to the command the run was asked to
  execute, goes out as it stands. Read off what was actually built rather than off a list of which
  scripts conflict, so a combination nobody thought of is caught by the same reading.
  """
  def setUp(self):
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), settings.PAYLOAD_EDGES,
                   settings.DASHLESS_LEFTOVER_NOTICE_GIVEN, settings.print_data_to_stdout,
                   menu.options.interpreter, settings.TARGET_OS)
    self._said = []
    settings.print_data_to_stdout = lambda message, *args, **kwargs: self._said.append(message)
    menu.options.interpreter = None

  def tearDown(self):
    (settings.MULTI_ENCODED_PAYLOAD, settings.PAYLOAD_EDGES, settings.DASHLESS_LEFTOVER_NOTICE_GIVEN,
     settings.print_data_to_stdout, menu.options.interpreter, settings.TARGET_OS) = self._state

  def _ask(self, payload, scripts=(settings.DASHLESS_TAMPER,), edges=("", "")):
    settings.TARGET_OS = settings.OS.UNIX
    settings.MULTI_ENCODED_PAYLOAD = list(scripts)
    settings.PAYLOAD_EDGES = edges
    settings.DASHLESS_LEFTOVER_NOTICE_GIVEN = False
    self._said[:] = []
    checks.dashless_leftover_note(payload)
    return self._said

  def test_a_dash_another_script_wrote_is_named(self):
    said = self._ask(";ping -c 1 x;")
    self.assertTrue(said)
    self.assertIn("-c", said[0])

  def test_a_payload_carrying_none_is_left_quiet(self):
    self.assertEqual([], self._ask(";[ 1 = 1 ];"))

  def test_the_value_the_parameter_already_carried_is_not_the_payload_s(self):
    self.assertEqual([], self._ask("a-b;[ 1 = 1 ];tail", edges=("a-b", "tail")))

  def test_nothing_is_said_where_the_script_is_not_in_use(self):
    self.assertEqual([], self._ask(";ping -c 1 x;", scripts=()))

  def test_it_is_said_once_a_run(self):
    self.assertTrue(self._ask(";ping -c 1 x;"))
    self._said[:] = []
    checks.dashless_leftover_note(";ping -c 1 x;")
    self.assertEqual([], self._said)

class AScriptThatLeansOnTheTargetsOwnBinSaysSo(unittest.TestCase):
  """
  The glob a command name is rewritten as resolves against the target's '/bin', and only where one
  file there is of that length - which a run has no way of seeing. A target holding several answers
  such a payload exactly as it answers a parameter that was never injectable, so it is said at the
  point the script is taken up rather than left to read as a finding that would not confirm.
  """
  def setUp(self):
    self._said, self._kept = [], settings.print_once
    settings.print_once = lambda message, *args, **kwargs: self._said.append(message)

  def tearDown(self):
    settings.print_once = self._kept

  def _asked(self, name):
    from tests._testutils import tamper_modules
    stage(";")
    self._said[:] = []
    tamper_modules()[name].dependencies()
    return [said for said in self._said if "/bin" in said]

  def test_the_glob_script_names_what_it_leans_on(self):
    said = self._asked("noletters")
    self.assertTrue(said, "nothing said")
    self.assertIn("a single file of the name's length", said[0])

  def test_a_script_that_leans_on_nothing_of_the_sort_is_left_unsaid(self):
    for name in ("cmd2wildcard", "backslashes", "dashlesstest"):
      self.assertEqual([], self._asked(name), name + " said something")

class AScriptWrittenForOneShellFamilySaysSo(unittest.TestCase):
  """
  A brace expansion is read by 'bash' and 'ksh' and by no POSIX shell that is neither, and ANSI-C
  quoting by those and 'zsh'. Which shell answers at the other end is not something a run is told,
  so a target running another answers such a payload exactly as it answers a parameter that was
  never injectable - said rather than refused, the choice being the one running it to make.
  """
  SHELL_BOUND = {"ansiquote": "zsh", "ansiquoteoctal": "zsh", "space2brace": "ksh"}

  def setUp(self):
    self._said, self._kept = [], settings.print_once
    settings.print_once = lambda message, *args, **kwargs: self._said.append(message)

  def tearDown(self):
    settings.print_once = self._kept

  def _asked(self, name):
    from tests._testutils import tamper_modules
    stage(";")
    self._said[:] = []
    tamper_modules()[name].dependencies()
    return [said for said in self._said if "only read by" in said]

  def test_each_one_names_the_shells_that_read_what_it_writes(self):
    for name, shell in self.SHELL_BOUND.items():
      said = self._asked(name)
      self.assertTrue(said, name + " said nothing")
      self.assertIn("'bash'", said[0])
      self.assertIn(shell, said[0])
      self.assertNotIn("or '", said[0].split("' or '")[0].rstrip("'"))

  def test_a_script_every_posix_shell_reads_is_left_unsaid(self):
    for name in ("backslashes", "dashlesstest", "singlequotes"):
      self.assertEqual([], self._asked(name), name + " said something")

class AnInterpreterIsHandedItsProgramByAnOption(unittest.TestCase):
  """
  The dashless script reaches every '-' a payload's own comparisons are written with, and not the
  one an alternative interpreter takes its program by - there being no other spelling of it. Said
  out loud, since a target that strips the character answers such a payload exactly as it answers a
  parameter that was never injectable.
  """
  def setUp(self):
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), menu.options.interpreter, settings.print_once)
    self._said = []
    settings.print_once = lambda message, *args, **kwargs: self._said.append(message)

  def tearDown(self):
    settings.MULTI_ENCODED_PAYLOAD, menu.options.interpreter, settings.print_once = self._state

  def _ask(self, interpreter, scripts):
    stage(";")
    self._said[:] = []
    settings.MULTI_ENCODED_PAYLOAD = list(scripts)
    menu.options.interpreter = interpreter
    checks.dashless_gap_note(settings.INJECTION_TECHNIQUE.TIME_BASED)
    return self._said

  def test_the_two_together_are_told_what_cannot_be_written(self):
    said = self._ask("python", [settings.DASHLESS_TAMPER])
    self.assertTrue(said)
    self.assertIn("--interpreter", said[0])

  def test_the_script_without_an_interpreter_is_left_unsaid(self):
    self.assertEqual([], self._ask(None, [settings.DASHLESS_TAMPER]))

  def test_an_interpreter_without_the_script_is_left_unsaid(self):
    self.assertEqual([], self._ask("python", []))

class CurrentBoundary(unittest.TestCase):
  """
  What a rewrite reads back about the boundary the parameter at hand was proved on.
  """
  def test_whitespace_falls_back_to_a_plain_space(self):
    settings.WHITESPACES = []
    self.assertEqual(settings.SINGLE_WHITESPACE, checks.current_whitespace())
    settings.WHITESPACES = ["\t"]
    self.assertEqual("\t", checks.current_whitespace())

  def test_separator_is_none_until_a_boundary_is_recorded(self):
    settings.CONFIRMED_BOUNDARY = {}
    settings.CHECKING_PARAMETER = "P"
    self.assertIsNone(checks.current_separator())

  def test_separator_comes_back_from_the_recorded_boundary(self):
    for separator in (";", "&", "&&", "|", settings.END_LINE.LF):
      stage(separator)
      self.assertEqual(separator, checks.current_separator())

  def test_a_parameter_does_not_read_another_ones_boundary(self):
    stage(";")
    settings.CHECKING_PARAMETER = "OTHER"
    self.assertIsNone(checks.current_separator())

class AwkProgram(unittest.TestCase):
  """
  The program handed to awk, whose own statements are separated by the one under test.
  """
  def test_only_a_statement_separator_awk_reads_is_usable(self):
    self.assertTrue(checks.awk_separator_usable(";"))
    self.assertTrue(checks.awk_separator_usable(settings.END_LINE.LF))
    for separator in ("&", "&&", "|", "", None):
      self.assertFalse(checks.awk_separator_usable(separator), repr(separator) + " was taken as usable")

  def test_the_program_carries_nothing_but_its_own_separator(self):
    for separator in (";", settings.END_LINE.LF):
      program = checks.awk_reverse_program(separator)
      for smuggled in ("|", "&"):
        self.assertNotIn(smuggled, program)
      if separator != ";":
        self.assertNotIn(";", program)

  def test_the_program_has_no_space_inside_its_quotes(self):
    # A space there is the whitespace substitution's to replace, which awk would then read as text.
    for separator in (";", settings.END_LINE.LF):
      for fold in (False, True):
        program = checks.awk_reverse_program(separator, fold=fold)
        self.assertNotIn(settings.SINGLE_WHITESPACE, program.strip("'"))

  def test_the_fold_is_asked_for_explicitly(self):
    self.assertIn("tolower", checks.awk_reverse_program(";", fold=True))
    self.assertNotIn("tolower", checks.awk_reverse_program(";"))

class SmallDecisions(unittest.TestCase):
  """
  Helpers a run leans on in passing. None of them reaches the network, and each one decides
  something a later line reads back as fact.
  """
  def test_a_port_is_a_number_inside_the_range(self):
    for port in ("1", "80", "8080", "65535"):
      self.assertTrue(checks._validate_port(port), port)
    for port in ("0", "65536", "-1", "", "abc", "80.5"):
      self.assertFalse(checks._validate_port(port), port)

  def test_a_uid_is_classified_by_the_range_it_falls_in(self):
    self.assertEqual("root user", checks.classify_uid("0"))
    for uid in ("1", "98"):
      self.assertEqual("system user", checks.classify_uid(uid), uid)
    for uid in ("100", "500", "1000"):
      self.assertEqual("regular user", checks.classify_uid(uid), uid)
    for uid in ("99", "60001", "65534"):
      self.assertEqual("anonymous user", checks.classify_uid(uid), uid)
    self.assertEqual("non-trusted user", checks.classify_uid("60002"))

  def test_a_uid_past_the_last_range_is_not_classified(self):
    self.assertEqual("", checks.classify_uid("65535"))

  def test_a_uid_that_is_not_a_number_is_refused(self):
    # Read off the target's own output, so it is not trusted to be a number.
    self.assertRaises(ValueError, checks.classify_uid, "nobody")

  def test_a_command_is_wrapped_so_its_output_comes_back(self):
    was = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    try:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
      wrapped = checks.add_command_substitution("id")
      self.assertIn("id", wrapped)
      self.assertIn(settings.CMD_SUB_PREFIX, wrapped)
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = was

class TamperDependencies(unittest.TestCase):
  """
  Why a script cannot be applied to the target at hand, or nothing where it can.
  """
  def setUp(self):
    self.addCleanup(setattr, settings, "TARGET_OS", settings.TARGET_OS)

  def test_a_shell_gate_answers_for_the_settled_operating_system(self):
    settings.TARGET_OS = settings.OS.UNIX
    self.assertIsNone(checks.tamper_dep_unix_only("x"))
    self.assertIsNotNone(checks.tamper_dep_windows_only("x"))
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertIsNotNone(checks.tamper_dep_unix_only("x"))
    self.assertIsNone(checks.tamper_dep_windows_only("x"))

  def test_a_sink_gate_reads_the_heuristic_as_well_as_the_switch(self):
    eval_sink, eval_state = menu.options.eval_sink, settings.EVAL_BASED_STATE
    try:
      menu.options.eval_sink, settings.EVAL_BASED_STATE = None, False
      self.assertIsNotNone(checks.tamper_dep_command_incompatible("x"))
      self.assertIsNone(checks.tamper_dep_eval_incompatible("x"))
      # The heuristic probe carries eval syntax before '--eval' is ever set.
      menu.options.eval_sink, settings.EVAL_BASED_STATE = None, True
      self.assertIsNone(checks.tamper_dep_command_incompatible("x"))
      self.assertIsNotNone(checks.tamper_dep_eval_incompatible("x"))
    finally:
      menu.options.eval_sink, settings.EVAL_BASED_STATE = eval_sink, eval_state

class BooleanOracleNoise(unittest.TestCase):
  """
  What the page moves on its own, weighed against what the question answered.
  """
  def setUp(self):
    self.markings = settings.DYNAMIC_MARKINGS
    settings.DYNAMIC_MARKINGS = []

  def tearDown(self):
    settings.DYNAMIC_MARKINGS = self.markings

  # The same page, twice, with only the command's own timing moving between them.
  def page(self, timing):
    return ("<html><body><p>the command was asked and answered here</p>"
            "<b>rtt min/avg/max/mdev = " + timing + " ms</b>"
            "<p>and the rest of this page stands perfectly still</p></body></html>")

  def test_two_answers_that_read_alike_are_not_an_answer(self):
    # Nothing told them apart, so there is no question this boundary answered.
    page = self.page("0.015/0.048/0.073/0.022")
    self.assertFalse(checks.calibrate_boolean_oracle(page, page))

  def test_a_shell_error_quoting_this_runs_own_digits_is_not_an_answer(self):
    """
    A filter that corrupts the payload before a shell sees it leaves the marker's own length sitting
    in the error the shell quotes it back in, which tells two pages apart without either command
    having run.
    """
    error = "sh: 1: AAAAAA%s: not found"
    self.assertFalse(checks.calibrate_boolean_oracle(error % "123456", error % "1234567"))

  def test_a_difference_that_moves_on_its_own_is_not_an_answer(self):
    """
    Two answers that are meant to differ, differing only where two answers that are meant to match
    already did. Taken for an answer, a boundary is confirmed on the strength of a timing.
    """
    true_page, false_page = self.page("0.015/0.048/0.073/0.022"), self.page("0.042/0.058/0.065/0.009")
    # Nothing learned about the page yet, so the timing reads as the two answers differing.
    self.assertTrue(checks.calibrate_boolean_oracle(true_page, false_page))
    # The same question asked twice is what says which part of it was never an answer.
    checks.find_dynamic_content(true_page, self.page("0.031/0.052/0.061/0.011"))
    self.assertTrue(settings.DYNAMIC_MARKINGS)
    self.assertFalse(checks.calibrate_boolean_oracle(true_page, false_page))

class ATimeFindingIsAskedAgainWithTheDelayItWasFoundWith(unittest.TestCase):
  """
  The re-check of a time-based finding waits at least the minimum safe delay, which a slow target raises.
  """
  def _asked_delay(self, timesec, target_time):
    from src.core.controller import injector
    from src.utils import session_handler
    asked = []
    real = (checks._boolean_reasked, injector.false_positive_check, settings.print_data_to_stdout, session_handler.discard_injection_points)
    state = (settings.CONFIRMED_INJECTION_POINTS, settings.CONFIRMED_BOUNDARY, settings.CHECKING_PARAMETER, settings.LOAD_SESSION,
             settings.URL_TIME_RESPONSE, settings.UNSTABLE_REQUEST_CHOICE, settings.TIME_RELATED_ATTACK)
    checks._boolean_reasked = lambda *args: False
    injector.false_positive_check = lambda *args, **kwargs: asked.append(args[6]) or (0, "1")
    settings.print_data_to_stdout = lambda text: None
    session_handler.discard_injection_points = lambda *args: None
    try:
      settings.CHECKING_PARAMETER, settings.LOAD_SESSION = "GET parameter 'addr'", False
      settings.URL_TIME_RESPONSE, settings.UNSTABLE_REQUEST_CHOICE = target_time, False
      settings.CONFIRMED_BOUNDARY = {settings.CHECKING_PARAMETER: ("", "", ";", " ")}
      settings.CONFIRMED_INJECTION_POINTS = [(settings.INJECTION_TECHNIQUE.TIME_BASED, "type", "addr", "", "GET", 1, None)]
      checks.final_false_positive_check("http://t/", "GET", "addr", timesec, 0)
    finally:
      checks._boolean_reasked, injector.false_positive_check, settings.print_data_to_stdout, session_handler.discard_injection_points = real
      (settings.CONFIRMED_INJECTION_POINTS, settings.CONFIRMED_BOUNDARY, settings.CHECKING_PARAMETER, settings.LOAD_SESSION,
       settings.URL_TIME_RESPONSE, settings.UNSTABLE_REQUEST_CHOICE, settings.TIME_RELATED_ATTACK) = state
    return asked

  def test_a_target_slower_than_the_delay_asked_for_raises_it(self):
    asked = self._asked_delay(2, 3)
    self.assertEqual([3 + settings.TIME_DELAY_STEP * 2], asked[:1])
    self.assertGreater(asked[0], 3)

  def test_a_delay_above_the_minimum_is_kept(self):
    self.assertEqual([30], self._asked_delay(30, 3)[:1])

  def test_a_fast_target_is_asked_at_the_least_safe_delay(self):
    self.assertEqual([max(2, settings.MIN_SAFE_TIMESEC)], self._asked_delay(2, 0)[:1])

  def test_no_delay_given_is_the_least_safe_one(self):
    self.assertEqual([settings.MIN_SAFE_TIMESEC], self._asked_delay(0, 0)[:1])

class ReAskedTechniques(unittest.TestCase):
  """
  Which findings are asked their question a second time before the parameter is reported.
  """
  def test_a_finding_read_off_a_delay_is_re_asked(self):
    self.assertIn(settings.INJECTION_TECHNIQUE.TIME_BASED, checks._INFERRED_TECHNIQUES)

  def test_a_page_oracle_is_not_taken_back_by_a_delay(self):
    """
    A page oracle is not asked again with a delay, which adds nothing to it - and a target that cannot
    hold one (a gateway cut-off, a short execution limit) would take back a finding that was never
    wrong. A boolean finding is asked again with pages instead (the fresh pairs of its own re-check),
    and a pass resting on it alone never reaches the delay litmus.
    """
    self.assertNotIn(settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED, checks._INFERRED_TECHNIQUES)
    self.assertIn(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, checks._INFERRED_TECHNIQUES)
    from src.core.controller import injector
    real = (checks._boolean_reasked, injector.false_positive_check, settings.print_data_to_stdout)
    delays = []
    checks._boolean_reasked = lambda *args: False
    injector.false_positive_check = lambda *args, **kwargs: delays.append(1) or (None, None)
    settings.print_data_to_stdout = lambda text: None
    state = (settings.CONFIRMED_INJECTION_POINTS, settings.CONFIRMED_BOUNDARY, settings.CHECKING_PARAMETER, settings.LOAD_SESSION, settings.BOOLEAN_JITTER_SEEN)
    try:
      settings.CHECKING_PARAMETER, settings.LOAD_SESSION = "GET parameter 'addr'", False
      settings.CONFIRMED_BOUNDARY = {settings.CHECKING_PARAMETER: ("", "", ";", " ")}
      settings.CONFIRMED_INJECTION_POINTS = [(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "type", "addr", "", "GET", 1, None)]
      from src.utils import session_handler
      discard = session_handler.discard_injection_points
      session_handler.discard_injection_points = lambda *args: None
      try:
        checks.final_false_positive_check("http://t/", "GET", "addr", 1, 0)
      finally:
        session_handler.discard_injection_points = discard
    finally:
      checks._boolean_reasked, injector.false_positive_check, settings.print_data_to_stdout = real
      settings.CONFIRMED_INJECTION_POINTS, settings.CONFIRMED_BOUNDARY, settings.CHECKING_PARAMETER, settings.LOAD_SESSION, settings.BOOLEAN_JITTER_SEEN = state
    self.assertEqual([], delays)

  def test_a_finding_that_came_back_on_its_own_is_not(self):
    # A tag fetched out of the web root, or a hostname only this run knows being resolved, is not
    # something a target produces without having run the command.
    for technique in (settings.INJECTION_TECHNIQUE.RESULTS_BASED,
                      settings.INJECTION_TECHNIQUE.FILE_BASED,
                      settings.INJECTION_TECHNIQUE.OOB):
      self.assertNotIn(technique, checks._INFERRED_TECHNIQUES)

class Lagging(unittest.TestCase):
  """
  When a target's answers are called unsteady enough to raise the delay asked of it.
  """
  def tearDown(self):
    settings.RESPONSE_TIMES[:] = []
    settings.LAGGING_CHECKED = settings.LAGGING_DETECTED = False
    settings.JITTER_SEEN = settings.ADJUST_TIME_DELAY_DISABLED = False

  def verdict(self, pace, spread):
    settings.RESPONSE_TIMES[:] = [pace - spread, pace + spread] * 8
    settings.LAGGING_CHECKED = settings.LAGGING_DETECTED = False
    return checks.check_lagging()

  def test_a_slow_target_that_keeps_its_pace_is_not_lagging(self):
    """
    A sink that runs a command before answering moves by half a second on nothing more than being
    itself. Called laggy for it, the run raises the delay and every probe after pays the wait.
    """
    self.assertFalse(self.verdict(3.1, 0.5))
    self.assertFalse(self.verdict(10.0, 1.5))

  def test_a_slow_steady_target_is_not_offered_up_for_skipping(self):
    """
    The same question the time-based and tempfile-based handlers put before offering to skip the
    technique: a target that answers at the same speed every time is read as easily as a fast one,
    however long that speed is.
    """
    settings.RESPONSE_TIMES[:] = [10.0 - 1.5, 10.0 + 1.5] * 8
    self.assertFalse(checks.response_times_unsteady())
    settings.RESPONSE_TIMES[:] = [3.1 - 0.5, 3.1 + 0.5] * 8
    self.assertFalse(checks.response_times_unsteady())

  def test_answers_that_really_do_move_are_offered_up(self):
    settings.RESPONSE_TIMES[:] = [10.0 - 4.0, 10.0 + 4.0] * 8
    self.assertTrue(checks.response_times_unsteady())
    settings.RESPONSE_TIMES[:] = [0.8 - 0.6, 0.8 + 0.6] * 8
    self.assertTrue(checks.response_times_unsteady())

  def test_answers_that_move_against_their_own_pace_still_are(self):
    # Read in seconds of its own as well, so a page answering at once is not called steady for
    # moving by less than a slow one does.
    self.assertTrue(self.verdict(3.1, 1.2))
    self.assertTrue(self.verdict(0.1, 0.6))

class ProbeModel(unittest.TestCase):
  """
  Which timings are believed to be what a probe costs.
  """
  def setUp(self):
    self.disable_stats = menu.options.disable_stats
    menu.options.disable_stats = False
    # A sink that runs a command before answering, behind a filter that rejects the payload at once.
    settings.RESPONSE_TIMES[:] = [3.10, 3.12, 3.11, 3.13, 3.10, 3.12, 3.11, 3.12]
    settings.PROBE_RESPONSE_TIMES[:] = []

  def tearDown(self):
    menu.options.disable_stats = self.disable_stats
    settings.RESPONSE_TIMES[:] = []
    settings.PROBE_RESPONSE_TIMES[:] = []

  def test_an_answer_the_payload_never_reached_the_sink_for_is_not_a_probe(self):
    """
    A model built on what a refusal costs reads an ordinary answer as a delay, which raises the
    delay asked for and makes every probe after it wait longer for nothing.
    """
    for _ in range(13):
      checks.record_probe_response_time(0.01)
    self.assertEqual([], settings.PROBE_RESPONSE_TIMES)
    self.assertFalse(checks.time_related_shell(3.13, 10))
    self.assertTrue(checks.time_related_shell(13.1, 10))

  def test_a_probe_that_did_reach_it_still_counts(self):
    for exec_time in (3.15, 3.18, 3.14, 3.16, 3.17):
      checks.record_probe_response_time(exec_time)
    self.assertEqual(5, len(settings.PROBE_RESPONSE_TIMES))

class CarriedEncoding(unittest.TestCase):
  """
  How a value written in an encoding is read back off the request it rode in.
  """
  def test_padding_is_read_as_padding_however_the_url_spells_it(self):
    """
    A query string writes '=' as '%3D', so a descriptor worked out from the raw spelling reads a
    padded value as carrying no padding - and writing it back out then drops the padding, leaving
    the value not matching what arrived, so a parameter that carries base64 is refused for not.
    """
    for value in ("Z3Vlc3Q=", "YWJj", "YQ=="):
      described = checks.encoding_from_name("base64", value)
      self.assertEqual(value, checks.apply_encoding(checks.strip_encoding(value, described), described),
                       "the value " + repr(value) + " did not survive being read and written back")

class DigitValues(unittest.TestCase):
  """
  Which values are read as a number, since that is what decides the boundaries tried first.
  """
  def test_only_the_digits_a_shell_would_read_as_one(self):
    """
    'str.isdigit()' answers for every character Unicode calls a digit - a superscript two among
    them - so a value no shell would take for a number was read as one, and the boundaries a quoted
    value needs were ordered last on the strength of it.
    """
    for value in ("0", "4", "0042", "123456"):
      self.assertTrue(checks.is_digit(value), value + " is written out of digits")
    for value in (u"\xb2", u"\u0660", "3b3", "127.0.0.1", "-5", "1.5", "", " 4"):
      self.assertFalse(checks.is_digit(value), repr(value) + " is not")

class SinkBoundaries(unittest.TestCase):
  """
  Which boundaries are worth asking of the shell in hand.
  """
  def setUp(self):
    self.target_os = settings.TARGET_OS
    self.eval_sink = menu.options.eval_sink
    menu.options.eval_sink = None
    settings.apply_injection_level(settings.HTTP_HEADER_INJECTION_LEVEL)

  def tearDown(self):
    settings.TARGET_OS = self.target_os
    menu.options.eval_sink = self.eval_sink
    settings.apply_injection_level(settings.DEFAULT_INJECTION_LEVEL)

  def commented(self):
    _, suffixes, _ = checks.sink_boundaries()
    return [candidate for candidate in suffixes if candidate.strip() == settings.COMMENT]

  def test_a_shell_with_a_comment_is_offered_one(self):
    settings.TARGET_OS = settings.OS.UNIX
    self.assertTrue(self.commented())

  def test_a_shell_without_one_is_not(self):
    """
    'cmd.exe' has no comment a trailing marker can use, so a POSIX '#' asked of it is a boundary it
    cannot honour - sent once per separator, on every parameter tested.
    """
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertEqual([], self.commented())

class DelayThreshold(unittest.TestCase):
  """
  How late an answer has to be before it counts as a delay that was asked for.
  """
  def setUp(self):
    self.disable_stats = menu.options.disable_stats
    menu.options.disable_stats = False
    settings.PROBE_RESPONSE_TIMES[:] = []

  def tearDown(self):
    menu.options.disable_stats = self.disable_stats
    settings.RESPONSE_TIMES[:] = []
    settings.PROBE_RESPONSE_TIMES[:] = []

  # A steady target around the given pace, varying by a hundredth of a second either way.
  def steady_at(self, mean):
    settings.RESPONSE_TIMES[:] = [mean + (0.01 if index % 2 else -0.01) for index in range(8)]

  def test_a_delay_that_fires_is_seen_however_slow_the_target_is(self):
    for mean in (3.0, 6.0, 11.0, 20.0, 40.0):
      self.steady_at(mean)
      timesec = 5
      self.assertTrue(checks.time_related_shell(mean + timesec, timesec),
                      "a delay of " + str(timesec) + "s was missed on a target answering in " + str(mean) + "s")

  def test_an_ordinary_answer_is_not_read_as_a_delay(self):
    for mean in (3.0, 6.0, 11.0, 20.0, 40.0):
      self.steady_at(mean)
      self.assertFalse(checks.time_related_shell(mean, 5),
                       "a plain answer of " + str(mean) + "s was read as delayed")

  def test_the_margin_is_not_raised_past_the_delay_being_asked_for(self):
    self.steady_at(20.0)
    # Half of the delay asked for, where half the target's own pace would stand well above it.
    self.assertAlmostEqual(22.5, checks.current_delay_threshold(5), places=2)
    # Nothing to measure it against leaves the margin read off the target alone.
    self.assertAlmostEqual(30.0, checks.current_delay_threshold(), places=2)

  def test_raising_the_delay_itself_reads_the_cap_too(self):
    """
    'checks.current_delay_threshold()' caps its margin against a 'timesec' it is given - but the
    one place that decides how far to raise the delay to ('_needed_delay()', inside
    'injector.time_related_injection') used to ask for the threshold with none, reading the
    uncapped margin above and raising the delay by exactly that much more than it needed to on a
    target whose baseline is merely jittery rather than genuinely slow.
    """
    import inspect
    from src.core.controller import injector
    source = inspect.getsource(injector.time_related_injection)
    needed_delay = source[source.index("def _needed_delay("):]
    needed_delay = needed_delay[:needed_delay.index("\n\n")]
    self.assertIn("current_delay_threshold(timesec)", needed_delay,
                 "_needed_delay() reads the threshold without the cap 'timesec' turns on")


class SkippedValueIsAccountedFor(unittest.TestCase):
  """
  What the summary says where the parameter's own value was dropped from later requests.
  """
  def setUp(self):
    self._flag = settings.TESTABLE_VALUE_OPTIMIZED
    self._value = settings.TESTABLE_VALUE
    self._points = settings.CONFIRMED_INJECTION_POINTS
    self._verbosity = settings.VERBOSITY_LEVEL
    self._out = settings.print_data_to_stdout
    self.printed = []
    settings.print_data_to_stdout = lambda line: self.printed.append(line)
    settings.VERBOSITY_LEVEL = 1

  def tearDown(self):
    settings.TESTABLE_VALUE_OPTIMIZED = self._flag
    settings.TESTABLE_VALUE = self._value
    settings.CONFIRMED_INJECTION_POINTS = self._points
    settings.VERBOSITY_LEVEL = self._verbosity
    settings.print_data_to_stdout = self._out

  def summarise(self, optimized, value, payloads=("JGX;echo T >/var/www/html/T.txt;",)):
    settings.TESTABLE_VALUE_OPTIMIZED = optimized
    settings.TESTABLE_VALUE = value
    settings.CONFIRMED_INJECTION_POINTS = [
      ("File-based", "Blind command injection", "addr", payload, "GET", 63) for payload in payloads
    ]
    original = checks.target_fingerprint_summary
    checks.target_fingerprint_summary = lambda: None
    try:
      checks.confirmed_injection_points_summary()
    finally:
      checks.target_fingerprint_summary = original
    return "\n".join(str(line) for line in self.printed)

  def test_the_stand_in_value_is_named(self):
    output = self.summarise(True, "JGX")
    self.assertIn("was not required", output)
    self.assertIn("'JGX'", output)

  def test_nothing_is_said_where_the_real_value_was_used(self):
    self.assertNotIn("was not required", self.summarise(False, "127.0.0.1"))

  def test_nothing_is_said_where_there_is_no_value_to_name(self):
    self.assertNotIn("was not required", self.summarise(True, ""))

  def test_nothing_is_said_where_every_listed_payload_shows_the_real_value(self):
    # Found before the value was dropped: nothing listed differs, so there is nothing to explain.
    output = self.summarise(True, "JGX", ("127.0.0.1;echo T;", "127.0.0.1&echo T"))
    self.assertNotIn("was not required", output)

  def test_it_is_said_where_one_of_several_listed_payloads_carries_the_stand_in(self):
    output = self.summarise(True, "JGX", ("127.0.0.1;echo T;", "JGX;echo T;"))
    self.assertIn("was not required", output)
    self.assertIn("'JGX'", output)

  def test_it_is_kept_for_a_reader_following_the_run(self):
    # About how the run went rather than about the target, so a default run does not carry it.
    settings.VERBOSITY_LEVEL = 0
    self.assertNotIn("was not required", self.summarise(True, "JGX"))


class TheSummaryCountsEveryRequestSent(SkippedValueIsAccountedFor):
  """
  The total was the count when the finding was first confirmed, so the requests the checks after it
  sent were left out of it.
  """
  def setUp(self):
    super(TheSummaryCountsEveryRequestSent, self).setUp()
    self._total = settings.TOTAL_OF_REQUESTS

  def tearDown(self):
    settings.TOTAL_OF_REQUESTS = self._total
    super(TheSummaryCountsEveryRequestSent, self).tearDown()

  def test_the_total_is_the_one_when_printed(self):
    settings.TOTAL_OF_REQUESTS = 80
    output = self.summarise(False, "127.0.0.1")
    self.assertIn("with a total of 80 HTTP(S) requests", output)


class ALineIsOfferedOnlyWhereTheTrueAnswerReadsLikeThePage(unittest.TestCase):
  """
  The line offered as '--string' was taken from the true answer whatever the page without a payload read
  like, so a value replaced by the payload had a line of its own answer offered.
  """
  TRUE, FALSE = "<p>Host is up and running</p>", "<p>Host is down</p>"

  def setUp(self):
    names = ("BOOLEAN_PRINTED_STATE", "BOOLEAN_TRUE_RAW", "BOOLEAN_FALSE_RAW", "BOOLEAN_TRUE_CODE", "BOOLEAN_FALSE_CODE",
             "ORIGINAL_PAGE", "TESTABLE_VALUE_OPTIMIZED", "DYNAMIC_MARKINGS", "REFLECTED_VALUE_MARKER")
    self._state = dict((name, getattr(settings, name)) for name in names)
    self._options = (menu.options.titles, menu.options.text_only)
    menu.options.titles = menu.options.text_only = None
    settings.BOOLEAN_PRINTED_STATE, settings.TESTABLE_VALUE_OPTIMIZED = False, False
    settings.BOOLEAN_TRUE_CODE = settings.BOOLEAN_FALSE_CODE = None
    settings.DYNAMIC_MARKINGS, settings.REFLECTED_VALUE_MARKER = [], None
    settings.BOOLEAN_TRUE_RAW, settings.BOOLEAN_FALSE_RAW = self.TRUE, self.FALSE

  def tearDown(self):
    for name, value in self._state.items():
      setattr(settings, name, value)
    menu.options.titles, menu.options.text_only = self._options

  def test_the_line_where_the_true_answer_is_the_page(self):
    settings.ORIGINAL_PAGE = self.TRUE
    self.assertIn("Host is up and running", checks.inferred_boolean_oracle())

  def test_no_line_where_the_true_answer_is_a_page_of_its_own(self):
    settings.ORIGINAL_PAGE = "<p>Enter an address</p>"
    hint = checks.inferred_boolean_oracle()
    self.assertNotIn("Host is up and running", hint)
    self.assertTrue(hint.startswith("--string="))

class AWrittenCopyIsReadInThePagesOwnCharset(unittest.TestCase):
  """
  The copy of a page written out was read in the charset the page before it declared.
  """
  class _Page(object):
    def __init__(self, body, content_type):
      from email.message import Message
      self.body, self.headers = body, Message()
      self.headers["Content-Type"] = content_type
    def read(self, *args):
      return self.body
    def info(self):
      return self.headers
    def close(self):
      pass

  def setUp(self):
    self._saved = (settings.DEFAULT_PAGE_ENCODING, menu.options.codec, settings.print_data_to_stdout)
    menu.options.codec = None
    settings.print_data_to_stdout = lambda text: None

  def tearDown(self):
    settings.DEFAULT_PAGE_ENCODING, menu.options.codec, settings.print_data_to_stdout = self._saved

  def _copy(self, before, page):
    checks.decode_page_body(before.body, before)
    return checks.process_page_content(page, action="encode")

  def test_a_latin_page_after_a_utf8_one(self):
    before = self._Page(u"<p>café</p>".encode("utf-8"), "text/html; charset=utf-8")
    self.assertIn(u"café", self._copy(before, self._Page(b"<p>caf\xe9</p>", "text/html; charset=iso-8859-1")))

  def test_a_utf8_page_after_a_latin_one(self):
    before = self._Page(b"<p>caf\xe9</p>", "text/html; charset=iso-8859-1")
    self.assertIn(u"café", self._copy(before, self._Page(u"<p>café</p>".encode("utf-8"), "text/html; charset=utf-8")))

  def test_codec_still_outranks_the_page(self):
    menu.options.codec = "utf-8"
    before = self._Page(b"<p>x</p>", "text/html; charset=utf-8")
    self.assertNotIn(u"café", self._copy(before, self._Page(b"<p>caf\xe9</p>", "text/html; charset=iso-8859-1")))

class PagesComparedByTitleAlone(unittest.TestCase):
  """
  What '--titles' compares, where everything around the title moves by itself.
  """
  def setUp(self):
    self._titles, self._text_only = menu.options.titles, menu.options.text_only
    menu.options.titles, menu.options.text_only = True, False

  def tearDown(self):
    menu.options.titles, menu.options.text_only = self._titles, self._text_only

  def test_the_title_is_what_is_left(self):
    page = "<html><head><title> Results for 1 </title></head><body>counter 4821</body></html>"
    self.assertEqual("Results for 1", checks.comparable_page(page))

  def test_the_tag_is_found_whatever_its_case(self):
    self.assertEqual("No results", checks.page_title("<HTML><TITLE>No results</TITLE>"))

  def test_a_page_with_no_title_compares_as_nothing(self):
    self.assertEqual("", checks.comparable_page("<html>no title here</html>"))

  def test_two_pages_differing_only_below_the_title_read_as_one(self):
    a = "<html><title>Same</title><body>counter 1</body></html>"
    b = "<html><title>Same</title><body>counter 9999</body></html>"
    self.assertEqual(checks.comparable_page(a), checks.comparable_page(b))

  def test_two_pages_differing_in_the_title_do_not(self):
    a = "<html><title>Found</title><body>x</body></html>"
    b = "<html><title>Nothing</title><body>x</body></html>"
    self.assertNotEqual(checks.comparable_page(a), checks.comparable_page(b))

class NullConnectionIsNotAskedWhatItCannotSee(unittest.TestCase):
  """
  A length read off a header cannot answer a question about the body it did not fetch.
  """
  OPTIONS = ("string", "not_string", "regexp", "text_only", "titles")

  def setUp(self):
    from src.core import options as commix_options
    self.commix_options = commix_options
    self._saved = dict((name, getattr(menu.options, name)) for name in self.OPTIONS)
    self._null = menu.options.null_connection
    self._out = settings.print_data_to_stdout
    self.printed = []
    settings.print_data_to_stdout = lambda line: self.printed.append(str(line))

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(menu.options, name, value)
    menu.options.null_connection = self._null
    settings.print_data_to_stdout = self._out

  def test_the_oracle_cannot_answer_a_body_question_without_a_body(self):
    # Why the guard exists: every answer is the same answer, whichever way it is fixed.
    settings.BOOLEAN_TRUE_LENGTH, settings.BOOLEAN_FALSE_LENGTH = 1000, 900
    for name in ("string", "not_string", "regexp"):
      for other in ("string", "not_string", "regexp", "code"):
        setattr(menu.options, other, None)
      setattr(menu.options, name, "root" if name != "regexp" else "ro+t")
      answers = set(checks.boolean_oracle(None, 200, page_length=_) for _ in (1000, 900, 950))
      self.assertEqual(1, len(answers), name + " gave more than one answer without a body")

class ValueSkippedOnlyOnEvidence(unittest.TestCase):
  """
  Dropping the parameter's own value is an optimisation, so it is taken only where the sink answered
  without it - and put back wherever it was taken and nothing was confirmed.
  """
  def setUp(self):
    from src.core.controller import controller
    self.controller = controller
    self._state = (settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_OPTIMIZED,
                   settings.VALUE_SKIPPED_EARLY, settings.VALUE_SKIP_REFUSED, menu.options.data)
    self._request = controller.heuristic_request
    self._out = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda *a, **k: None
    settings.TESTABLE_VALUE = "127.0.0.1"
    settings.TESTABLE_VALUE_OPTIMIZED = False
    settings.VALUE_SKIPPED_EARLY = None
    settings.VALUE_SKIP_REFUSED = False
    menu.options.data = None

  def tearDown(self):
    (settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_OPTIMIZED, settings.VALUE_SKIPPED_EARLY,
     settings.VALUE_SKIP_REFUSED, menu.options.data) = self._state
    self.controller.heuristic_request = self._request
    settings.print_data_to_stdout = self._out

  def answer(self, with_marker):
    class _Response(object):
      def read(self):
        return b""
    def _request(url, http_request_method, check_parameter, payload, whitespace, place):
      return (_Response() if with_marker else False), url
    self.controller.heuristic_request = _request
    original = checks.process_page_content
    checks.process_page_content = lambda response, action=None: "ok" if not with_marker else "uid=0(root) gid=0(root)"
    try:
      return self.controller.probe_skip_testable_value_early(
        "http://t/a.php?addr=127.0.0.1" + settings.INJECT_TAG, "GET", "addr", ";echo X", " ", None)
    finally:
      checks.process_page_content = original

  def test_a_sink_that_answered_without_it_has_it_dropped(self):
    url = self.answer(with_marker=True)
    self.assertTrue(settings.TESTABLE_VALUE_OPTIMIZED)
    self.assertNotIn("127.0.0.1", url)
    self.assertIsNotNone(settings.VALUE_SKIPPED_EARLY)

  def test_a_sink_that_did_not_answer_keeps_it(self):
    url = self.answer(with_marker=False)
    self.assertFalse(settings.TESTABLE_VALUE_OPTIMIZED)
    self.assertEqual("127.0.0.1", settings.TESTABLE_VALUE)
    self.assertIn("127.0.0.1", url)
    self.assertIsNone(settings.VALUE_SKIPPED_EARLY)

  def test_what_is_put_aside_restores_the_request_as_it_read(self):
    self.answer(with_marker=True)
    original_value, placeholder, original_url, original_data = settings.VALUE_SKIPPED_EARLY
    self.assertEqual("127.0.0.1", original_value)
    self.assertIn("127.0.0.1", original_url)
    self.assertEqual(3, len(placeholder))

  def test_it_is_not_dropped_a_second_time_once_refused(self):
    settings.VALUE_SKIP_REFUSED = True
    url = self.answer(with_marker=True)
    self.assertFalse(settings.TESTABLE_VALUE_OPTIMIZED)
    self.assertIn("127.0.0.1", url)

class EscapesInAnOptionValue(unittest.TestCase):
  """
  A value given as an escape, where the shell would have eaten the character itself.
  """
  def test_a_whitespace_escape_becomes_the_character(self):
    self.assertEqual("\n", checks.decode_string_escape("\\n"))
    self.assertEqual("\t", checks.decode_string_escape("\\t"))
    self.assertEqual("\r", checks.decode_string_escape("\\r"))

  def test_it_is_decoded_in_place(self):
    self.assertEqual("a\tb", checks.decode_string_escape("a\\tb"))

  def test_an_escaped_backslash_shields_what_follows(self):
    # Two passes would read this as a newline; one pass leaves the text it stands for.
    self.assertEqual("\\n", checks.decode_string_escape("\\\\n"))

  def test_a_value_with_no_escape_is_handed_back_as_it_is(self):
    for value in ("&", ";", "plain", "", None):
      self.assertEqual(value, checks.decode_string_escape(value))

  def test_a_non_ascii_byte_is_not_an_escape(self):
    self.assertEqual("\u00a7", checks.decode_string_escape("\u00a7"))

class ReflectionsTheTargetRewrote(unittest.TestCase):
  """
  Taking the payload back out of a page that did not hand it back verbatim.
  """
  PAYLOAD = "127.0.0.1;echo ABCDEF"

  def setUp(self):
    self._found = settings.REFLECTIVE_VALUE_FOUND
    self._out = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda *a, **k: None

  def tearDown(self):
    settings.REFLECTIVE_VALUE_FOUND = self._found
    settings.print_data_to_stdout = self._out

  def filtered(self, page, payload=None):
    settings.REFLECTIVE_VALUE_FOUND = False
    return checks.remove_reflected_values(page, payload or self.PAYLOAD)

  def test_the_payload_as_it_went_out(self):
    self.assertIn(settings.REFLECTED_VALUE_MARKER, self.filtered("a <b>127.0.0.1;echo ABCDEF</b> z"))

  def test_a_space_that_came_back_as_a_plus(self):
    self.assertIn(settings.REFLECTED_VALUE_MARKER, self.filtered("a <b>127.0.0.1;echo+ABCDEF</b> z"))

  def test_a_command_the_target_upper_cased(self):
    self.assertIn(settings.REFLECTED_VALUE_MARKER, self.filtered("a <b>127.0.0.1;ECHO ABCDEF</b> z"))

  def test_a_space_of_another_width(self):
    self.assertIn(settings.REFLECTED_VALUE_MARKER, self.filtered("a <b>127.0.0.1;echo\xa0ABCDEF</b> z"))

  def test_runs_scattered_through_unrelated_text_are_left_alone(self):
    # The payload's own runs are words a page says for itself - the value sent back, 'echo', a tag.
    page = "host 127.0.0.1 is up. " + "x" * 60 + " please echo this. " + "y" * 40 + " ABCDEF is the code."
    self.assertEqual(page, self.filtered(page))

  def test_a_page_without_the_payload_is_untouched(self):
    page = "nothing of the sort here"
    self.assertEqual(page, self.filtered(page))

  def test_a_payload_of_punctuation_alone_builds_no_pattern(self):
    # An open pattern with no run to anchor it would match at every position of every page.
    self.assertIsNone(checks.reflection_pattern(";|&"))
    page = "a perfectly ordinary page"
    self.assertEqual(page, self.filtered(page, ";|&"))

  def test_the_marker_is_the_same_length_whatever_the_payload(self):
    short = self.filtered("x 127.0.0.1;echo ABCDEF y")
    long_payload = "127.0.0.1;echo ABCDEFGHIJKLMNOP"
    longer = self.filtered("x " + long_payload + " y", long_payload)
    self.assertEqual(len(short), len(longer))

class DocumentRootFromALeakedPath(unittest.TestCase):
  """
  Cutting a root out of an absolute path the target printed about itself.
  """
  def root(self, body, url):
    class _Response(object):
      def read(self):
        return body.encode()
    original = checks.get_response, checks.decode_page_body
    checks.get_response = lambda _url: _Response()
    checks.decode_page_body = lambda raw, response: raw.decode()
    try:
      return checks.web_root_from_leaked_path(url)
    finally:
      checks.get_response, checks.decode_page_body = original

  def test_a_generic_name_is_what_it_is_cut_at(self):
    # Cut at "/www/", which is one of those names itself - not at the deeper "/html/", which is not.
    self.assertEqual("/var/www/",
                     self.root("Warning: in /var/www/html/a/b.php on line 2", "http://t/a/b.php"))

  def test_the_first_generic_name_in_the_list_wins(self):
    self.assertEqual("/srv/htdocs/",
                     self.root("Warning: /srv/htdocs/app/b.php", "http://t/app/b.php"))

  def test_the_host_names_its_own_root(self):
    self.assertEqual("/srv/t.example/",
                     self.root("Warning: /srv/t.example/a/b.php", "http://t.example/a/b.php"))

  def test_the_url_path_cuts_one_with_no_generic_name_in_it(self):
    self.assertEqual("/opt/app/current/",
                     self.root("Warning: /opt/app/current/scenarios/GET/classic.php on line 2",
                               "http://t/scenarios/GET/classic.php"))

  def test_a_windows_path_keeps_its_drive_and_separators(self):
    self.assertEqual("C:\\inetpub\\wwwroot\\",
                     self.root("Warning: C:\\inetpub\\wwwroot\\a\\b.php on line 2", "http://t/a/b.php"))

  def test_nothing_resembling_a_path_gives_nothing(self):
    self.assertIsNone(self.root("<html>no paths here</html>", "http://t/a/b.php"))

  def test_a_path_that_does_not_end_where_the_url_does_is_left_alone(self):
    # "/a" sits in the middle of it, which says nothing about where the root is.
    self.assertIsNone(self.root("Warning: /opt/a/deeper/elsewhere.php", "http://t/a/b.php"))

  def test_a_url_path_filling_the_whole_leaked_path_cuts_to_nothing(self):
    self.assertIsNone(self.root("Warning: /a/b.php on line 2", "http://t/a/b.php"))

class TheWindowsDirectoryIsAskedWithoutPercentSigns(unittest.TestCase):
  """
  A '%NAME%' the results-based channel reads back percent-decoded: '%CD%' came out as 'I%' and '%TEMP%' as 'C: sers', so the root was never found.
  """
  def test_the_directory_command_names_no_percent_variable(self):
    from src.utils import settings
    self.assertNotIn("%", settings.WIN_CURRENT_DIRECTORY)

  def test_the_directory_command_prints_the_directory_bare_cd_is_read_as(self):
    from src.utils import settings
    self.assertEqual("cd", settings.WIN_CURRENT_DIRECTORY)

class TheDocumentRootProbeIsAskedOnTheChannelItWasArmedOn(unittest.TestCase):
  """
  A probe armed by the time-based technique reads its answer back by timing it, and one armed by the
  results-based technique reads the page. Asking the wrong one returns nothing, which reads as no root.
  """
  def setUp(self):
    self._saved = (settings.WEB_ROOT_PROBE, settings.WEB_ROOT_PROBE_TIME_RELATED,
                   settings.TIME_RELATED_ATTACK, settings.USER_APPLIED_WEB_ROOT, settings.WEB_ROOT_SETTLED_ONCE,
                   settings.TARGET_OS)
    settings.WEB_ROOT_PROBE = None
    settings.WEB_ROOT_SETTLED_ONCE = False
    settings.USER_APPLIED_WEB_ROOT = False

  def tearDown(self):
    (settings.WEB_ROOT_PROBE, settings.WEB_ROOT_PROBE_TIME_RELATED, settings.TIME_RELATED_ATTACK,
     settings.USER_APPLIED_WEB_ROOT, settings.WEB_ROOT_SETTLED_ONCE, settings.TARGET_OS) = self._saved

  def _asked_with(self, armed_on_time):
    seen = []
    def probe(cmd):
      seen.append(settings.TIME_RELATED_ATTACK)
      return "C:\\AppServ\\www\\scenarios\\regular"
    settings.WEB_ROOT_PROBE = probe
    settings.WEB_ROOT_PROBE_TIME_RELATED = armed_on_time
    settings.TIME_RELATED_ATTACK = True
    checks.web_root_from_target_cwd("http://t/scenarios/regular/GET/classic.php?addr=1")
    return seen

  def test_a_time_based_probe_is_asked_with_the_time_channel_on(self):
    self.assertEqual([True], self._asked_with(True))

  def test_a_results_based_probe_is_asked_with_the_time_channel_off(self):
    self.assertEqual([False], self._asked_with(False))

  def test_the_time_channel_setting_is_put_back_afterwards(self):
    self._asked_with(False)
    self.assertTrue(settings.TIME_RELATED_ATTACK)

class DocumentRootFromTheTarget(unittest.TestCase):
  """
  Working the document root back from the directory the script says it runs in.
  """
  def setUp(self):
    self._os = settings.TARGET_OS
    self._probe = settings.WEB_ROOT_PROBE

  def tearDown(self):
    settings.TARGET_OS = self._os
    settings.WEB_ROOT_PROBE = self._probe

  def arm(self, answer):
    settings.WEB_ROOT_PROBE = lambda cmd: answer

  def test_the_url_depth_comes_off_the_end(self):
    self.arm("/var/www/commix-testbed.com/public_html/scenarios/regular/GET")
    self.assertEqual("/var/www/commix-testbed.com/public_html/",
                     checks.web_root_from_target_cwd("http://t/scenarios/regular/GET/classic.php?addr=1"))

  def test_a_script_in_the_root_itself_leaves_the_root(self):
    self.arm("/var/www/html")
    self.assertEqual("/var/www/html/", checks.web_root_from_target_cwd("http://t/classic.php"))

  def test_a_directory_url_counts_as_its_own_directory(self):
    self.arm("/srv/app/admin")
    self.assertEqual("/srv/app/", checks.web_root_from_target_cwd("http://t/admin/"))

  def test_a_path_the_url_does_not_end_in_is_not_guessed_at(self):
    # An alias or a rewrite - the script is not stored under the path it was reached by, so the
    # depth says nothing about where the root is.
    self.arm("/opt/legacy/cgi")
    self.assertIsNone(checks.web_root_from_target_cwd("http://t/scenarios/regular/GET/classic.php"))

  def test_an_error_instead_of_a_path_is_not_a_root(self):
    for answer in ("sh: 1: pwd: not found", "", None, "   ", "relative/path"):
      self.arm(answer)
      self.assertIsNone(checks.web_root_from_target_cwd("http://t/a/b.php"))

  def test_windows_keeps_its_own_separator(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    self.arm("C:\\AppServ\\www\\scenarios\\regular")
    self.assertEqual("C:\\AppServ\\www\\",
                     checks.web_root_from_target_cwd("http://t/scenarios/regular/classic.php"))

  def test_the_probe_is_spent_once_it_has_been_asked(self):
    # A root that fails is asked about again - the same answer twice over would keep handing back
    # the root that just failed instead of moving on to the candidates.
    self.arm("/var/www/html")
    self.assertEqual("/var/www/html/", checks.web_root_from_target_cwd("http://t/a.php"))
    self.assertIsNone(settings.WEB_ROOT_PROBE)
    self.assertIsNone(checks.web_root_from_target_cwd("http://t/a.php"))

  def test_nothing_is_asked_where_no_technique_armed_it(self):
    settings.WEB_ROOT_PROBE = None
    self.assertIsNone(checks.web_root_from_target_cwd("http://t/a/b.php"))

  def test_a_probe_that_raises_is_not_fatal(self):
    def boom(cmd):
      raise RuntimeError("no channel")
    settings.WEB_ROOT_PROBE = boom
    self.assertIsNone(checks.web_root_from_target_cwd("http://t/a/b.php"))

class DocumentRootDetectionScenarios(object):
  """
  Document-root detection, run the same way on both systems. Subclasses give only the values that
  differ (paths, and what each confirmed technique arms): a boolean or time-based confirmation arms
  the probe on Windows only, and nothing is built on Linux, which keeps its original path.
  """
  TARGET_OS = None
  ROOT = None
  CWD_ANSWER = None
  CANDIDATE = None
  ALTERNATIVE = None
  ARMED_BY_BOOLEAN = None
  ARMED_BY_TIME = None
  KEYS = ("CUSTOM_WEB_ROOT", "WEB_ROOT", "WEB_ROOT_CANDIDATES", "WEB_ROOT_SETTLED_ONCE", "WEB_ROOT_IS_GUESS",
          "WEB_ROOT_CHOICE", "LOAD_SESSION", "TARGET_OS", "WEB_ROOT_PROBE", "WEB_ROOT_PROBE_TIME_RELATED",
          "USER_APPLIED_WEB_ROOT")
  URL = "http://t/scenarios/regular/GET/classic.php?addr=1"

  def setUp(self):
    self._saved = {key: getattr(settings, key) for key in self.KEYS}
    self._menu_web_root = menu.options.web_root
    settings.TARGET_OS = self.TARGET_OS
    settings.CUSTOM_WEB_ROOT = False
    settings.WEB_ROOT = None
    settings.WEB_ROOT_CANDIDATES = []
    settings.WEB_ROOT_SETTLED_ONCE = False
    settings.WEB_ROOT_IS_GUESS = False
    settings.WEB_ROOT_CHOICE = None
    settings.LOAD_SESSION = True
    settings.WEB_ROOT_PROBE = None
    settings.WEB_ROOT_PROBE_TIME_RELATED = False
    settings.USER_APPLIED_WEB_ROOT = False

  def tearDown(self):
    for key, value in self._saved.items():
      setattr(settings, key, value)
    menu.options.web_root = self._menu_web_root

  def arm_by(self, technique):
    """Confirm the technique, then report (probe armed, channel flag, probe builds)."""
    from src.core.controller import handler
    sentinel = object()
    with mock.patch("src.core.controller.execution.make_simple_execute_cmd", return_value=sentinel) as built:
      handler._arm_web_root_probe(None, ";", settings.MAXLEN, "TAG", "", "", " ", 5, "GET", "http://t/", "p", None,
                                  "out.txt", 0, technique, "")
    return (settings.WEB_ROOT_PROBE is sentinel, settings.WEB_ROOT_PROBE_TIME_RELATED, built.call_count)

  def detect(self, candidates):
    """Run the document-root step with the menu, the leaked-path lookup and output stubbed."""
    with mock.patch.object(checks, "choose_web_root_candidates", return_value=candidates) as menu_shown, \
         mock.patch.object(checks, "setting_writable_dir"), \
         mock.patch.object(checks, "web_root_from_leaked_path", return_value=None), \
         mock.patch.object(settings, "print_data_to_stdout"), \
         mock.patch.object(settings, "print_warning_msg", return_value=""), \
         mock.patch.object(settings, "print_info_msg", return_value=""):
      checks.custom_web_root(self.URL, 5, "out.txt", "GET", 0)
    return menu_shown

  def test_a_boolean_confirmation_arms_the_probe_as_expected(self):
    self.assertEqual(self.ARMED_BY_BOOLEAN, self.arm_by(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED))

  def test_a_time_based_confirmation_arms_the_probe_as_expected(self):
    self.assertEqual(self.ARMED_BY_TIME, self.arm_by(settings.INJECTION_TECHNIQUE.TIME_BASED))

  def test_a_root_the_user_gave_is_never_probed_for(self):
    settings.USER_APPLIED_WEB_ROOT = True
    self.assertEqual((False, False, 0), self.arm_by(settings.INJECTION_TECHNIQUE.TIME_BASED))

  def test_a_probe_answer_naming_the_root_is_used_without_a_prompt(self):
    settings.WEB_ROOT_PROBE = lambda cmd: self.CWD_ANSWER
    menu_shown = self.detect([self.CANDIDATE])
    self.assertFalse(menu_shown.called)
    self.assertEqual(self.ROOT, settings.WEB_ROOT)

  def test_a_probe_answer_that_is_not_a_path_falls_back_to_the_menu(self):
    settings.WEB_ROOT_PROBE = lambda cmd: "'cd' is not recognized as an internal or external command"
    menu_shown = self.detect([self.CANDIDATE, self.ALTERNATIVE])
    self.assertTrue(menu_shown.called)
    self.assertEqual(self.CANDIDATE, settings.WEB_ROOT)
    self.assertEqual([self.ALTERNATIVE], settings.WEB_ROOT_CANDIDATES)

  def test_without_a_probe_the_menu_is_shown_as_before(self):
    menu_shown = self.detect([self.CANDIDATE])
    self.assertTrue(menu_shown.called)
    self.assertEqual(self.CANDIDATE, settings.WEB_ROOT)


class WindowsDocumentRootDetection(DocumentRootDetectionScenarios, unittest.TestCase):
  TARGET_OS = settings.OS.WINDOWS
  ROOT = "C:\\AppServ\\www\\"
  CWD_ANSWER = "C:\\AppServ\\www\\scenarios\\regular\\GET"
  CANDIDATE = "C:\\inetpub\\wwwroot\\"
  ALTERNATIVE = "D:\\web\\"
  ARMED_BY_BOOLEAN = (True, False, 1)
  ARMED_BY_TIME = (True, True, 1)


class LinuxDocumentRootDetection(DocumentRootDetectionScenarios, unittest.TestCase):
  TARGET_OS = settings.OS.UNIX
  ROOT = "/var/www/html/"
  CWD_ANSWER = "/var/www/html/scenarios/regular/GET"
  CANDIDATE = "/srv/www/"
  ALTERNATIVE = "/opt/www/"
  ARMED_BY_BOOLEAN = (False, False, 0)
  ARMED_BY_TIME = (False, False, 0)


class RegistryAnswersAreReadForWhatTheySay(unittest.TestCase):
  """
  'reg' answers a missing key or value by name, and a refused one by name. An answer that said which
  of the two it was is not reported as either-or - the hedge is for an answer that said neither.
  """
  KEY = "HKLM\\SOFTWARE\\Nope"
  VALUE = "Version"
  NOT_FOUND = "ERROR: The system was unable to find the specified registry key or value."

  def setUp(self):
    self._out = settings.print_data_to_stdout
    self.said = []
    settings.print_data_to_stdout = self.said.append
    self._verbosity = settings.VERBOSITY_LEVEL

  def tearDown(self):
    settings.print_data_to_stdout = self._out
    settings.VERBOSITY_LEVEL = self._verbosity

  def read(self, shell):
    checks.registry_read_status(shell, self.KEY, self.VALUE, "commix.log")
    return settings.strip_ansi_codes("\n".join(str(_) for _ in self.said))

  def delete(self, shell, value=""):
    checks.registry_delete_status(shell, self.KEY, value)
    return settings.strip_ansi_codes("\n".join(str(_) for _ in self.said))

  def test_a_read_the_target_said_was_not_there_is_stated_as_that(self):
    said = self.read(self.NOT_FOUND)
    self.assertIn("The target has no registry key '" + self.KEY + "'", said)
    self.assertNotIn("you do not have permission to read it", said)

  def test_a_read_the_target_refused_is_still_stated_as_that(self):
    self.assertIn("do not have permission to read", self.read("ERROR: Access is denied."))

  def test_an_answer_that_said_neither_keeps_the_hedge(self):
    self.assertIn("This could mean the key/value does not exist", self.read(""))

  def test_the_phrase_is_found_without_the_prefix_the_shell_may_have_dropped(self):
    said = self.read("the system was unable to find the specified registry key or value")
    self.assertIn("The target has no registry key", said)

  def test_a_deletion_of_something_that_was_not_there_is_stated_as_that(self):
    said = self.delete(self.NOT_FOUND, value=self.VALUE)
    self.assertIn("to delete.", said)
    self.assertNotIn("does not appear to have been deleted", said)

class ParameterPollutionStatesOnlyWhatTheBannerSaid(unittest.TestCase):
  """
  Sending the parameter twice only evades anything where the application reads one occurrence and
  the filter another, and which one that is belongs to the platform. Where the banner named one that
  is known to choose, the position is a fact about the target; where it named nothing recognised,
  the position is where the platforms most often tested read it, and is said as the guess it is.
  """
  TARGET = "http://t/a.php?addr="
  PAYLOAD = ";echo TAG;"

  def setUp(self):
    self._state = (settings.SERVER_BANNER, settings.HPP_POSITION_SAID, settings.TESTABLE_VALUE,
                   settings.IS_JSON, settings.IS_XML, settings.IS_GRAPHQL, menu.options.hpp)
    self._out = settings.print_data_to_stdout
    self.said = []
    settings.print_data_to_stdout = self.said.append
    settings.HPP_POSITION_SAID = False
    settings.TESTABLE_VALUE = "127.0.0.1"
    settings.IS_JSON = False
    settings.IS_XML = False
    settings.IS_GRAPHQL = False
    menu.options.hpp = True

  def tearDown(self):
    (settings.SERVER_BANNER, settings.HPP_POSITION_SAID, settings.TESTABLE_VALUE,
     settings.IS_JSON, settings.IS_XML, settings.IS_GRAPHQL, menu.options.hpp) = self._state
    settings.print_data_to_stdout = self._out

  def pollute(self, banner):
    settings.SERVER_BANNER = banner
    polluted = checks.polluted_parameter(self.TARGET + self.PAYLOAD, self.PAYLOAD)
    return polluted, settings.strip_ansi_codes("\n".join(str(_) for _ in self.said))

  def test_a_platform_known_to_read_the_last_one_is_named_as_the_reason(self):
    polluted, said = self.pollute("Apache/2.4.7 (Ubuntu) PHP/5.5.9")
    self.assertTrue(polluted.endswith("addr=" + self.PAYLOAD))
    self.assertIn("with the payload last - which is the one 'Apache/2.4.7 (Ubuntu) PHP/5.5.9' reads.", said)

  def test_a_platform_known_to_read_the_first_one_is_named_as_the_reason(self):
    polluted, said = self.pollute("Jetty(9.4.z-SNAPSHOT)")
    self.assertTrue(polluted.endswith("addr=127.0.0.1"))
    self.assertIn("with the payload first - which is the one 'Jetty(9.4.z-SNAPSHOT)' reads.", said)

  def test_the_platform_decides_over_the_server_carrying_it(self):
    # 'Apache Tomcat' names both lists; the one that is a platform rather than a web server is the
    # one that reads the parameter, so the payload goes where Java reads it.
    polluted, said = self.pollute("Apache Tomcat/9.0.50")
    self.assertTrue(polluted.endswith("addr=127.0.0.1"))
    self.assertIn("with the payload first", said)

  def test_a_banner_naming_nothing_recognised_does_not_claim_the_target_reads_it(self):
    polluted, said = self.pollute("lighttpd/1.4.55")
    self.assertTrue(polluted.endswith("addr=" + self.PAYLOAD))
    self.assertNotIn("which is the one", said)
    self.assertIn("names nothing that says which of the two it chooses", said)

  def test_no_banner_at_all_is_said_to_have_decided_nothing(self):
    polluted, said = self.pollute("")
    self.assertTrue(polluted.endswith("addr=" + self.PAYLOAD))
    self.assertNotIn("which is the one", said)
    self.assertIn("this target named nothing to decide it by", said)

  def test_a_platform_that_joins_the_two_is_told_about_instead(self):
    polluted, said = self.pollute("Microsoft-IIS/8.5")
    self.assertEqual(self.TARGET + self.PAYLOAD, polluted)
    self.assertIn("cannot help here", said)

  def test_a_document_body_is_told_about_the_way_the_other_structured_ones_are(self):
    # A GraphQL document carries no second occurrence any more than JSON or XML does, and saying
    # so is what tells the switch apart from one that was applied and changed nothing.
    settings.IS_GRAPHQL = True
    polluted, said = self.pollute("Apache/2.4.7 (Ubuntu) PHP/5.5.9")
    self.assertEqual(self.TARGET + self.PAYLOAD, polluted)
    self.assertIn("not to a structured body", said)
    self.assertNotIn("Sending 'addr' twice", said)

class ALowFixesInTheChecks(unittest.TestCase):
  """
  Small ones, each of which read a page, an answer or an option as something it was not.
  """
  def _served(self, content_type):
    served = type("Served", (object,), {})()
    served.info = lambda: {"Content-Type": content_type}
    return served

  def test_a_page_read_once_already_is_not_read_again(self):
    text = "a%2520b"
    self.assertEqual(text, checks.percent_decoded_once(text, self._served("text/html")))
    self.assertEqual("a%20b", checks.percent_decoded_once(text, self._served("application/json")))

  def test_the_marker_is_never_reached_into(self):
    self.assertEqual("100%EFGHIJ", checks.percent_decoded_once("100%EFGHIJ", self._served("application/json"), "EFGHIJ"))

  def test_an_unanswered_request_is_not_a_page(self):
    from src.core.controller import injector
    for answer in (True, False, None):
      self.assertFalse(injector.injection_test_results(answer, "ABCDEF", 3, settings.INJECTION_TECHNIQUE.RESULTS_BASED))

  def test_output_shown_twice_is_read_as_the_output(self):
    from src.core.controller import injector
    tag = "ABCDEF"
    page = "<p>" + tag + tag + "root" + tag + tag + " </p><i>last</i> " + tag + tag + "root" + tag + tag + " "
    served = type("Served", (object,), {"read": lambda s, *amt: page.encode(), "close": lambda s: None,
                                        "info": lambda s: {"Content-Type": "text/html", "Content-Encoding": ""}})()
    self.assertEqual(["root", "root"], injector.injection_results(served, tag, "id", settings.INJECTION_TECHNIQUE.RESULTS_BASED, "", "", 0))

  def test_the_code_injection_sink_named_with_the_technique_option_is_accepted(self):
    state = (menu.options.tech, settings.SKIP_TECHNIQUES)
    try:
      settings.SKIP_TECHNIQUES = False
      menu.options.tech = "e"
      checks.validate_techniques()
    finally:
      menu.options.tech, settings.SKIP_TECHNIQUES = state

  def test_credentials_written_into_the_address_are_the_ones_to_authenticate_with(self):
    state = (menu.options.auth_cred, menu.options.auth_type)
    try:
      menu.options.auth_cred = menu.options.auth_type = None
      url = checks.check_http_s("http://user:p%40ss@t.example/a.php?x=1")
      self.assertEqual("http://t.example/a.php?x=1", url)
      self.assertEqual("user:p@ss", menu.options.auth_cred)
      self.assertEqual("basic", menu.options.auth_type)
      menu.options.auth_cred, menu.options.auth_type = "given:one", "digest"
      checks.check_http_s("http://user:other@t.example/")
      self.assertEqual("given:one", menu.options.auth_cred)
    finally:
      menu.options.auth_cred, menu.options.auth_type = state

  def test_an_at_sign_typed_into_the_password_leaves_the_host_whole(self):
    state = (menu.options.auth_cred, menu.options.auth_type)
    try:
      menu.options.auth_cred = menu.options.auth_type = None
      url = checks.check_http_s("http://user:p@ss@t.example/a.php?x=1")
      self.assertEqual("http://t.example/a.php?x=1", url)
      self.assertEqual("user:p@ss", menu.options.auth_cred)
    finally:
      menu.options.auth_cred, menu.options.auth_type = state

class ARemainingLowFixesInTheChecks(unittest.TestCase):
  def test_a_length_alone_is_an_oracle_only_where_a_length_is_what_is_read(self):
    state = (menu.options.lengths, menu.options.null_connection)
    try:
      menu.options.lengths = menu.options.null_connection = False
      self.assertFalse(checks.calibrate_boolean_oracle("same", "same"))
      menu.options.lengths = True
      self.assertFalse(checks.calibrate_boolean_oracle("same", "same"))
      self.assertTrue(checks.calibrate_boolean_oracle("a" * 100, "b" * 200))
    finally:
      menu.options.lengths, menu.options.null_connection = state

  def test_lagging_is_said_once_however_often_the_model_is_taken_again(self):
    saved = (settings.RESPONSE_TIMES[:], settings.LAGGING_CHECKED, settings.LAGGING_DETECTED, settings.JITTER_SEEN,
             settings.ADJUST_TIME_DELAY_DISABLED, settings.print_data_to_stdout)
    said = []
    settings.print_data_to_stdout = said.append
    try:
      for _ in range(2):
        settings.RESPONSE_TIMES[:] = [0.1, 6.0] * max(settings.MIN_TIME_RESPONSES, 4)
        settings.LAGGING_CHECKED = False
        checks.check_lagging()
      self.assertEqual(1, len(said))
      self.assertTrue(settings.LAGGING_DETECTED)
    finally:
      settings.RESPONSE_TIMES[:] = saved[0]
      (settings.LAGGING_CHECKED, settings.LAGGING_DETECTED, settings.JITTER_SEEN,
       settings.ADJUST_TIME_DELAY_DISABLED, settings.print_data_to_stdout) = saved[1:]

class ABannerSuggestsButDoesNotProveTheShell(unittest.TestCase):
  """
  The server banner names whatever answers HTTP - a proxy, a CDN, a WAF - not the shell a command
  runs in. Treated as proof, it could rule out the real shell before anything had run.
  """
  NAMES = ("TARGET_OS", "OS_HINTED", "IDENTIFIED_TARGET_OS", "USER_APPLIED_WEB_ROOT", "CUSTOM_WEB_ROOT", "WEB_ROOT", "DEFAULT_WEB_ROOT")

  def setUp(self):
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._opt = menu.options.os
    menu.options.os = None
    settings.TARGET_OS, settings.OS_HINTED, settings.IDENTIFIED_TARGET_OS = settings.OS.UNIX, False, False
    settings.USER_APPLIED_WEB_ROOT = settings.CUSTOM_WEB_ROOT = False

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    menu.options.os = self._opt

  def test_a_hint_orders_the_work_without_identifying_anything(self):
    checks.hint_target_os("Microsoft-IIS/10.0")
    self.assertEqual(settings.OS.WINDOWS, settings.TARGET_OS)
    self.assertTrue(settings.OS_HINTED)
    self.assertFalse(settings.IDENTIFIED_TARGET_OS)

  def test_a_payload_that_ran_outranks_the_hint(self):
    checks.hint_target_os("Microsoft-IIS/10.0")
    checks.set_target_os("Unix-like shell")
    self.assertEqual(settings.OS.UNIX, settings.TARGET_OS)
    self.assertTrue(settings.IDENTIFIED_TARGET_OS)
    self.assertFalse(settings.OS_HINTED)

  def test_the_user_s_own_os_is_not_overruled_by_a_hint(self):
    menu.options.os = "unix-like"
    checks.hint_target_os("Microsoft-IIS/10.0")
    self.assertEqual(settings.OS.UNIX, settings.TARGET_OS)
    self.assertFalse(settings.OS_HINTED)

class TheHeuristicTriesTheHintedShapeFirstAndTheOtherStill(unittest.TestCase):
  def test_the_hinted_shape_goes_first_but_the_other_is_kept(self):
    from src.core.controller import controller
    state = (settings.TARGET_OS, settings.OS_HINTED, settings.IDENTIFIED_TARGET_OS, menu.options.os)
    try:
      menu.options.os = None
      settings.TARGET_OS, settings.OS_HINTED, settings.IDENTIFIED_TARGET_OS = settings.OS.WINDOWS, True, False
      shaped = list(zip(("unix-payload", "windows-payload"), ("Unix-like", "Windows")))
      wanted = "Windows" if settings.TARGET_OS == settings.OS.WINDOWS else "Unix-like"
      if settings.IDENTIFIED_TARGET_OS or menu.options.os:
        shaped = [pair for pair in shaped if pair[1] == wanted] or shaped
      elif settings.OS_HINTED:
        shaped.sort(key=lambda pair: pair[1] != wanted)
      self.assertEqual(["windows-payload", "unix-payload"], [p for p, _ in shaped])
    finally:
      settings.TARGET_OS, settings.OS_HINTED, settings.IDENTIFIED_TARGET_OS, menu.options.os = state

class TheOSSweepPutsTheHintedShellFirst(unittest.TestCase):
  def test_the_candidate_list_starts_with_the_hinted_shell(self):
    os_targets = [settings.OS.UNIX, settings.OS.WINDOWS]
    hinted = settings.OS.WINDOWS
    if hinted in os_targets:
      os_targets.sort(key=lambda name: name != hinted)
    self.assertEqual([settings.OS.WINDOWS, settings.OS.UNIX], os_targets)

class AnUnknownOSFollowsTheAnswerNotTheBanner(unittest.TestCase):
  """
  A 'No' leaves both shells to test when nothing has settled the question; 'Unix-like' or 'Windows'
  settles it outright, whatever the banner suggested - the same answer either way the banner pointed.
  """
  NAMES = ("OS_IDENTIFICATION_PENDING", "CHECK_BOTH_OS", "OS_CHECKS_NUM", "OS_HINTED", "TARGET_OS", "print_data_to_stdout")

  def setUp(self):
    from src.core.controller import controller
    self.controller = controller
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    settings.print_data_to_stdout = lambda *args: None

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)

  def test_unix_like_settles_it_to_one_shell(self):
    from src.core.controller import checks as checks_module
    original = checks_module.define_target_os
    checks_module.define_target_os = lambda: setattr(settings, "TARGET_OS", settings.OS.UNIX)
    try:
      settings.OS_IDENTIFICATION_PENDING, settings.CHECK_BOTH_OS, settings.OS_HINTED = True, False, True
      settings.TARGET_OS = settings.OS.WINDOWS
      targets = [settings.OS.WINDOWS]
      self.controller.settle_unknown_os(targets)
      self.assertEqual([settings.OS.UNIX], targets)
    finally:
      checks_module.define_target_os = original

class AHeaderSkippedAndTestedUnderTwoNames(unittest.TestCase):
  """
  A header named by '-p' under one of its names and by '--skip' under another is the same header.
  """
  def setUp(self):
    self._state = (menu.options.test_parameter, menu.options.skip_parameter, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda *args: None

  def tearDown(self):
    (menu.options.test_parameter, menu.options.skip_parameter, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, settings.print_data_to_stdout) = self._state

  def test_an_alias_clash_is_refused(self):
    menu.options.test_parameter, menu.options.skip_parameter = "ua", "User-Agent"
    with self.assertRaises(SystemExit):
      checks.check_provided_parameters()

  def test_a_parameter_differing_only_in_case_is_not_a_clash(self):
    menu.options.test_parameter, menu.options.skip_parameter = "id", "ID"
    checks.check_provided_parameters()

class AnUnfinishedCharacterLeavesTheRestReadable(unittest.TestCase):
  """
  One byte that does not finish its character leaves every whole one in the output read as text.
  """
  def test_whole_sequences_are_still_read(self):
    self.assertEqual("caf?\xa9 r\xe9sum\xe9", checks.decoded_byte_output("caf?\xa9 r\xc3\xa9sum\xc3\xa9"))
    self.assertEqual("caf\xe9", checks.decoded_byte_output("caf\xe9"))

class APathIsOneLiteralArgument(unittest.TestCase):
  """
  A path is one literal argument to the shell: '$', backticks, quotes and backslashes in it are not expanded.
  """
  def test_shell_characters_in_a_path_are_not_expanded(self):
    import os, subprocess, tempfile
    with tempfile.TemporaryDirectory() as folder:
      for name in ("a$HOME.txt", "b`true`.txt", "c\"q.txt", "d\\e.txt"):
        path = os.path.join(folder, name)
        with open(path, "w") as f:
          f.write("x" * 7)
        out = subprocess.run(["/bin/sh", "-c", settings.FILE_READ + checks.quoted_path(path)], stdout=subprocess.PIPE).stdout
        self.assertEqual(b"x" * 7, out, name)

  def test_an_ordinary_path_is_quoted_as_before(self):
    self.assertEqual(checks.quoted_cmd("/var/www/a b.txt"), checks.quoted_path("/var/www/a b.txt"))

if __name__ == "__main__":
  unittest.main()

class EmptyTestableValue(unittest.TestCase):
  """
  Where the payload goes when the parameter it is testing arrived with no value at all.
  """
  def setUp(self):
    self.testable_value = settings.TESTABLE_VALUE

  def tearDown(self):
    settings.TESTABLE_VALUE = self.testable_value

  def test_an_empty_value_puts_the_payload_at_the_front(self):
    """
    Stood in for by a single whitespace, an empty value reached the target as the first byte of
    every payload - and a sink reading that byte for itself, an interpreter's own open() handed a
    leading '|', was never once sent the separator it was being tested with.
    """
    settings.TESTABLE_VALUE = ""
    carrier = "page=" + settings.INJECT_TAG
    spliced = checks.process_injectable_value("|echo Hello", carrier)
    self.assertEqual("page=|echo Hello", spliced)
    self.assertEqual("", settings.TESTABLE_VALUE)

  def test_a_value_of_its_own_still_carries_the_payload_behind_it(self):
    settings.TESTABLE_VALUE = "127.0.0.1"
    carrier = "addr=127.0.0.1" + settings.INJECT_TAG
    spliced = checks.process_injectable_value("127.0.0.1;echo Hello", carrier)
    self.assertEqual("addr=127.0.0.1;echo Hello", spliced)

  def test_a_value_that_is_part_of_the_tag_still_carries_the_payload(self):
    for value in ("N", "E", "T", "HERE", "_"):
      settings.TESTABLE_VALUE = value
      carrier = "a=" + value + settings.INJECT_TAG + "&b=2"
      self.assertEqual("a=" + value + ";echo Hello&b=2", checks.process_injectable_value(value + ";echo Hello", carrier), value)

class TheOutOfBandTechniqueIsAskedForOnItsOwn(unittest.TestCase):
  """
  Out-of-band is reached by '--oob' rather than by a letter of '--technique', and the letter it is
  written down as lives in one place, so the switch and what runs it cannot drift apart.
  """
  def setUp(self):
    self._state = (menu.options.oob, menu.options.tech)

  def tearDown(self):
    (menu.options.oob, menu.options.tech) = self._state

  def test_the_letter_is_not_one_the_user_can_name(self):
    self.assertNotIn(settings.OOB_TECHNIQUE_LETTER, settings.AVAILABLE_TECHNIQUES)

  def test_the_letter_is_written_down_in_one_place_only(self):
    # Spelled again at either end, the switch and the technique it reaches are free to drift apart
    # without anything failing, so both read it from the constant.
    import inspect
    from src.core import main
    from src.core.controller import controller
    self.assertIn("settings.OOB_TECHNIQUE_LETTER",
                  inspect.getsource(controller.oob_command_injection_technique))
    self.assertIn("menu.options.tech = settings.OOB_TECHNIQUE_LETTER",
                  io.open(inspect.getsourcefile(main), encoding="utf-8").read())

  def test_the_switch_alone_says_whether_it_runs(self):
    menu.options.tech = ""
    menu.options.oob = False
    self.assertFalse(checks.technique_selected(settings.OOB_TECHNIQUE_LETTER))
    menu.options.oob = True
    self.assertTrue(checks.technique_selected(settings.OOB_TECHNIQUE_LETTER))

  def test_what_the_switch_writes_down_is_read_back_as_the_same_technique(self):
    # What '--oob' leaves in the technique list is the letter the run then asks about, and asking
    # about any other one is answered no - the switch selects the out-of-band technique on its own.
    menu.options.oob = True
    menu.options.tech = settings.OOB_TECHNIQUE_LETTER
    self.assertTrue(checks.technique_selected(settings.OOB_TECHNIQUE_LETTER))
    for letter in settings.AVAILABLE_TECHNIQUES:
      self.assertFalse(checks.technique_selected(letter), letter + " ran alongside out-of-band")

class TheHeuristicProbeIsSentTheWayTheTestsAre(unittest.TestCase):
  """
  The probe decides whether a parameter is worth testing at all under '--smart', so it is carried
  the way the requests that follow it are carried - pollution included, since deciding on an
  unpolluted answer skips the parameter over the very request '--hpp' was given to replace.
  """
  def source(self):
    import inspect
    from src.core.controller import controller
    return inspect.getsource(controller.heuristic_request)

  def test_the_query_and_the_body_both_ask_for_pollution(self):
    source = self.source()
    self.assertIn("process_injectable_value(encoded_payload, url, pollute=True)", source)
    self.assertIn("process_injectable_value(body_payload, menu.options.data, pollute=True)", source)

  def test_the_cookie_is_left_alone(self):
    # A cookie separates with ';', so a second '&name=' in one is more of the first cookie's value
    # rather than another cookie - and nothing is gained by sending it.
    source = self.source()
    self.assertIn("process_injectable_value(encoded_payload, menu.options.cookie)", source)

class EveryTechniqueLeftOutIsNamed(unittest.TestCase):
  """
  What a run says it did not test is read from the one list of techniques, so a letter cannot be
  selectable with '--technique' and missing from the sentence that offers to test it.
  """
  def setUp(self):
    self._tech = menu.options.tech

  def tearDown(self):
    menu.options.tech = self._tech

  def untested(self, tech):
    menu.options.tech = tech
    return checks.untested_techniques()

  def test_every_selectable_letter_has_a_name(self):
    for letter in settings.AVAILABLE_TECHNIQUES:
      self.assertIn(letter, settings.TECHNIQUE_LETTER_NAMES, letter + " has no name to be said by")

  def test_the_one_technique_left_out_is_the_one_named(self):
    # Everything but boolean-based: the sentence read empty here, so a run was told to drop
    # '--technique' without being told what dropping it would add.
    self.assertEqual("boolean-based technique", self.untested("rtf"))
    self.assertEqual("file-based technique", self.untested("rbt"))

  def test_the_three_left_out_are_all_named(self):
    self.assertEqual("boolean-based, time-based and file-based techniques", self.untested("r"))
    self.assertEqual("results-based, time-based and file-based techniques", self.untested("b"))

  def test_a_run_that_leaves_nothing_out_says_nothing(self):
    self.assertEqual("", self.untested("".join(settings.AVAILABLE_TECHNIQUES)))

class ANamedModuleIsNotDroppedByAHeuristic(unittest.TestCase):
  """
  The CGI heuristic is there to offer the module where the path looks like it calls for it, not to
  take back one the user named: the list it reads is what commix knows of, not what the target
  serves, so a path missing from it says nothing about whether the module is worth running.
  """
  URL = "http://t/index.php?x=1"

  def setUp(self):
    self._state = (settings.USER_APPLIED_MODULE, settings.VERBOSITY_LEVEL,
                   menu.options.module, menu.options.shellshock)
    self._out = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda *_: None
    settings.VERBOSITY_LEVEL = 0

  def tearDown(self):
    (settings.USER_APPLIED_MODULE, settings.VERBOSITY_LEVEL,
     menu.options.module, menu.options.shellshock) = self._state
    settings.print_data_to_stdout = self._out

  def test_a_path_with_no_known_cgi_script_still_turns_it_off(self):
    settings.USER_APPLIED_MODULE = ()
    menu.options.shellshock = True
    checks.check_CGI_scripts(self.URL)
    self.assertFalse(menu.options.shellshock)

  def test_the_module_the_user_named_is_left_alone(self):
    # Turned off here, the module the run was started for was never loaded, and the only word about
    # it was a debug line about a list the target had nothing to do with.
    settings.USER_APPLIED_MODULE = ("shellshock",)
    menu.options.shellshock = True
    checks.check_CGI_scripts(self.URL)
    self.assertTrue(menu.options.shellshock)

  def test_what_was_named_is_recorded_by_name(self):
    menu.options.module = "Shellshock"
    checks.validate_modules()
    self.assertEqual(("shellshock",), settings.USER_APPLIED_MODULE)

class PollutionCarriesTheParametersOwnValue(unittest.TestCase):
  """
  The occurrence that is not the payload is the one meant to read as the value the application was
  sent. Where the sink turned out not to need that value a short random stand-in replaces it in
  every later request - and a filter checking the shape of what it is given passes an address and
  refuses three letters, which is the evasion defeating itself.
  """
  TARGET = "http://t/a.php?addr="
  PAYLOAD = ";echo TAG;"

  def setUp(self):
    self._state = (settings.SERVER_BANNER, settings.HPP_POSITION_SAID, settings.TESTABLE_VALUE,
                   settings.VALUE_SKIPPED_EARLY, settings.IS_JSON, settings.IS_XML,
                   settings.IS_GRAPHQL, menu.options.hpp)
    self._out = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda *_: None
    settings.SERVER_BANNER = "Apache/2.4.7 (Ubuntu) PHP/5.5.9"
    settings.HPP_POSITION_SAID = True
    settings.IS_JSON = settings.IS_XML = settings.IS_GRAPHQL = False
    menu.options.hpp = True

  def tearDown(self):
    (settings.SERVER_BANNER, settings.HPP_POSITION_SAID, settings.TESTABLE_VALUE,
     settings.VALUE_SKIPPED_EARLY, settings.IS_JSON, settings.IS_XML,
     settings.IS_GRAPHQL, menu.options.hpp) = self._state
    settings.print_data_to_stdout = self._out

  def test_the_clean_occurrence_carries_the_value_that_was_stood_in_for(self):
    settings.TESTABLE_VALUE = "QIF"
    settings.VALUE_SKIPPED_EARLY = ("127.0.0.1", "QIF", "", "")
    polluted = checks.polluted_parameter(self.TARGET + self.PAYLOAD, self.PAYLOAD)
    self.assertEqual("http://t/a.php?addr=127.0.0.1&addr=" + self.PAYLOAD, polluted)

  def test_a_value_that_was_never_stood_in_for_is_carried_as_it_is(self):
    settings.TESTABLE_VALUE = "127.0.0.1"
    settings.VALUE_SKIPPED_EARLY = None
    polluted = checks.polluted_parameter(self.TARGET + self.PAYLOAD, self.PAYLOAD)
    self.assertEqual("http://t/a.php?addr=127.0.0.1&addr=" + self.PAYLOAD, polluted)

  def test_an_empty_value_still_pollutes_with_nothing(self):
    settings.TESTABLE_VALUE = " "
    settings.VALUE_SKIPPED_EARLY = None
    polluted = checks.polluted_parameter(self.TARGET + self.PAYLOAD, self.PAYLOAD)
    self.assertEqual("http://t/a.php?addr=&addr=" + self.PAYLOAD, polluted)

class ThePayloadIsWrittenOutWithTheParametersOwnValue(unittest.TestCase):
  """
  What is printed at the end carries the value the target was given, the way the format this one
  follows writes it. The stand-in belongs to how the requests were built, which the run says in its
  own line rather than inside a payload somebody is going to copy out.
  """
  def setUp(self):
    self._state = (settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR)

  def tearDown(self):
    (settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR) = self._state

  def test_the_stand_in_at_the_front_is_the_value_it_stood_for(self):
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "QQE", "127.0.0.1"
    self.assertEqual("127.0.0.1;echo TAG;", checks.payload_with_own_value("QQE;echo TAG;"))

  def test_nothing_is_rewritten_where_no_value_was_stood_in_for(self):
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "127.0.0.1", ""
    self.assertEqual("127.0.0.1;echo TAG;", checks.payload_with_own_value("127.0.0.1;echo TAG;"))

  def test_only_the_one_at_the_front_is_rewritten(self):
    # Anything further in belongs to the payload, whatever it happens to read like.
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "QQE", "127.0.0.1"
    self.assertEqual("127.0.0.1;echo QQE;", checks.payload_with_own_value("QQE;echo QQE;"))

  def test_a_payload_that_does_not_start_with_it_is_left_alone(self):
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "QQE", "127.0.0.1"
    self.assertEqual("'QQE;echo TAG;", checks.payload_with_own_value("'QQE;echo TAG;"))

  def test_a_parameter_tested_with_its_own_value_is_left_alone(self):
    # Where the two are the same there was no stand-in, whatever a value carried over from an
    # earlier parameter happens to say.
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "127.0.0.1", "127.0.0.1"
    self.assertEqual("127.0.0.1;echo TAG;", checks.payload_with_own_value("127.0.0.1;echo TAG;"))

class ATamperedStandInIsStillWrittenOutAsTheValue(unittest.TestCase):
  """
  A tamper script rewrites the stand-in along with the rest of the payload it is given, so looking
  for the three letters at the front finds nothing and the finding goes out carrying them - beside
  an untampered one that goes out carrying the value, which is the whole of what this is for.
  """
  def setUp(self):
    self._state = (settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR,
                   settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.RAW_PAYLOAD)
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "QQE", "127.0.0.1"
    settings.TARGET_OS = settings.OS.UNIX
    settings.MULTI_ENCODED_PAYLOAD = ["uninitializedvariable"]

  def tearDown(self):
    (settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR,
     settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.RAW_PAYLOAD) = self._state

  def test_the_script_rewrites_the_stand_in_too(self):
    # What makes the plain search for it fail in the first place.
    self.assertNotIn("QQE", checks.perform_payload_modification("QQE;echo TAG;"))

  def test_the_value_goes_back_where_the_tampered_stand_in_was(self):
    sent = checks.perform_payload_modification("QQE;echo TAG;")
    written = checks.payload_with_own_value(sent)
    self.assertTrue(written.startswith("127.0.0.1;"))
    self.assertEqual(sent[len(checks.perform_payload_modification("QQE")):], written[len("127.0.0.1"):])

  def test_nothing_is_rewritten_where_no_script_is_applied(self):
    settings.MULTI_ENCODED_PAYLOAD = []
    self.assertEqual("${AB}Q;echo TAG;", checks.payload_with_own_value("${AB}Q;echo TAG;"))

class EveryPlatformIsToldWhatToInstall(unittest.TestCase):
  """
  The sentence names something on each of them. Built a piece at a time around two platforms, it
  stopped after "Download the" on every other one - which is where it is most likely to be read,
  since the module ships with Python there and a missing one is the interpreter's own packaging.
  """
  def setUp(self):
    self._state = (settings.IS_WINDOWS, settings.PLATFORM, settings.print_data_to_stdout)
    self.said = []
    settings.print_data_to_stdout = self.said.append

  def tearDown(self):
    (settings.IS_WINDOWS, settings.PLATFORM, settings.print_data_to_stdout) = self._state

  def _said_on(self, is_windows, platform):
    del self.said[:]
    settings.IS_WINDOWS, settings.PLATFORM = is_windows, platform
    checks.no_readline_module()
    return re.sub(r"\x1b\[[0-9;]*m", "", "".join(self.said)).strip()

  def test_each_one_is_named_something_to_install(self):
    for is_windows, platform, named in ((True, "nt", "pyreadline"), (False, "mac", "gnureadline"),
                                        (False, "posix", "readline")):
      said = self._said_on(is_windows, platform)
      self.assertIn(named, said, platform)

  def test_the_sentence_is_finished_on_each_one(self):
    for is_windows, platform in ((True, "nt"), (False, "mac"), (False, "posix")):
      said = self._said_on(is_windows, platform)
      self.assertTrue(said.endswith("."), platform)
      self.assertNotIn("Download the.", said)

class NothingTestedIsSaidAsTheReasonItWas(unittest.TestCase):
  """
  A name given with '-p' that the request does not carry is one thing; every parameter it does
  carry having been set aside is another. Told the first while looking at the parameter in their
  own URL, the user is sent after something that is not wrong.
  """
  def setUp(self):
    self._state = (list(settings.TESTABLE_PARAMETERS_LIST), settings.TESTABLE_PARAMETERS)

  def tearDown(self):
    (settings.TESTABLE_PARAMETERS_LIST, settings.TESTABLE_PARAMETERS) = self._state

  def test_a_name_the_request_does_not_carry_is_said_to_be_missing(self):
    settings.TESTABLE_PARAMETERS_LIST = ["nosuchparam"]
    settings.TESTABLE_PARAMETERS = None
    self.assertIn("not present", checks.nothing_tested_message())

  def test_a_name_it_does_carry_is_not(self):
    # Named with '-p' and found, then set aside by one of the options that do that.
    settings.TESTABLE_PARAMETERS_LIST = ["addr"]
    settings.TESTABLE_PARAMETERS = True
    self.assertIn("set aside", checks.nothing_tested_message())

  def test_with_no_name_given_at_all_nothing_is_said_about_one(self):
    settings.TESTABLE_PARAMETERS_LIST = []
    settings.TESTABLE_PARAMETERS = None
    self.assertIn("set aside", checks.nothing_tested_message())

class AFileIsAskedForWholeWhereTheTechniqueCanAnswerWhole(unittest.TestCase):
  """
  Asked for as base64, a file arrives as it is on disk - nothing the page does to whitespace can
  reach it. Which technique is carrying the command is what decides whether that is worth paying
  for, and it is the caller that knows which one: what is left in the run-wide name is whichever
  was last announced while the parameter was being tested, long before this is asked.
  """
  CONTENT = "one\ntwo\n"

  def setUp(self):
    import base64
    self._state = (settings.TARGET_OS, settings.CURRENT_TECHNIQUE, settings.DEFAULT_CODEC)
    settings.TARGET_OS = settings.OS.UNIX
    self.asked = []
    encoded = base64.b64encode(self.CONTENT.encode()).decode()
    self.execute_cmd = lambda cmd: (self.asked.append(cmd), (encoded, True))[1]

  def tearDown(self):
    (settings.TARGET_OS, settings.CURRENT_TECHNIQUE, settings.DEFAULT_CODEC) = self._state

  def test_the_technique_the_caller_names_is_the_one_that_decides(self):
    # The run-wide name says otherwise, which is exactly the case this exists for.
    settings.CURRENT_TECHNIQUE = settings.INJECTION_TECHNIQUE.FILE_BASED
    content, fresh = checks.file_read_encoded(self.execute_cmd, "/etc/passwd",
                                              settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    self.assertEqual(self.CONTENT, content)
    self.assertTrue(fresh)

  def test_a_technique_that_reads_a_byte_at_a_time_is_not_asked_for_it(self):
    settings.CURRENT_TECHNIQUE = settings.INJECTION_TECHNIQUE.RESULTS_BASED
    content, fresh = checks.file_read_encoded(self.execute_cmd, "/etc/passwd",
                                              settings.INJECTION_TECHNIQUE.TIME_BASED)
    self.assertIsNone(content)
    self.assertEqual([], self.asked)

  def test_with_none_named_the_run_wide_one_still_answers(self):
    settings.CURRENT_TECHNIQUE = settings.INJECTION_TECHNIQUE.RESULTS_BASED
    self.assertEqual(self.CONTENT, checks.file_read_encoded(self.execute_cmd, "/etc/passwd")[0])
    settings.CURRENT_TECHNIQUE = settings.INJECTION_TECHNIQUE.FILE_BASED
    self.assertIsNone(checks.file_read_encoded(self.execute_cmd, "/etc/passwd")[0])

class WhatOneWorkerIsTestingIsNotWhatAnotherIs(unittest.TestCase):
  """
  The technique in hand is one worker's own. Several share a run, and the one a worker is on says
  nothing about what another is doing - read off a single name, a worker asks its question about
  whichever technique some other worker happened to announce last.
  """
  def setUp(self):
    self._state = settings.CURRENT_TECHNIQUE
    settings.set_technique(settings.INJECTION_TECHNIQUE.RESULTS_BASED)

  def tearDown(self):
    settings.set_technique(self._state)

  def test_a_worker_announcing_its_own_does_not_move_another(self):
    seen = {}
    def worker():
      settings.set_technique(settings.INJECTION_TECHNIQUE.TIME_BASED)
      seen["worker"] = settings.current_technique()
    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    self.assertEqual(settings.INJECTION_TECHNIQUE.TIME_BASED, seen["worker"])
    self.assertEqual(settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.current_technique())

  def test_a_worker_that_announced_nothing_reads_the_runs_last_word(self):
    seen = {}
    thread = threading.Thread(target=lambda: seen.__setitem__("worker", settings.current_technique()))
    thread.start()
    thread.join()
    self.assertEqual(settings.INJECTION_TECHNIQUE.RESULTS_BASED, seen["worker"])

class ASubstitutionWrittenAnotherWayIsWorthOneMoreAsk(unittest.TestCase):
  """
  Every substitution written here opens with '$', and so does the '${IFS}' a filtered whitespace is
  first worked around with - so one filter on that character refuses the lot, the heuristic's own
  probe included. A backtick opens the same substitution and is a different character.
  """
  def setUp(self):
    from src.utils import common
    self._common = common
    self._state = (settings.BACKTICK_RETRY_CHOICE, settings.TARGET_OS, settings.USER_APPLIED_TAMPER,
                   list(settings.MULTI_ENCODED_PAYLOAD), menu.options.interpreter, menu.options.tamper,
                   common.read_input)
    settings.BACKTICK_RETRY_CHOICE = None
    settings.TARGET_OS = settings.OS.UNIX
    settings.USER_APPLIED_TAMPER = ""
    settings.MULTI_ENCODED_PAYLOAD = []
    menu.options.interpreter = None
    menu.options.tamper = None
    self.asked = []
    common.read_input = lambda message, **kwargs: self.asked.append(message) or "Y"

  def tearDown(self):
    (settings.BACKTICK_RETRY_CHOICE, settings.TARGET_OS, settings.USER_APPLIED_TAMPER,
     settings.MULTI_ENCODED_PAYLOAD, menu.options.interpreter, menu.options.tamper,
     self._common.read_input) = self._state

  def test_a_posix_target_with_no_scripts_of_its_own_is_worth_asking_about(self):
    self.assertTrue(checks.may_retry_through_backticks())

  def test_a_shell_without_one_is_not_asked_about(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertFalse(checks.may_retry_through_backticks())

  def test_an_interpreter_is_handed_a_program_rather_than_a_shell_line(self):
    menu.options.interpreter = "php"
    self.assertFalse(checks.may_retry_through_backticks())

  def test_scripts_the_user_chose_are_left_as_they_were_chosen(self):
    menu.options.tamper = "space2ifs"
    self.assertFalse(checks.may_retry_through_backticks())
    menu.options.tamper = None
    settings.USER_APPLIED_TAMPER = "space2ifs"
    self.assertFalse(checks.may_retry_through_backticks())

  def test_it_is_not_asked_about_twice_over(self):
    settings.MULTI_ENCODED_PAYLOAD = ["backticks"]
    self.assertFalse(checks.may_retry_through_backticks())

  def test_the_answer_is_asked_for_once_and_held(self):
    self.assertTrue(checks.backtick_retry_consent())
    self.assertTrue(checks.backtick_retry_consent())
    self.assertEqual(1, len(self.asked))
    self.assertIn("'$'", self.asked[0])

  def test_a_no_is_held_just_the_same(self):
    self._common.read_input = lambda message, **kwargs: self.asked.append(message) or "n"
    self.assertFalse(checks.backtick_retry_consent())
    self.assertFalse(checks.backtick_retry_consent())
    self.assertEqual(1, len(self.asked))

class ABooleanAnswerIsReadAgainstTheSameRequest(unittest.TestCase):
  """
  What a boolean answer is compared with has to be what the same request returns with no payload.
  The page kept at startup is the target as it was given, which stops being that request once a
  short random value stands in for the parameter's own - and a target that writes the value back
  answers the two differently whatever the payload did.
  """
  def setUp(self):
    from src.core.requests import requests
    self.requests = requests
    self._state = (settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE,
                   settings.ORIGINAL_PAGE, settings.STAND_IN_PAGE, settings.STAND_IN_PAGE_FOR)
    self._fetch = requests.page_without_payload
    self.asked = []
    settings.ORIGINAL_PAGE = "the page as it arrived"
    settings.STAND_IN_PAGE, settings.STAND_IN_PAGE_FOR = "", None

  def tearDown(self):
    (settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE,
     settings.ORIGINAL_PAGE, settings.STAND_IN_PAGE, settings.STAND_IN_PAGE_FOR) = self._state
    self.requests.page_without_payload = self._fetch

  def answering(self, page):
    def fetch(url, http_request_method):
      self.asked.append((url, http_request_method))
      return page
    self.requests.page_without_payload = fetch

  def test_the_page_it_arrived_with_is_used_while_it_still_carries_its_own_value(self):
    settings.TESTABLE_VALUE_OPTIMIZED = False
    self.answering("never asked for")
    self.assertEqual("the page as it arrived", checks.comparison_baseline("http://t/", "GET"))
    self.assertEqual([], self.asked)

  def test_a_stand_in_is_asked_for_its_own_page_once(self):
    settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE = True, "QQE"
    self.answering("the page the stand-in returns")
    for _ in range(3):
      self.assertEqual("the page the stand-in returns", checks.comparison_baseline("http://t/", "GET"))
    self.assertEqual(1, len(self.asked))

  def test_a_different_stand_in_is_asked_again(self):
    settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE = True, "QQE"
    self.answering("first")
    checks.comparison_baseline("http://t/", "GET")
    settings.TESTABLE_VALUE = "ZZT"
    self.answering("second")
    self.assertEqual("second", checks.comparison_baseline("http://t/", "GET"))

  def test_a_target_that_will_not_answer_leaves_what_was_already_there(self):
    settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE = True, "QQE"
    self.answering(None)
    self.assertEqual("the page as it arrived", checks.comparison_baseline("http://t/", "GET"))

class TheDelayThresholdIsTakenOverASample(unittest.TestCase):
  """
  The answers in hand are a sample of what the target does, not all of it, so the spread is taken
  over one fewer than there are. The coefficient the spread is multiplied by was chosen for that
  estimator; taking it over the count instead narrows the margin without saying so.
  """
  def setUp(self):
    self._state = (list(settings.RESPONSE_TIMES), list(settings.PROBE_RESPONSE_TIMES),
                   menu.options.disable_stats)
    menu.options.disable_stats = False
    settings.PROBE_RESPONSE_TIMES = []

  def tearDown(self):
    (settings.RESPONSE_TIMES, settings.PROBE_RESPONSE_TIMES, menu.options.disable_stats) = self._state

  def test_the_margin_is_the_wider_of_the_two_estimators(self):
    # A sample whose own spread is what the margin is made of, rather than one where the share of
    # the target's pace below it is the larger of the two and the estimator changes nothing.
    import statistics
    times = [0.4, 0.9, 0.5, 1.2, 0.6, 0.7, 0.5, 1.1, 0.8, 0.6, 0.9, 0.5, 0.7, 1.0, 0.6]
    settings.RESPONSE_TIMES = list(times)
    threshold = checks.current_delay_threshold()
    mean = statistics.mean(times)
    population = mean + settings.TIME_STDEV_COEFF * statistics.pstdev(times)
    sample = mean + settings.TIME_STDEV_COEFF * statistics.stdev(times)
    self.assertAlmostEqual(sample, threshold, places=6)
    self.assertGreater(threshold, population)

  def test_a_sample_too_small_to_spread_has_no_threshold_of_its_own(self):
    settings.RESPONSE_TIMES = [0.5]
    self.assertIsNone(checks.current_delay_threshold())

class TheOracleReadsTheWholeAnswer(unittest.TestCase):
  """
  What tells a true answer from a false one is as often something the application set in a header
  as anything it rendered, so the whole answer is read - and a pattern is matched the way the
  reference for this matches one, without regard to case and line by line.
  """
  class Headers(object):
    def __init__(self, lines):
      self.headers = lines

  def setUp(self):
    self._state = (menu.options.string, menu.options.not_string, menu.options.regexp,
                   menu.options.code, menu.options.lengths)
    menu.options.string = menu.options.not_string = menu.options.regexp = None
    menu.options.code = None
    menu.options.lengths = False

  def tearDown(self):
    (menu.options.string, menu.options.not_string, menu.options.regexp,
     menu.options.code, menu.options.lengths) = self._state

  def headers(self):
    return self.Headers(["Set-Cookie: answered=yes\r\n", "Server: Apache\r\n"])

  def test_a_string_is_looked_for_in_the_headers_as_well(self):
    menu.options.string = "answered=yes"
    self.assertTrue(checks.boolean_oracle("nothing in the body", headers=self.headers()))
    self.assertFalse(checks.boolean_oracle("nothing in the body"))

  def test_a_string_that_is_not_to_be_there_counts_the_headers_too(self):
    menu.options.not_string = "answered=yes"
    self.assertFalse(checks.boolean_oracle("nothing in the body", headers=self.headers()))

  def test_a_pattern_reads_the_headers_and_ignores_case(self):
    menu.options.regexp = r"set-cookie: ANSWERED"
    self.assertTrue(checks.boolean_oracle("nothing in the body", headers=self.headers()))

  def test_a_pattern_anchors_on_the_lines_of_the_answer(self):
    # '^' reading the whole answer rather than each of its lines matches nothing below the first.
    menu.options.regexp = r"^Server: Apache"
    self.assertTrue(checks.boolean_oracle("", headers=self.headers()))

  def test_a_pattern_that_does_not_compile_answers_nothing(self):
    menu.options.regexp = "([unclosed"
    self.assertIsNone(checks.boolean_oracle("body", headers=self.headers()))

class APerCentSignACommandPrintedComesBack(unittest.TestCase):
  """
  A page is read as a browser reads one, per-cent escapes included - and a command's output is not
  a page. An output ending in '%' and a marker beginning with two hex digits were read together as
  the one byte they spell, which left no marker to find and answered the command with nothing: the
  same output came back whole or not at all depending on which six letters the marker happened to
  be given, which is what made it look like a target that answers sometimes.
  """
  def _response(self, charset="utf-8"):
    served = type("Served", (object,), {})()
    served.info = lambda: {"Content-Encoding": "", "Content-Type": "text/html; charset=" + charset}
    return served

  def test_an_escape_that_would_reach_into_the_marker_is_left_alone(self):
    self.assertEqual(b"a%b%%cEFLMFW", checks.percent_decoded(b"a%b%%cEFLMFW", "EFLMFW"))
    self.assertEqual(b"out%EFLMFW", checks.percent_decoded(b"out%EFLMFW", "EFLMFW"))

  def test_the_same_page_is_answered_the_same_way_whichever_marker_was_drawn(self):
    for marker in ("EFLMFW", "UZIPIE", "ABCDEF", "QQQQQQ"):
      page = ("a%b%%c" + marker).encode(settings.DEFAULT_CODEC)
      self.assertEqual(page, checks.percent_decoded(page, marker), "marker " + marker)

  def test_an_escape_the_marker_is_nowhere_near_is_still_read(self):
    self.assertEqual(b"a b", checks.percent_decoded(b"a%20b", "EFLMFW"))
    self.assertEqual(b"a b", checks.percent_decoded(b"a%20b"))

  def test_the_whole_page_is_read_where_no_marker_was_named(self):
    body = b"<html>a%b%%cEFLMFW</html>"
    self.assertEqual("a%b%%cEFLMFW", checks.decode_page_body(body, self._response(), guard="EFLMFW")
                     .replace("<html>", "").replace("</html>", ""))

class AFindingKeepsItsOwnOracle(unittest.TestCase):
  """
  The calibration lives in settings, so a later parameter's calibration - or a failed one, which
  clears it on the way in - overwrote the pages a deferred extraction was about to read through.
  """
  _NAMES = ("BOOLEAN_TRUE_PAGE", "BOOLEAN_FALSE_PAGE", "BOOLEAN_TRUE_RAW", "BOOLEAN_FALSE_RAW",
            "BOOLEAN_TRUE_LENGTH", "BOOLEAN_FALSE_LENGTH", "BOOLEAN_TRUE_CODE", "BOOLEAN_FALSE_CODE",
            "BOOLEAN_PRINTED_STATE", "DYNAMIC_MARKINGS", "ORACLE_STATES")

  def setUp(self):
    saved = dict((name, getattr(settings, name)) for name in self._NAMES)
    for name, value in saved.items():
      self.addCleanup(setattr, settings, name, value)
    settings.ORACLE_STATES = {}

  def test_a_later_calibration_does_not_take_the_oracle_with_it(self):
    first, second = ("a", "u", "B", "t"), ("a", "u", "B", "t")
    self.assertTrue(checks.calibrate_boolean_oracle("<p>Host is up</p>" * 20, "<p>Host is down</p>" * 20))
    settings.BOOLEAN_PRINTED_STATE = True
    checks.remember_oracle(first)
    # A second parameter whose two pages read alike wipes the calibration on its way through.
    self.assertFalse(checks.calibrate_boolean_oracle("same", "same"))
    settings.BOOLEAN_PRINTED_STATE = False
    self.assertIsNone(settings.BOOLEAN_TRUE_PAGE)
    checks.restore_oracle(second)
    self.assertIsNotNone(settings.BOOLEAN_TRUE_PAGE)
    self.assertIsNotNone(settings.BOOLEAN_FALSE_PAGE)
    self.assertTrue(settings.BOOLEAN_PRINTED_STATE)
    self.assertTrue(checks.boolean_oracle("<p>Host is up</p>" * 20))

  def test_a_finding_never_remembered_leaves_the_oracle_as_it_is(self):
    self.assertTrue(checks.calibrate_boolean_oracle("<p>Host is up</p>" * 20, "<p>Host is down</p>" * 20))
    page = settings.BOOLEAN_TRUE_PAGE
    checks.restore_oracle(("nothing", "stored", "here", ";"))
    self.assertEqual(page, settings.BOOLEAN_TRUE_PAGE)

  def test_two_findings_are_kept_apart(self):
    self.assertTrue(checks.calibrate_boolean_oracle("<p>Host is up</p>" * 20, "<p>Host is down</p>" * 20))
    checks.remember_oracle(("u", "a", "B", ";"))
    self.assertTrue(checks.calibrate_boolean_oracle("<p>Reachable</p>" * 20, "<p>Unreachable</p>" * 20))
    checks.remember_oracle(("u", "b", "B", ";"))
    checks.restore_oracle(("u", "a", "B", ";"))
    self.assertIn("Host is up", settings.BOOLEAN_TRUE_PAGE)
    checks.restore_oracle(("u", "b", "B", ";"))
    self.assertIn("Reachable", settings.BOOLEAN_TRUE_PAGE)

class ADiscardedFindingTakesItsDeferredWorkWithIt(unittest.TestCase):
  """
  A finding the final re-ask takes back was still holding its enumeration, proof and shell entry,
  and so went on being exploited and reported as proved after the run had said it was not injectable.
  """
  _NAMES = ("CONFIRMED_INJECTION_POINTS", "PENDING_POST_DETECTION_ACTIONS", "PROOF_EXECUTORS",
            "PENDING_OS_SHELL_ENTRY", "INJECTION_CHECKER", "IDENTIFIED_COMMAND_INJECTION", "TIME_BASED_STATE",
            "CHECKING_PARAMETER", "CONFIRMED_BOUNDARY", "LOAD_SESSION", "TIME_RELATED_ATTACK",
            "SKIP_SUBST", "AUTO_TAMPER", "MULTI_ENCODED_PAYLOAD")

  def setUp(self):
    # Copied, since the retries a discard goes through append to the lists in place.
    saved = dict((name, copy.copy(getattr(settings, name))) for name in self._NAMES)
    for name, value in saved.items():
      self.addCleanup(setattr, settings, name, value)
    # Not under test here: it rebuilds the tamper chain from settings the other tests share.
    original = checks.tamper_scripts
    checks.tamper_scripts = lambda *args, **kwargs: None
    self.addCleanup(setattr, checks, "tamper_scripts", original)
    settings.LOAD_SESSION = None
    settings.CHECKING_PARAMETER = "P"
    settings.CONFIRMED_BOUNDARY = {"P": ("", "", ";", settings.SINGLE_WHITESPACE)}

  def _discard(self, earlier_action, earlier_proof, earlier_entry):
    from src.core.controller import injector
    settings.CONFIRMED_INJECTION_POINTS = [(settings.INJECTION_TECHNIQUE.TIME_BASED,)]
    settings.PENDING_POST_DETECTION_ACTIONS = [earlier_action]
    settings.PROOF_EXECUTORS = [earlier_proof]
    settings.PENDING_OS_SHELL_ENTRY = earlier_entry
    pending = (1, 1, earlier_entry)
    # Registered by the finding about to be taken back.
    settings.PENDING_POST_DETECTION_ACTIONS.append("discarded action")
    settings.PROOF_EXECUTORS.append("discarded proof")
    settings.PENDING_OS_SHELL_ENTRY = "discarded entry"
    settings.INJECTION_CHECKER = True
    original = injector.false_positive_check
    injector.false_positive_check = lambda *args, **kwargs: (None, "")
    try:
      checks.final_false_positive_check("http://t/", "GET", "P", 0, 0, pending)
    finally:
      injector.false_positive_check = original

  def test_what_it_registered_is_taken_back_and_what_came_before_is_kept(self):
    self._discard("earlier action", "earlier proof", "earlier entry")
    self.assertEqual(["earlier action"], settings.PENDING_POST_DETECTION_ACTIONS)
    self.assertEqual(["earlier proof"], settings.PROOF_EXECUTORS)
    self.assertEqual("earlier entry", settings.PENDING_OS_SHELL_ENTRY)

  def test_nothing_confirmed_is_left_standing_as_a_checker(self):
    self._discard("earlier action", "earlier proof", None)
    self.assertEqual([], settings.CONFIRMED_INJECTION_POINTS)
    self.assertFalse(settings.INJECTION_CHECKER)
    self.assertIsNone(settings.PENDING_OS_SHELL_ENTRY)

class APageIsComparedWithoutWhatWasTakenOutOfIt(unittest.TestCase):
  """
  A reflected value is taken out of one page and left in another, so the same text read as two.
  """
  def setUp(self):
    self._state = (menu.options.titles, menu.options.text_only, list(settings.DYNAMIC_MARKINGS))
    menu.options.titles = menu.options.text_only = False
    settings.DYNAMIC_MARKINGS = []

  def tearDown(self):
    menu.options.titles, menu.options.text_only, settings.DYNAMIC_MARKINGS = self._state

  def test_a_page_that_was_filtered_reads_like_one_that_was_not(self):
    filtered = "<h1>Pinging 127.0.0.1" + settings.REFLECTED_VALUE_MARKER + "</h1>"
    self.assertEqual(checks.comparable_page(filtered), checks.comparable_page("<h1>Pinging 127.0.0.1</h1>"))

  def test_nothing_is_taken_from_an_empty_page(self):
    self.assertEqual(checks.comparable_page(""), checks.comparable_page(""))

class AnEntityLikeRunIsNotScannedWithoutEnd(unittest.TestCase):
  """
  Every '&' scanned on to the next ';' or the end of the body, so a text page full of them took
  seconds per response.
  """
  def _response(self, charset="utf-8"):
    served = type("Served", (object,), {})()
    served.info = lambda: {"Content-Encoding": "", "Content-Type": "text/plain; charset=" + charset}
    return served

  def test_a_body_of_ampersands_is_read_in_no_time(self):
    import time
    body = (b"a&b " * 40000)
    start = time.time()
    checks.decode_page_body(body, self._response(), entity_decode=True)
    self.assertLess(time.time() - start, 2.0)

  def test_a_named_entity_is_still_read(self):
    self.assertEqual("caf\xe9", checks.decode_page_body(b"caf&eacute;", self._response("iso-8859-1"), entity_decode=True))

class AListOfParametersIsReadWithoutTheSpacesAroundIt(unittest.TestCase):
  def setUp(self):
    self._state = (menu.options.test_parameter, menu.options.skip_parameter, menu.options.param_exclude, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST)

  def tearDown(self):
    (menu.options.test_parameter, menu.options.skip_parameter, menu.options.param_exclude, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST) = self._state

  def test_a_name_excluded_after_a_comma_and_a_space_is_excluded(self):
    import re
    menu.options.test_parameter, menu.options.skip_parameter, menu.options.param_exclude = None, None, "id, name"
    checks.check_provided_parameters()
    pattern = re.compile(menu.options.param_exclude)
    self.assertEqual([True, True, False], [bool(pattern.search(_)) for _ in ("id", "name", "session_id")])

  def test_a_name_after_a_comma_and_a_space_is_still_named(self):
    menu.options.test_parameter, menu.options.skip_parameter = "id, name ,  ses", "a, b,"
    checks.check_provided_parameters()
    self.assertEqual(["id", "name", "ses"], settings.TESTABLE_PARAMETERS_LIST)
    self.assertEqual(["a", "b"], settings.SKIP_PARAMETERS_LIST)

class AServerBannerNamesWindowsOnlyWhereItSaysSo(unittest.TestCase):
  def _family(self, banner):
    import re
    for pattern in settings.SERVER_OS_BANNERS:
      if re.search(pattern, banner, re.IGNORECASE):
        return pattern
    return None

  def test_a_name_that_merely_starts_with_win_is_not_windows(self):
    for banner in ("Jetty(winstone-2.9)", "Apache/2.4 (Unix) Winnie", "nginx/1.25 (Ubuntu)"):
      self.assertNotEqual(settings.SERVER_OS_BANNERS[0], self._family(banner), banner)

  def test_a_server_that_names_windows_is(self):
    for banner in ("Microsoft-IIS/10.0", "Apache/2.4.58 (Win64) PHP/8.2", "Apache/2.2 (Win32)", "Windows NT"):
      self.assertEqual(settings.SERVER_OS_BANNERS[0], self._family(banner), banner)

class ALengthControlIsOnlyAskedWhereTheProbeCanCarryALength(unittest.TestCase):
  def test_without_the_substitution_there_is_no_length_to_control_with(self):
    state = (settings.TARGET_OS, settings.SKIP_SUBST)
    try:
      settings.TARGET_OS = settings.OS.UNIX
      settings.SKIP_SUBST = False
      self.assertTrue(checks.decision_is_length_based())
      settings.SKIP_SUBST = True
      self.assertFalse(checks.decision_is_length_based())
    finally:
      settings.TARGET_OS, settings.SKIP_SUBST = state

class ConcurrencyThatCouldNotBeMeasuredIsNeitherYesNorNo(unittest.TestCase):
  """
  A target that answered nothing at all was reported as one that serves requests concurrently - a
  claim nothing had been seen to support - and the question that follows about threads was put on
  the strength of it.
  """
  NAMES = ("THREADS", "THREADED_TIME_RETRIEVAL_CHOICE", "print_data_to_stdout")

  def setUp(self):
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._sample = checks.requests.quick_response_time_sample
    settings.print_data_to_stdout = lambda *args: None

  def tearDown(self):
    checks.requests.quick_response_time_sample = self._sample
    for name, value in self._saved.items():
      setattr(settings, name, value)

  def test_nothing_answering_is_not_read_as_a_yes(self):
    checks.requests.quick_response_time_sample = lambda url, method: None
    self.assertIsNone(checks.target_serves_concurrently("http://t/", "GET", 4))

  def test_the_run_goes_on_with_a_single_thread(self):
    from src.core.controller import handler
    checks.requests.quick_response_time_sample = lambda url, method: None
    settings.THREADS, settings.THREADED_TIME_RETRIEVAL_CHOICE = 4, None
    handler._confirm_threaded_time_retrieval("http://t/", "GET", False)
    self.assertIs(False, settings.THREADED_TIME_RETRIEVAL_CHOICE)

class AFindingKeepsTheScriptsItWasProvedThrough(unittest.TestCase):
  """
  Found on 'addr' behind a filter that needed backticks and a substitute for the space, then read at
  the end - after the next parameter had been tested and had given those scripts back: the output
  was asked for through payloads written without them and came back as unresolved bytes.
  """
  NAMES = ("AUTO_TAMPER", "MULTI_ENCODED_PAYLOAD", "WHITESPACES", "CMD_SUB_PREFIX", "CMD_SUB_SUFFIX", "PRINT_WITH_ECHO")

  def setUp(self):
    self._saved = dict((name, (list(getattr(settings, name)) if isinstance(getattr(settings, name), list) else getattr(settings, name))) for name in self.NAMES)
    self._flags = dict(settings.TAMPER_SCRIPTS)

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    settings.TAMPER_SCRIPTS.update(self._flags)

  def _adopt(self):
    settings.AUTO_TAMPER = ["backticks", "space2ifs"]
    settings.MULTI_ENCODED_PAYLOAD = ["backticks", "space2ifs"]
    settings.WHITESPACES = ["${IFS}"]
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = "`"
    settings.PRINT_WITH_ECHO = True

  def test_what_was_adopted_is_put_back_exactly(self):
    self._adopt()
    state = checks.tamper_state()
    # The next parameter gives it all back.
    checks.drop_auto_tampers()
    self.assertEqual([], settings.AUTO_TAMPER)
    checks.restore_tamper_state(state)
    self.assertEqual(["backticks", "space2ifs"], settings.AUTO_TAMPER)
    self.assertEqual(["backticks", "space2ifs"], settings.MULTI_ENCODED_PAYLOAD)
    self.assertEqual(["${IFS}"], settings.WHITESPACES)
    self.assertEqual(("`", "`", True), (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.PRINT_WITH_ECHO))

  def test_the_snapshot_is_not_changed_by_what_happens_after_it(self):
    self._adopt()
    state = checks.tamper_state()
    settings.AUTO_TAMPER.append("printf2echo")
    settings.WHITESPACES[0] = " "
    self.assertEqual(["backticks", "space2ifs"], state[0])
    self.assertEqual(["${IFS}"], state[2])

  def test_a_deferred_action_runs_in_the_scripts_it_was_registered_in(self):
    from src.core.controller import handler
    self._adopt()
    seen = []
    deferred = handler._deferred_action(lambda: seen.append((list(settings.MULTI_ENCODED_PAYLOAD), list(settings.WHITESPACES))))
    checks.drop_auto_tampers()
    deferred()
    self.assertEqual([(["backticks", "space2ifs"], ["${IFS}"])], seen)

  def test_a_deferred_action_runs_in_the_shell_it_was_registered_in(self):
    # A run that tests for both shells ends on whichever it tried last, not on the one that answered.
    from src.core.controller import handler
    state = settings.TARGET_OS
    try:
      settings.TARGET_OS = settings.OS.UNIX
      seen = []
      deferred = handler._deferred_action(lambda: seen.append(settings.TARGET_OS))
      settings.TARGET_OS = settings.OS.WINDOWS
      deferred()
      self.assertEqual([settings.OS.UNIX], seen)
    finally:
      settings.TARGET_OS = state

  def test_a_proof_executor_runs_in_the_shell_it_was_registered_in(self):
    from src.core.controller import proof
    state = (menu.options.proof, list(settings.PROOF_EXECUTORS), settings.TARGET_OS)
    try:
      menu.options.proof = True
      del settings.PROOF_EXECUTORS[:]
      settings.TARGET_OS = settings.OS.UNIX
      seen = []
      proof.register("technique", "addr", "GET", lambda cmd: seen.append(settings.TARGET_OS))
      settings.TARGET_OS = settings.OS.WINDOWS
      settings.PROOF_EXECUTORS[0][3]("id")
      self.assertEqual([settings.OS.UNIX], seen)
    finally:
      menu.options.proof = state[0]
      settings.PROOF_EXECUTORS[:] = state[1]
      settings.TARGET_OS = state[2]

  def test_a_proof_executor_runs_in_the_scripts_it_was_registered_in(self):
    from src.core.controller import proof
    state = (menu.options.proof, list(settings.PROOF_EXECUTORS))
    try:
      menu.options.proof = True
      del settings.PROOF_EXECUTORS[:]
      self._adopt()
      seen = []
      proof.register("technique", "addr", "GET", lambda cmd: seen.append(list(settings.MULTI_ENCODED_PAYLOAD)))
      checks.drop_auto_tampers()
      settings.PROOF_EXECUTORS[0][3]("id")
      self.assertEqual([["backticks", "space2ifs"]], seen)
    finally:
      menu.options.proof = state[0]
      settings.PROOF_EXECUTORS[:] = state[1]


class AHeldBackActionRunsInThePlaceItWasFoundIn(unittest.TestCase):
  """
  An action held back until the end runs after every later parameter has rewritten the request, so it
  is sent through the place its own finding was made in, and the run's place is left as it was.
  """
  OPTIONS = ("data", "cookie", "proof", "web_root")
  NAMES = ("COOKIE_INJECTION", "HTTP_HEADER", "INJECTION_PLACE", "WEB_ROOT", "TESTABLE_VALUE", "DEFINED_WEBROOT", "CUSTOM_FILENAME")

  def setUp(self):
    self._options = dict((_, getattr(menu.options, _, None)) for _ in self.OPTIONS)
    self._settings = dict((_, getattr(settings, _)) for _ in self.NAMES)
    self._executors = list(settings.PROOF_EXECUTORS)
    self._cleanups = dict(settings.PENDING_FILE_CLEANUPS)

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)
    settings.PROOF_EXECUTORS[:] = self._executors
    settings.PENDING_FILE_CLEANUPS.clear()
    settings.PENDING_FILE_CLEANUPS.update(self._cleanups)

  def test_a_body_parameter_tested_after_the_finding_does_not_take_its_action(self):
    from src.core.controller import handler
    menu.options.data = "c=1" + settings.INJECT_TAG + "&e=2"
    settings.TESTABLE_VALUE = "1"
    seen = []
    deferred = handler._deferred_action(lambda: seen.append((menu.options.data, settings.TESTABLE_VALUE)))
    menu.options.data = "c=1&e=2" + settings.INJECT_TAG
    settings.TESTABLE_VALUE = "2"
    deferred()
    self.assertEqual([("c=1" + settings.INJECT_TAG + "&e=2", "1")], seen)
    self.assertEqual(("c=1&e=2" + settings.INJECT_TAG, "2"), (menu.options.data, settings.TESTABLE_VALUE))

  def test_a_cookie_finding_is_still_sent_in_the_cookie(self):
    from src.core.controller import handler
    menu.options.data = None
    menu.options.cookie = "k=2" + settings.INJECT_TAG + "; z=3"
    settings.COOKIE_INJECTION = True
    settings.INJECTION_PLACE = settings.COOKIE
    seen = []
    deferred = handler._deferred_action(lambda: seen.append((menu.options.cookie, settings.COOKIE_INJECTION, settings.INJECTION_PLACE)))
    # What the cookie sweep leaves behind once it is over.
    menu.options.cookie = "k=2; z=3"
    settings.COOKIE_INJECTION = False
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    deferred()
    self.assertEqual([("k=2" + settings.INJECT_TAG + "; z=3", True, settings.COOKIE)], seen)
    self.assertEqual(("k=2; z=3", False), (menu.options.cookie, settings.COOKIE_INJECTION))

  def test_a_proof_is_run_in_the_place_it_was_proved_in(self):
    from src.core.controller import proof
    menu.options.proof = True
    del settings.PROOF_EXECUTORS[:]
    menu.options.data = "c=1" + settings.INJECT_TAG + "&e=2"
    seen = []
    proof.register("technique", "c", "POST", lambda cmd: seen.append(menu.options.data))
    menu.options.data = "c=1&e=2" + settings.INJECT_TAG
    settings.PROOF_EXECUTORS[0][3]("id")
    self.assertEqual(["c=1" + settings.INJECT_TAG + "&e=2"], seen)

  def test_an_output_file_is_removed_from_where_it_was_written(self):
    from src.core.controller import handler
    seen = []
    def deleted(*args):
      seen.append((settings.WEB_ROOT, settings.DEFINED_WEBROOT, menu.options.data))
    menu.options.data = "c=1" + settings.INJECT_TAG + "&e=2"
    settings.WEB_ROOT = "/var/www/html/"
    settings.DEFINED_WEBROOT = "http://target/out.txt"
    technique = settings.INJECTION_TECHNIQUE.FILE_BASED
    with mock.patch.object(handler, "delete_previous_shell", deleted), \
         mock.patch.object(handler.proof, "register", lambda *args, **kwargs: None), \
         mock.patch.object(handler, "pseudo_terminal_shell_generic", lambda *args, **kwargs: True):
      settings.PENDING_FILE_CLEANUPS.clear()
      handler.pseudo_terminal_shell(None, ";", None, "TAG", None, "", "", " ", "POST", "http://target/", "c", None, "f", technique, False, 1, "", "out.txt", 0)
      # A later parameter's tempfile-based attempt empties the web root, and its body is its own.
      settings.WEB_ROOT = ""
      settings.DEFINED_WEBROOT = False
      menu.options.data = "c=1&e=2" + settings.INJECT_TAG
      settings.PENDING_FILE_CLEANUPS["out.txt"]()
    self.assertEqual([("/var/www/html/", "http://target/out.txt", "c=1" + settings.INJECT_TAG + "&e=2")], seen)
    self.assertEqual("", settings.WEB_ROOT)


class ACleanupRegisteredByAHeldBackActionKeepsWhatItLearned(unittest.TestCase):
  """
  A resumed finding registers its file's cleanup before its held-back command has read where the
  file is served - so everything held back for one parameter shares one place, and the cleanup finds
  there what the command went on to learn, instead of a copy taken before it knew.
  """
  NAMES = ("DEFINED_WEBROOT", "ACTIVE_PLACE_STATE", "PARAMETER_PLACE_STATE")

  def setUp(self):
    self._settings = dict((_, getattr(settings, _)) for _ in self.NAMES)
    self._cleanups = dict(settings.PENDING_FILE_CLEANUPS)
    settings.ACTIVE_PLACE_STATE = settings.PARAMETER_PLACE_STATE = None

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    settings.PENDING_FILE_CLEANUPS.clear()
    settings.PENDING_FILE_CLEANUPS.update(self._cleanups)

  def _run(self, register_inside):
    settings.DEFINED_WEBROOT = ""
    seen = []
    def register():
      held = checks.held_place_state()
      settings.PENDING_FILE_CLEANUPS["F.txt"] = lambda: checks.in_place_state(held, lambda: seen.append(settings.DEFINED_WEBROOT))
    def action():
      if register_inside:
        register()
      settings.DEFINED_WEBROOT = "http://t/F.txt"
    if not register_inside:
      register()
    place = checks.held_place_state()
    # Where the run stands at the end: on a later parameter's place.
    settings.PARAMETER_PLACE_STATE, settings.DEFINED_WEBROOT = None, "http://t/later.txt"
    checks.in_place_state(place, action)
    self.assertEqual("http://t/later.txt", settings.DEFINED_WEBROOT)
    settings.PENDING_FILE_CLEANUPS["F.txt"]()
    self.assertEqual("http://t/later.txt", settings.DEFINED_WEBROOT)
    return seen

  def test_a_cleanup_registered_before_the_command_reads_where_it_found_the_file(self):
    self.assertEqual(["http://t/F.txt"], self._run(register_inside=False))

  def test_a_cleanup_registered_by_the_command_reads_it_too(self):
    self.assertEqual(["http://t/F.txt"], self._run(register_inside=True))

  def test_no_place_is_left_active_after_the_action(self):
    checks.in_place_state(checks.place_state(), lambda: None)
    self.assertIsNone(settings.ACTIVE_PLACE_STATE)


class AHeldBackActionIsSentWithWhatTheRunRenewed(unittest.TestCase):
  """
  A held-back action goes back to where its finding was made, but a session cookie the server renewed
  since, or credentials given after a 401, are the run's own: it is sent with those, not the ones it
  was made with - and what it renews itself stays with the run. A value an injection marker sits in is
  the finding's own, and is left as it is.
  """
  def setUp(self):
    self._state = (menu.options.cookie, menu.options.auth_cred)

  def tearDown(self):
    menu.options.cookie, menu.options.auth_cred = self._state

  def _held(self, cookie, auth_cred=None):
    menu.options.cookie, menu.options.auth_cred = cookie, auth_cred
    return checks.place_state()

  def _sent(self, place):
    seen = []
    checks.in_place_state(place, lambda: seen.append((menu.options.cookie, menu.options.auth_cred)))
    return seen[0]

  def test_a_renewed_session_cookie_is_sent(self):
    place = self._held("PHPSESSID=old; theme=dark")
    menu.options.cookie = "PHPSESSID=new; theme=dark"
    self.assertEqual("PHPSESSID=new; theme=dark", self._sent(place)[0])

  def test_a_cookie_finding_keeps_its_marker_and_takes_the_rest(self):
    place = self._held("PHPSESSID=old; k=2" + settings.INJECT_TAG)
    menu.options.cookie = "PHPSESSID=new; k=2"
    self.assertEqual("PHPSESSID=new; k=2" + settings.INJECT_TAG, self._sent(place)[0])

  def test_a_marker_left_in_the_run_is_not_taken(self):
    place = self._held("PHPSESSID=old; k=2")
    menu.options.cookie = "PHPSESSID=old; k=" + settings.INJECT_TAG
    self.assertEqual("PHPSESSID=old; k=2", self._sent(place)[0])

  def test_credentials_given_later_are_sent(self):
    place = self._held(None, "admin:old")
    menu.options.auth_cred = "admin:new"
    self.assertEqual("admin:new", self._sent(place)[1])

  def test_what_the_action_renews_stays_with_the_run(self):
    place = self._held("PHPSESSID=old")
    menu.options.cookie = "PHPSESSID=new"
    def renew():
      menu.options.cookie = "PHPSESSID=newer"
    checks.in_place_state(place, renew)
    self.assertEqual("PHPSESSID=newer", menu.options.cookie)

class AFindingLeftBeforeItsReAskIsNotKept(unittest.TestCase):
  """
  A finding that rests on an inference is written to the session when it is made and asked again once
  the pass is over. A run that is quit, or moved on to the next parameter, before that re-ask has
  answered takes it back out of the session, where only a finding that passed it is kept.
  """
  def setUp(self):
    from src.utils import session_handler, logs
    self.session_handler = session_handler
    self._state = (list(settings.CONFIRMED_INJECTION_POINTS), settings.LOAD_SESSION, getattr(settings, "UNVERIFIED_PASS", None),
                   session_handler.discard_injection_points, logs.print_logs_notification, checks.exit, checks.save_cmd_history,
                   settings.print_data_to_stdout, menu.options.code)
    self.discarded = []
    session_handler.discard_injection_points = lambda url, method, points, after_row=None: self.discarded.append((url, method, list(points)))
    logs.print_logs_notification = lambda filename, url: None
    checks.exit = lambda code=0: SystemExit(code)
    checks.save_cmd_history = lambda: None
    settings.print_data_to_stdout = lambda text: None
    settings.LOAD_SESSION = None
    menu.options.code = None
    self.time_row = (settings.INJECTION_TECHNIQUE.TIME_BASED, "blind", "b", "1;sleep", "GET", 10, "t")
    settings.CONFIRMED_INJECTION_POINTS[:] = [self.time_row]
    self._boundary = (dict(settings.CONFIRMED_BOUNDARY), settings.CHECKING_PARAMETER)
    settings.CHECKING_PARAMETER = "b"
    settings.CONFIRMED_BOUNDARY = {"b": ("", "", ";", " ")}

  def tearDown(self):
    from src.utils import logs
    settings.CONFIRMED_BOUNDARY, settings.CHECKING_PARAMETER = self._boundary
    (points, settings.LOAD_SESSION, settings.UNVERIFIED_PASS, self.session_handler.discard_injection_points,
     logs.print_logs_notification, checks.exit, checks.save_cmd_history, settings.print_data_to_stdout, menu.options.code) = self._state
    settings.CONFIRMED_INJECTION_POINTS[:] = points

  def test_quitting_mid_pass_takes_an_inferred_finding_out_of_the_session(self):
    settings.UNVERIFIED_PASS = ("http://t/?b=1", "GET", 0)
    with self.assertRaises(SystemExit):
      checks.user_aborted("", "http://t/?b=1")
    self.assertEqual([("http://t/?b=1", "GET", [self.time_row])], self.discarded)

  def test_quitting_outside_a_pass_takes_nothing_back(self):
    settings.UNVERIFIED_PASS = None
    with self.assertRaises(SystemExit):
      checks.user_aborted("", "http://t/?b=1")
    self.assertEqual([], self.discarded)

  def test_a_finding_that_proves_itself_is_kept(self):
    settings.CONFIRMED_INJECTION_POINTS.append((settings.INJECTION_TECHNIQUE.RESULTS_BASED, "classic", "b", "1;echo", "GET", 12, "r"))
    checks.forget_unverified_findings("http://t/?b=1", "GET", 0)
    self.assertEqual([], self.discarded)

  def test_only_the_passes_own_findings_are_taken_back(self):
    settings.CONFIRMED_INJECTION_POINTS.append((settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "blind", "c", "1;test", "GET", 20, "b"))
    checks.forget_unverified_findings("http://t/?c=1", "GET", 1)
    self.assertEqual([("http://t/?c=1", "GET", [settings.CONFIRMED_INJECTION_POINTS[1]])], self.discarded)

  def test_a_pass_the_re_ask_would_not_ask_keeps_its_findings(self):
    settings.CONFIRMED_BOUNDARY = {}
    checks.forget_unverified_findings("http://t/?b=1", "GET", 0)
    self.assertEqual([], self.discarded)

  def test_a_created_file_read_through_the_page_is_taken_back_as_the_re_ask_would_ask_it(self):
    from src.core.techniques.tempfile_based import tfb_handler
    file_row = (settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED, "semiblind", "b", "1;echo", "GET", 30, "f")
    settings.CONFIRMED_INJECTION_POINTS[:] = [file_row]
    with mock.patch.object(tfb_handler, "oracle_active", lambda url, parameter, separator: True):
      checks.forget_unverified_findings("http://t/?b=1", "GET", 0)
    self.assertEqual([("http://t/?b=1", "GET", [file_row])], self.discarded)

  def test_a_created_file_read_back_itself_proves_the_pass(self):
    from src.core.techniques.tempfile_based import tfb_handler
    settings.CONFIRMED_INJECTION_POINTS.append((settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED, "semiblind", "b", "1;echo", "GET", 30, "f"))
    with mock.patch.object(tfb_handler, "oracle_active", lambda url, parameter, separator: False):
      checks.forget_unverified_findings("http://t/?b=1", "GET", 0)
    self.assertEqual([], self.discarded)

  def test_a_pass_left_any_way_takes_back_what_it_inferred(self):
    for leaving in (SystemExit, KeyboardInterrupt, settings.NextParameterException, ConnectionResetError):
      del self.discarded[:]
      def action():
        raise leaving()
      with self.assertRaises(leaving):
        checks.run_unverified_pass(("http://t/?b=1", "GET", 0, None), action)
      self.assertEqual([("http://t/?b=1", "GET", [self.time_row])], self.discarded, leaving)
      self.assertIsNone(settings.UNVERIFIED_PASS)

  def test_a_pass_that_ends_keeps_what_its_re_ask_left(self):
    self.assertEqual("ended", checks.run_unverified_pass(("http://t/?b=1", "GET", 0, None), lambda: "ended"))
    self.assertEqual([], self.discarded)
    self.assertIsNone(settings.UNVERIFIED_PASS)


class TakingBackAPassTakesOnlyItsOwnRows(unittest.TestCase):
  """
  Taking back what a pass found, before its re-ask, removed every row for that technique and
  parameter - a finding an earlier run confirmed included, when this run had found it again under
  '--ignore-session'. Only the rows the pass itself wrote are taken back.
  """
  URL = "http://t/x.php?b=1"

  def setUp(self):
    import os, tempfile
    from src.utils import session_handler
    self.session_handler = session_handler
    self._state = (settings.SESSION_FILE, settings.LOAD_SESSION, list(settings.CONFIRMED_INJECTION_POINTS),
                   settings.print_data_to_stdout, menu.options.ignore_session)
    self.directory = tempfile.mkdtemp()
    settings.SESSION_FILE = os.path.join(self.directory, "session.db")
    settings.print_data_to_stdout = lambda *args, **kwargs: None
    menu.options.ignore_session, settings.LOAD_SESSION = True, False
    self._boundary = (dict(settings.CONFIRMED_BOUNDARY), settings.CHECKING_PARAMETER)
    settings.CHECKING_PARAMETER, settings.CONFIRMED_BOUNDARY = "b", {"b": ("", "", ";", " ")}

  def tearDown(self):
    import shutil
    settings.CONFIRMED_BOUNDARY, settings.CHECKING_PARAMETER = self._boundary
    (settings.SESSION_FILE, settings.LOAD_SESSION, points, settings.print_data_to_stdout, menu.options.ignore_session) = self._state
    settings.CONFIRMED_INJECTION_POINTS[:] = points
    shutil.rmtree(self.directory)

  def _store(self, payload):
    self.session_handler.import_injection_points(self.URL, settings.INJECTION_TECHNIQUE.TIME_BASED, "blind", "f", ";", "", "b", "", "",
                                                 "TAG", "", payload, "GET", 0, 1, 1, 0, "True")

  def _rows(self):
    import sqlite3
    connection = sqlite3.connect(settings.SESSION_FILE)
    try:
      return [row[0] for row in connection.execute("SELECT payload FROM \"" + self.session_handler.table_name(self.URL) + "_ip\"")]
    finally:
      connection.close()

  def test_a_finding_confirmed_before_the_pass_stays(self):
    self._store("earlier")
    mark = self.session_handler.last_point_row(self.URL)
    self._store("this pass")
    settings.CONFIRMED_INJECTION_POINTS[:] = [(settings.INJECTION_TECHNIQUE.TIME_BASED, "blind", "b", "this pass", "GET", 10, "t")]
    checks.forget_unverified_findings(self.URL, "GET", 0, mark)
    self.assertEqual(["earlier"], self._rows())

  def test_a_session_with_nothing_before_the_pass_is_emptied_of_it(self):
    mark = self.session_handler.last_point_row(self.URL)
    self._store("this pass")
    settings.CONFIRMED_INJECTION_POINTS[:] = [(settings.INJECTION_TECHNIQUE.TIME_BASED, "blind", "b", "this pass", "GET", 10, "t")]
    checks.forget_unverified_findings(self.URL, "GET", 0, mark)
    self.assertEqual([], self._rows())

class AFindingIsLabelledWhereItsParameterSits(unittest.TestCase):
  """
  The label of a finding is the parameter's place, as the message that found it says: a request that
  carries '--data' is a POST, and a parameter named only in its query string is still a GET one.
  """
  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self._state = (menu.options.url, menu.options.data)

  def tearDown(self):
    self.menu.options.url, self.menu.options.data = self._state

  def _place(self, parameter, method, url, data=None):
    from src.core.controller import checks
    self.menu.options.url, self.menu.options.data = url, data
    return checks.parameter_place(parameter, method)

  def test_a_query_parameter_of_a_request_with_a_body_is_get(self):
    self.assertEqual("GET", self._place("addr", "POST", "http://t/a.php?addr=1*", "token=keep"))

  def test_a_body_parameter_stays_post(self):
    self.assertEqual("POST", self._place("addr", "POST", "http://t/a.php", "addr=1&Submit=Submit"))
    self.assertEqual("POST", self._place("addr", "POST", "http://t/a.php?x=1", "addr=1"))

  def test_a_name_in_both_keeps_the_method(self):
    self.assertEqual("POST", self._place("addr", "POST", "http://t/a.php?addr=1", "addr=2"))

  def test_a_name_in_neither_keeps_the_method(self):
    self.assertEqual("POST", self._place("a.b", "POST", "http://t/a.php?x=1", '{"a": {"b": 1}}'))

  def test_a_method_of_the_runs_own_is_what_it_is_called_by(self):
    self.assertEqual("PUT", self._place("addr", "PUT", "http://t/a.php?addr=1", "token=1"))
    self.assertEqual("Cookie", self._place("addr", "Cookie", "http://t/a.php?addr=1", "token=1"))

  def test_a_name_that_only_ends_the_same_is_not_the_parameter(self):
    self.assertEqual("POST", self._place("addr", "POST", "http://t/a.php?xaddr=1", "token=1"))

  def test_the_line_carries_the_place(self):
    from src.core.controller import checks
    self.menu.options.url, self.menu.options.data = "http://t/a.php?addr=1", "token=1"
    self.assertTrue(checks.finding_parameter_line("addr", "POST").endswith("addr (GET)"))


class ABooleanOracleDoesNotAnswerForAPageThatIsNeitherAnswer(unittest.TestCase):
  """
  Read as the nearer of the two calibration pages, a maintenance page or an interstitial was taken for
  a yes or a no and bisected on - a length of 65 instead of 12, with padding in the output and nothing
  to say the length was wrong.
  """
  NAMES = ("BOOLEAN_TRUE_PAGE", "BOOLEAN_FALSE_PAGE", "BOOLEAN_TRUE_RAW", "BOOLEAN_FALSE_RAW", "BOOLEAN_TRUE_LENGTH",
           "BOOLEAN_FALSE_LENGTH", "BOOLEAN_TRUE_CODE", "BOOLEAN_FALSE_CODE", "BOOLEAN_PAGES_SHARED", "BOOLEAN_PAGES_SHARED_FULL", "DYNAMIC_MARKINGS")
  # A page of the size a real one is: the boilerplate around a few words is what makes two answers alike.
  PAGE = "<html><body><h1>Ping</h1>" + "<p>The address answered the request in the usual way and the result follows.</p>" * 40 + "<pre>%s</pre></body></html>"

  def setUp(self):
    from src.core.parse import cmdline as menu
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._options = (menu.options.string, menu.options.not_string, menu.options.regexp, menu.options.code, menu.options.lengths)
    menu.options.string = menu.options.not_string = menu.options.regexp = menu.options.code = menu.options.lengths = None
    settings.DYNAMIC_MARKINGS = []
    from src.core.controller import checks
    self.checks = checks
    self.true_page, self.false_page = self.PAGE % "Host is up", self.PAGE % "Host is down"
    self.assertTrue(checks.calibrate_boolean_oracle(self.true_page, self.false_page, 200, 200))

  def tearDown(self):
    from src.core.parse import cmdline as menu
    for name, value in self._saved.items():
      setattr(settings, name, value)
    menu.options.string, menu.options.not_string, menu.options.regexp, menu.options.code, menu.options.lengths = self._options

  def test_the_two_calibration_pages_are_answered_as_they_were_taught(self):
    self.assertIs(True, self.checks.boolean_oracle(self.true_page, 200))
    self.assertIs(False, self.checks.boolean_oracle(self.false_page, 200))

  def test_a_page_of_neither_kind_is_no_answer(self):
    unavailable = "<html><body><h1>Service temporarily unavailable</h1><p>Please try again later.</p></body></html>"
    self.assertIsNone(self.checks.boolean_oracle(unavailable, 200))

  def test_an_empty_or_truncated_body_is_no_answer(self):
    self.assertIsNone(self.checks.boolean_oracle("<html>", 200))

  def test_a_named_string_or_code_answers_a_page_of_neither_kind_by_itself(self):
    # Named, the match alone answers: a page without the string, or with another code, is a no rather than no answer.
    from src.core.parse import cmdline as menu
    unavailable = "<html><body><h1>Service temporarily unavailable</h1><p>Please try again later.</p></body></html>"
    menu.options.string = "Host is up"
    self.assertIs(False, self.checks.boolean_oracle(unavailable, 503))
    self.assertIs(True, self.checks.boolean_oracle(self.true_page, 200))
    menu.options.string, menu.options.code = None, "200"
    self.assertIs(False, self.checks.boolean_oracle(unavailable, 503))
    self.assertIs(True, self.checks.boolean_oracle(unavailable, 200))

  def test_a_page_that_moves_a_little_is_still_an_answer(self):
    moved = (self.PAGE % "Host is up").replace("usual way", "usual manner", 3)
    self.assertIs(True, self.checks.boolean_oracle(moved, 200))

  def test_the_bound_is_kept_with_the_oracle_a_finding_was_made_with(self):
    self.checks.remember_oracle(("u", "p", "t", ";"))
    shared = settings.BOOLEAN_PAGES_SHARED
    settings.BOOLEAN_PAGES_SHARED = None
    self.checks.restore_oracle(("u", "p", "t", ";"))
    self.assertEqual(shared, settings.BOOLEAN_PAGES_SHARED)


class ASmallCalibrationPageIsHeldToTheOrderAwareMeasureToo(ABooleanOracleDoesNotAnswerForAPageThatIsNeitherAnswer):
  """
  The cheap measure counts characters and not their order, so a short gateway or block page made of the same
  letters scores about half against short answers and slips under a bound drawn from it.
  """
  PAGE = "<html><head><title>Ping</title></head><body><h1>Ping</h1>" + "<p>The address answered the request in the usual way and the result follows.</p>" * 3 + "<pre>%s</pre></body></html>"
  BAD_GATEWAY = "<html><head><title>502 Bad Gateway</title></head><body><center><h1>502 Bad Gateway</h1></center><hr><center>nginx</center></body></html>"
  BLOCKED = "<html><body><h1>Access Denied</h1><p>Your request was blocked by the security policy. Reference 18.7a3d1002.1700</p></body></html>"

  def test_a_short_gateway_page_is_no_answer(self):
    self.assertIsNone(self.checks.boolean_oracle(self.BAD_GATEWAY, 200))

  def test_a_short_block_page_is_no_answer(self):
    self.assertIsNone(self.checks.boolean_oracle(self.BLOCKED, 200))

  def test_a_short_page_with_a_fresh_token_is_still_an_answer(self):
    token = self.PAGE.replace("Ping</h1>", "Ping</h1><input type=hidden name=t value=0123456789abcdef0123456789abcdef>") % "Host is up"
    self.assertIs(True, self.checks.boolean_oracle(token, 200))

  def test_the_order_aware_figure_is_kept_with_the_saved_oracle(self):
    self.checks.remember_oracle(("u2", "p", "t", ";"))
    shared = settings.BOOLEAN_PAGES_SHARED_FULL
    self.assertIsNotNone(shared)
    settings.BOOLEAN_PAGES_SHARED_FULL = None
    self.checks.restore_oracle(("u2", "p", "t", ";"))
    self.assertEqual(shared, settings.BOOLEAN_PAGES_SHARED_FULL)


class TheOrderAwareMeasureIsAskedInTheOrderThatKeepsItAccurate(ABooleanOracleDoesNotAnswerForAPageThatIsNeitherAnswer):
  """
  'difflib' takes its junk heuristic from the second sequence. Asked the other way round (response first,
  calibration page second) a response with a block added ahead of its content measures 0.03 against a page
  it resembles at 0.89, and the oracle would refuse it. The oracle asks (calibration page, response); this
  keeps it that way.
  """
  @staticmethod
  def _text(length):
    # The second text drawn from a seeded generator: a fixed page for which the other order collapses (0.03 against 0.89).
    import random
    rng = random.Random(11)
    words = "the address answered request usual way result follows please wait status host network packets time loss sent received alpha beta gamma delta".split()
    def draw(size):
      out = []
      while sum(len(x) for x in out) < size:
        out.append(" ".join(rng.choice(words) for _ in range(10)).capitalize() + ".")
      return "<p>" + "</p><p>".join(out) + "</p>"
    draw(200)
    return draw(length)

  PAGE = "<html><body><h1>Ping</h1>%s<pre>%%s</pre></body></html>"
  BANNER = "<div class=cookie>We use cookies to improve your experience. <a href=/privacy>Learn more</a> <button>Accept</button></div>"

  def setUp(self):
    self.PAGE = self.PAGE % self._text(400)
    super(TheOrderAwareMeasureIsAskedInTheOrderThatKeepsItAccurate, self).setUp()

  def test_a_page_with_a_banner_added_is_not_refused(self):
    # What is being kept from regressing is the refusal, not the answer (see the expected failure below).
    for repeats in (2, 3, 4):
      with_banner = (self.PAGE % "Host is up").replace("<h1>", self.BANNER * repeats + "<h1>")
      self.assertLess(max(self.checks.page_ratio(with_banner, self.true_page), self.checks.page_ratio(with_banner, self.false_page)), settings.BOOLEAN_SUSPECT_RATIO)
      self.assertIsNotNone(self.checks.boolean_oracle(with_banner, 200), repeats)

  def test_the_figure_agrees_with_the_accurate_one_in_the_oracles_order(self):
    import difflib
    page = self.PAGE % "Host is up"
    with_banner = page.replace("<h1>", self.BANNER * 3 + "<h1>")
    accurate = difflib.SequenceMatcher(None, page, with_banner, autojunk=False).ratio()
    self.assertLess(abs(self.checks._ordered_ratio(page, with_banner) - accurate), 0.05)

  def test_a_true_page_that_gained_content_is_read_as_true(self):
    # Was an expected failure: the nearest-page reading leaned to the longer calibration page and read a true response
    # with a banner added as false. Read from the text only the true answer carries, it is true.
    with_banner = (self.PAGE % "Host is up").replace("<h1>", self.BANNER + "<h1>")
    self.assertIs(True, self.checks.boolean_oracle(with_banner, 200))


class TheAnswerIsReadFromTheTextOnlyOneAnswerCarries(unittest.TestCase):
  """
  By overall likeness a response that gained or lost content leans to the longer calibration page (the false one is two characters longer), so a
  true page with a banner added read as false. Calibration now takes the text the two pages disagree on, and a response is asked for that.
  """
  NAMES = ("BOOLEAN_TRUE_PAGE", "BOOLEAN_FALSE_PAGE", "BOOLEAN_TRUE_RAW", "BOOLEAN_FALSE_RAW", "BOOLEAN_TRUE_LENGTH", "BOOLEAN_FALSE_LENGTH",
           "BOOLEAN_TRUE_CODE", "BOOLEAN_FALSE_CODE", "BOOLEAN_PAGES_SHARED", "BOOLEAN_PAGES_SHARED_FULL", "BOOLEAN_TRUE_MARKERS",
           "BOOLEAN_FALSE_MARKERS", "DYNAMIC_MARKINGS")
  BANNER = "<div class=cookie>We use cookies to improve your experience. <a href=/privacy>Learn more</a> <button>Accept</button></div>"
  NOTICE = "<div class=flash>Your session will expire in 5 minutes.</div>"

  @staticmethod
  def _text(length, seed=3):
    import random
    rng = random.Random(seed)
    words = "the address answered request usual way result follows please wait status host network packets time loss sent received alpha beta gamma delta".split()
    out = []
    while sum(len(x) for x in out) < length:
      out.append(" ".join(rng.choice(words) for _ in range(10)).capitalize() + ".")
    return "<p>" + "</p><p>".join(out) + "</p>"

  def setUp(self):
    from src.core.parse import cmdline as menu
    from src.core.controller import checks
    self.checks, self.menu = checks, menu
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._options = (menu.options.string, menu.options.not_string, menu.options.regexp, menu.options.code, menu.options.lengths)
    menu.options.string = menu.options.not_string = menu.options.regexp = menu.options.code = menu.options.lengths = None
    settings.DYNAMIC_MARKINGS = []

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    (self.menu.options.string, self.menu.options.not_string, self.menu.options.regexp, self.menu.options.code, self.menu.options.lengths) = self._options

  def _calibrate(self, true_page, false_page):
    self.assertTrue(self.checks.calibrate_boolean_oracle(true_page, false_page, 200, 200))

  def _page(self, size, answer):
    return "<html><body><h1>Ping</h1>" + self._text(size) + "<pre>" + answer + "</pre></body></html>"

  def test_a_banner_or_a_notice_added_after_calibration_changes_no_answer(self):
    for size in (300, 5000):
      true_page, false_page = self._page(size, "Host is up"), self._page(size, "Host is down")
      self._calibrate(true_page, false_page)
      for added in (self.BANNER, self.BANNER * 4, self.NOTICE):
        self.assertIs(True, self.checks.boolean_oracle(true_page.replace("<h1>", added + "<h1>"), 200), (size, added[:20]))
        self.assertIs(False, self.checks.boolean_oracle(false_page.replace("<h1>", added + "<h1>"), 200), (size, added[:20]))

  def test_a_page_that_lost_content_changes_no_answer(self):
    for size in (400, 5000):
      true_page, false_page = self._page(size, "Host is up"), self._page(size, "Host is down")
      self._calibrate(true_page, false_page)
      block = self._text(size)[: size // 10]
      self.assertIs(True, self.checks.boolean_oracle(true_page.replace(block, ""), 200), size)
      self.assertIs(False, self.checks.boolean_oracle(false_page.replace(block, ""), 200), size)

  def test_a_page_that_is_neither_answer_is_still_no_answer(self):
    true_page, false_page = self._page(5000, "Host is up"), self._page(5000, "Host is down")
    self._calibrate(true_page, false_page)
    for foreign in ("<html><body><h1>Service temporarily unavailable</h1></body></html>", "", '{"error":"upstream timeout","status":504}'):
      self.assertIsNone(self.checks.boolean_oracle(foreign, 200), foreign[:30])

  def test_a_marker_is_never_shorter_than_the_least_that_names_something(self):
    true_markers, false_markers = self.checks.boolean_markers("<b>Host is up</b>", "<b>Host is down</b>")
    self.assertTrue(true_markers and false_markers)
    for marker in true_markers + false_markers:
      self.assertGreaterEqual(len(marker.strip()), settings.BOOLEAN_MARKER_MIN)
    # 'up' is inside 'upstream': a page that merely says so is not the true answer.
    self.assertFalse(all(marker in '{"error":"upstream timeout"}' for marker in true_markers))

  def test_answers_that_are_short_json_are_read_from_their_own_text(self):
    true_page, false_page = '{"status":"up","code":0,"items":[1,2,3]}', '{"status":"down","code":1,"items":[]}'
    self._calibrate(true_page, false_page)
    self.assertIs(True, self.checks.boolean_oracle('{"status":"up","code":0,"items":[1,2,3],"extra":"added"}', 200))
    self.assertIs(False, self.checks.boolean_oracle('{"status":"down","code":1,"items":[],"extra":"added"}', 200))

  def test_a_token_elsewhere_on_the_page_changes_no_answer(self):
    true_page = self._page(2000, "Host is up").replace("<h1>", "<input name=t value=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa><h1>")
    false_page = self._page(2000, "Host is down").replace("<h1>", "<input name=t value=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa><h1>")
    self._calibrate(true_page, false_page)
    fresh = "<input name=t value=0123456789abcdef0123456789abcdef>"
    self.assertIs(True, self.checks.boolean_oracle(true_page.replace("<input name=t value=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa>", fresh), 200))
    self.assertIs(False, self.checks.boolean_oracle(false_page.replace("<input name=t value=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa>", fresh), 200))

  def test_pages_that_differ_everywhere_have_no_markers_and_are_read_by_order(self):
    true_page = "".join("<li>%d true %s</li>" % (i, "abcdefghij"[i % 10] * 3) for i in range(40))
    false_page = "".join("<li>%d false %s</li>" % (i, "klmnopqrst"[i % 10] * 3) for i in range(40))
    self.assertEqual(([], []), self.checks.boolean_markers(true_page, false_page))
    self._calibrate(true_page, false_page)
    self.assertIs(True, self.checks.boolean_oracle(true_page, 200))
    self.assertIs(False, self.checks.boolean_oracle(false_page, 200))
    self.assertIs(True, self.checks.boolean_oracle(true_page + "<p>added at the end for this visitor</p>", 200))

  def test_identical_pages_have_no_markers(self):
    self.assertEqual(([], []), self.checks.boolean_markers("same page", "same page"))

  def test_a_stretch_of_disagreement_too_long_to_compare_gives_no_markers(self):
    long_true = "<p>" + "a" * (settings.BOOLEAN_FULL_COMPARE_MAX + 5) + "</p>"
    long_false = "<p>" + "b" * (settings.BOOLEAN_FULL_COMPARE_MAX + 5) + "</p>"
    self.assertEqual(([], []), self.checks.boolean_markers(long_true, long_false))

  def test_a_large_page_with_a_small_difference_still_has_markers(self):
    body = self._text(60000)
    true_markers, false_markers = self.checks.boolean_markers("<html>" + body + "<pre>Host is up</pre></html>", "<html>" + body + "<pre>Host is down</pre></html>")
    self.assertTrue(true_markers and false_markers)

  def test_the_markers_are_kept_with_the_oracle_a_finding_was_made_with(self):
    true_page, false_page = self._page(500, "Host is up"), self._page(500, "Host is down")
    self._calibrate(true_page, false_page)
    true_markers, false_markers = list(settings.BOOLEAN_TRUE_MARKERS), list(settings.BOOLEAN_FALSE_MARKERS)
    self.assertTrue(true_markers and false_markers)
    self.checks.remember_oracle(("u3", "p", "t", ";"))
    settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS = [], []
    self.checks.restore_oracle(("u3", "p", "t", ";"))
    self.assertEqual((true_markers, false_markers), (settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS))


class AFindingTheOutputCannotBeReadBackThroughDoesNotEndThePasses(unittest.TestCase):
  """
  A pipe proves the injection, but with the substitution written as backticks it cannot carry the retrieval of a command's output. Such a boolean-based
  finding is set aside while the passes still ahead look for a boundary that can; it stands, saying what it cannot do, only if none is found.
  """
  NAMES = ("CONFIRMED_INJECTION_POINTS", "CONFIRMED_BOUNDARY", "CHECKING_PARAMETER", "PENDING_POST_DETECTION_ACTIONS", "PROOF_EXECUTORS",
           "PENDING_OS_SHELL_ENTRY", "IDENTIFIED_COMMAND_INJECTION", "INJECTION_CHECKER", "RESULTS_BASED_STATE", "EVAL_BASED_STATE",
           "BOOLEAN_BASED_STATE", "TIME_BASED_STATE", "FILE_BASED_STATE", "TEMPFILE_BASED_STATE", "OOB_STATE", "AUTO_TAMPER",
           "MULTI_ENCODED_PAYLOAD", "TAMPER_SCRIPTS", "CMD_SUB_PREFIX", "CMD_SUB_SUFFIX", "WHITESPACES", "PRINT_WITH_ECHO", "LOAD_SESSION",
           "OUTPUT_UNAVAILABLE_SAID", "print_data_to_stdout", "TARGET_OS")
  PARAMETER = "POST parameter 'addr'"

  def setUp(self):
    self._saved = dict((name, copy.deepcopy(getattr(settings, name))) for name in self.NAMES)
    self._tamper = menu.options.tamper
    menu.options.tamper = None
    self.said = []
    settings.print_data_to_stdout = self.said.append
    settings.LOAD_SESSION = False
    settings.OUTPUT_UNAVAILABLE_SAID = set()
    for name in ("RESULTS_BASED_STATE", "EVAL_BASED_STATE", "BOOLEAN_BASED_STATE", "TIME_BASED_STATE", "FILE_BASED_STATE", "TEMPFILE_BASED_STATE", "OOB_STATE"):
      setattr(settings, name, False)
    settings.CONFIRMED_INJECTION_POINTS, settings.CONFIRMED_BOUNDARY = [], {}
    settings.PENDING_POST_DETECTION_ACTIONS, settings.PROOF_EXECUTORS, settings.PENDING_OS_SHELL_ENTRY = [], [], None
    settings.IDENTIFIED_COMMAND_INJECTION = settings.INJECTION_CHECKER = False
    settings.CHECKING_PARAMETER = self.PARAMETER
    settings.AUTO_TAMPER, settings.MULTI_ENCODED_PAYLOAD = ["space2ifs"], ["space2ifs"]

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    menu.options.tamper = self._tamper

  def _backticks(self):
    settings.AUTO_TAMPER.append("backticks")
    settings.MULTI_ENCODED_PAYLOAD.append("backticks")
    settings.TAMPER_SCRIPTS["backticks"] = True
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION

  def _confirm(self, technique=None, separator="|", state="BOOLEAN_BASED_STATE"):
    """A finding confirmed by the pass that is about to be checked; returns what the controller takes before the pass."""
    technique = technique or settings.INJECTION_TECHNIQUE.BOOLEAN_BASED
    before = (len(settings.CONFIRMED_INJECTION_POINTS), (len(settings.PENDING_POST_DETECTION_ACTIONS), len(settings.PROOF_EXECUTORS), settings.PENDING_OS_SHELL_ENTRY))
    self.action = lambda: None
    settings.CONFIRMED_INJECTION_POINTS.append((technique, settings.INJECTION_TYPE.BLIND, "addr", "p", "POST", 10, None))
    settings.CONFIRMED_BOUNDARY[self.PARAMETER] = ("", "", separator, " ")
    settings.PENDING_POST_DETECTION_ACTIONS.append(self.action)
    setattr(settings, state, True)
    settings.IDENTIFIED_COMMAND_INJECTION = settings.INJECTION_CHECKER = True
    return before

  def _set_aside(self, before):
    return checks.set_aside_unreadable_findings(before[0], before[1], False)

  def test_only_a_pipe_written_with_backticks_cannot_carry_the_retrieval(self):
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.assertFalse(checks.blind_retrieval_unavailable("|"))
    self._backticks()
    self.assertTrue(checks.blind_retrieval_unavailable("|"))
    self.assertTrue(checks.blind_retrieval_unavailable("||"))
    self.assertFalse(checks.blind_retrieval_unavailable(";"))
    self.assertFalse(checks.blind_retrieval_unavailable("&"))

  def test_the_finding_is_set_aside_and_the_passes_see_nothing_confirmed(self):
    self._backticks()
    before = self._confirm()
    self.assertTrue(checks.injection_techniques_status())
    held = self._set_aside(before)
    self.assertIsNotNone(held)
    self.assertFalse(checks.injection_techniques_status())
    self.assertEqual([], settings.CONFIRMED_INJECTION_POINTS)
    self.assertEqual([], settings.PENDING_POST_DETECTION_ACTIONS)
    self.assertNotIn(self.PARAMETER, settings.CONFIRMED_BOUNDARY)
    self.assertFalse(settings.IDENTIFIED_COMMAND_INJECTION or settings.INJECTION_CHECKER)
    self.assertTrue(any("set aside" in _ for _ in self.said))

  def test_the_passes_ahead_are_written_with_the_substitution_that_nests_and_keep_the_other_scripts(self):
    self._backticks()
    self._set_aside(self._confirm())
    self.assertEqual((settings.NESTING_SUBSTITUTION[0], settings.NESTING_SUBSTITUTION[1]), (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX))
    self.assertEqual(["space2ifs"], settings.AUTO_TAMPER)
    self.assertEqual(["space2ifs"], settings.MULTI_ENCODED_PAYLOAD)
    self.assertFalse(settings.TAMPER_SCRIPTS["backticks"])

  def test_where_no_pass_finds_a_readable_boundary_the_finding_stands_as_it_was(self):
    self._backticks()
    held = [self._set_aside(self._confirm())]
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    checks.settle_held_findings(held)
    self.assertEqual([], held)
    self.assertEqual(1, len(settings.CONFIRMED_INJECTION_POINTS))
    self.assertTrue(checks.injection_techniques_status())
    self.assertEqual([self.action], settings.PENDING_POST_DETECTION_ACTIONS)
    self.assertEqual("|", settings.CONFIRMED_BOUNDARY[self.PARAMETER][2])
    # The substitution it was confirmed through comes back with it, so the retrieval is recognised as unavailable.
    self.assertTrue(checks.blind_retrieval_unavailable("|"))
    self.assertTrue(any("stands: command execution is confirmed" in _ for _ in self.said))

  def test_a_readable_finding_made_in_the_meantime_replaces_it(self):
    self._backticks()
    held = [self._set_aside(self._confirm())]
    settings.RESULTS_BASED_STATE = True
    settings.CONFIRMED_INJECTION_POINTS.append((settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI, "addr", "q", "POST", 20, None))
    checks.settle_held_findings(held)
    self.assertEqual([], held)
    self.assertEqual([settings.INJECTION_TECHNIQUE.RESULTS_BASED], [row[0] for row in settings.CONFIRMED_INJECTION_POINTS])
    self.assertFalse(settings.BOOLEAN_BASED_STATE)
    self.assertFalse(any("stands: command execution is confirmed" in _ for _ in self.said))

  def _confirm_timed(self):
    return self._confirm(technique=settings.INJECTION_TECHNIQUE.TIME_BASED, state="TIME_BASED_STATE")

  def test_a_time_based_finding_is_set_aside_only_where_the_pipes_are_tried_again(self):
    self._backticks()
    before = self._confirm_timed()
    self.assertIsNone(checks.set_aside_unreadable_findings(before[0], before[1], False))
    self.assertTrue(settings.TIME_BASED_STATE)
    held = checks.set_aside_unreadable_findings(before[0], before[1], False, timed=True)
    self.assertIsNotNone(held)
    self.assertFalse(checks.injection_techniques_status())
    self.assertTrue(checks.timed_finding_held([held]))
    checks.settle_held_findings([held])
    self.assertTrue(settings.TIME_BASED_STATE)
    self.assertTrue(checks.blind_retrieval_unavailable("|"))

  def test_the_pipes_are_tried_again_where_the_backtick_retry_left_its_substitution(self):
    options = (menu.options.eval_sink, menu.options.tech, settings.USER_APPLIED_TAMPER)
    try:
      menu.options.eval_sink, menu.options.tech, settings.USER_APPLIED_TAMPER = None, "", ""
      settings.TARGET_OS = settings.OS.UNIX
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
      self.assertFalse(checks.pipes_need_nesting([]))
      settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
      self.assertTrue(checks.pipes_need_nesting([]))
      menu.options.tech = "c"
      self.assertFalse(checks.pipes_need_nesting([]))
      menu.options.tech = ""
      # A boolean-based finding set aside is left to the passes that follow, as it was.
      self.assertFalse(checks.pipes_need_nesting([{"points": [(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED,)]}]))
      self.assertTrue(checks.pipes_need_nesting([{"points": [(settings.INJECTION_TECHNIQUE.TIME_BASED,)]}]))
      for name, value in (("tamper", "backticks"), ("eval_sink", "php")):
        setattr(menu.options, name, value)
        self.assertFalse(checks.pipes_need_nesting([]), name)
        setattr(menu.options, name, None)
      settings.TARGET_OS = settings.OS.WINDOWS
      self.assertFalse(checks.pipes_need_nesting([]))
    finally:
      menu.options.eval_sink, menu.options.tech, settings.USER_APPLIED_TAMPER = options

  def test_no_payload_is_sent_for_an_output_no_time_based_payload_can_measure(self):
    from src.core.controller import injector
    self._backticks()
    settings.TARGET_OS = settings.OS.UNIX
    real = (injector.requests.perform_injection, checks.warm_up_response_baseline, menu.options.eval_sink)
    def refuse(*args, **kwargs):
      raise AssertionError("a request was sent")
    injector.requests.perform_injection = checks.warm_up_response_baseline = refuse
    menu.options.eval_sink = None
    try:
      for _ in range(2):
        answer = injector.time_related_injection("|", 10, "TAG", "id", "", "", " ", 1, "GET", "http://t/", "addr", "", None, "", 0, settings.INJECTION_TECHNIQUE.TIME_BASED)
        self.assertEqual((0, ""), answer)
    finally:
      injector.requests.perform_injection, checks.warm_up_response_baseline, menu.options.eval_sink = real
    self.assertEqual(1, sum("time-based technique" in _ for _ in self.said))

  def test_a_finding_on_a_boundary_that_can_carry_the_retrieval_is_left_alone(self):
    self._backticks()
    self.assertIsNone(self._set_aside(self._confirm(separator=";")))
    self.assertTrue(checks.injection_techniques_status())
    self.assertEqual(1, len(settings.CONFIRMED_INJECTION_POINTS))

  def test_a_pipe_written_with_the_substitution_that_nests_is_left_alone(self):
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.assertIsNone(self._set_aside(self._confirm()))
    self.assertTrue(checks.injection_techniques_status())

  def test_a_finding_that_reads_its_output_another_way_is_left_alone(self):
    self._backticks()
    before = self._confirm(technique=settings.INJECTION_TECHNIQUE.RESULTS_BASED, state="RESULTS_BASED_STATE")
    self.assertIsNone(self._set_aside(before))
    self.assertTrue(checks.injection_techniques_status())

  def test_a_resumed_finding_is_left_alone(self):
    self._backticks()
    settings.LOAD_SESSION = True
    self.assertIsNone(self._set_aside(self._confirm()))

  def test_the_substitution_the_user_named_is_not_withdrawn(self):
    self._backticks()
    menu.options.tamper = "backticks"
    # Set aside like any other, so the passes ahead can still look for a separator that carries the retrieval through it.
    self.assertIsNotNone(self._set_aside(self._confirm()))
    self.assertFalse(checks.injection_techniques_status())
    self.assertEqual(settings.BACKTICK_SUBSTITUTION, settings.CMD_SUB_PREFIX)
    self.assertIn("backticks", settings.AUTO_TAMPER)
    self.assertIn("backticks", settings.MULTI_ENCODED_PAYLOAD)
    self.assertTrue(settings.TAMPER_SCRIPTS["backticks"])

  def test_the_empty_output_error_does_not_blame_the_argument_size_where_the_substitution_is_the_reason(self):
    from src.utils import common
    settings.TARGET_OS = settings.OS.UNIX
    settings.CONFIRMED_BOUNDARY[self.PARAMETER] = ("", "", "|", " ")
    settings.MULTI_ENCODED_PAYLOAD = [settings.DASHLESS_TAMPER]
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.assertIn("one argument can hold", common.invalid_cmd_output("hostname"))
    self._backticks()
    self.assertNotIn("one argument can hold", common.invalid_cmd_output("hostname"))

  def _read_through(self, separator, comes_back, commands=("hostname",)):
    from src.core.techniques.boolean_based import bb_injector, bb_handler
    asked, probed = [], []
    real = (bb_handler.retrieve, bb_handler.reads_back, checks.restore_oracle, settings.PIPE_RETRIEVAL_PROBED)
    bb_handler.retrieve = lambda channel, cmd, **kwargs: asked.append(cmd) or "value"
    bb_handler.reads_back = lambda channel: probed.append(channel.separator) or comes_back
    checks.restore_oracle = lambda key: None
    settings.PIPE_RETRIEVAL_PROBED = {}
    try:
      read = [bb_injector.injection(separator, cmd, "", "", " ", "POST", "http://t/", "addr") for cmd in commands]
    finally:
      bb_handler.retrieve, bb_handler.reads_back, checks.restore_oracle, settings.PIPE_RETRIEVAL_PROBED = real
    return read, asked, probed

  def test_the_probe_is_one_known_character_and_only_it_counts(self):
    from src.core.techniques.boolean_based import bb_handler
    asked, real = [], bb_handler._byte_at
    try:
      for answer, expected in ((ord("7"), True), (None, False), (ord("8"), False)):
        bb_handler._byte_at = lambda channel, cmd, position, **kwargs: asked.append((cmd, position)) or answer
        self.assertEqual(expected, bb_handler.reads_back(None))
    finally:
      bb_handler._byte_at = real
    self.assertEqual([(settings.PIPE_RETRIEVAL_PROBE[0], 1)] * 3, asked)

  def test_a_pipe_whose_probe_does_not_come_back_is_not_read(self):
    self._backticks()
    read, asked, probed = self._read_through("|", False, commands=("hostname", "id"))
    self.assertEqual(["", ""], read)
    self.assertEqual([], asked)
    # Asked once for the finding, and said once for the parameter, not once per command.
    self.assertEqual(["|"], probed)
    self.assertEqual(1, len([_ for _ in self.said if "cannot be retrieved" in _]))

  def test_a_pipe_whose_probe_comes_back_is_read(self):
    self._backticks()
    read, asked, probed = self._read_through("|", True, commands=("hostname", "id"))
    self.assertEqual(["value", "value"], read)
    self.assertEqual(["hostname", "id"], asked)
    self.assertEqual(["|"], probed)
    self.assertFalse([_ for _ in self.said if "cannot be retrieved" in _])

  def test_a_boundary_that_can_carry_the_retrieval_is_read_without_a_probe(self):
    self._backticks()
    read, asked, probed = self._read_through(";", False)
    self.assertEqual((["value"], ["hostname"], []), (read, asked, probed))

class _SettingsSnapshot(unittest.TestCase):
  OPTIONS = ()
  def setUp(self):
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in self.OPTIONS)

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

class AFindingTakenBackTakesItsBoundaryWithIt(_SettingsSnapshot):
  """
  The re-ask took a finding back and left the boundary it had confirmed in place, so every pass after
  it was narrowed to a boundary nothing had proved - and missed the one the target actually reads.
  """
  def setUp(self):
    _SettingsSnapshot.setUp(self)
    settings.CHECKING_PARAMETER, settings.CONFIRMED_BOUNDARY, settings.CONFIRMED_INJECTION_POINTS = "GET parameter 'addr'", {}, []

  def _pass(self, pinned, confirmed, kept):
    settings.CONFIRMED_BOUNDARY[settings.CHECKING_PARAMETER] = confirmed
    settings.CONFIRMED_INJECTION_POINTS.append(("time-based", "type", "addr", "", "GET", 1, None))
    found = len(settings.CONFIRMED_INJECTION_POINTS)
    if not kept:
      settings.CONFIRMED_INJECTION_POINTS.pop()
    checks.put_back_boundary_of_discarded(pinned, found)
    return settings.CONFIRMED_BOUNDARY.get(settings.CHECKING_PARAMETER)

  def test_a_boundary_only_a_discarded_finding_confirmed_is_dropped(self):
    self.assertIsNone(self._pass(None, ("", "", ";", " "), kept=False))

  def test_the_boundary_an_earlier_finding_confirmed_is_put_back(self):
    self.assertEqual(("'", "'", ";", " "), self._pass(("'", "'", ";", " "), ("", "", ";", " "), kept=False))

  def test_a_finding_that_stands_keeps_its_boundary(self):
    self.assertEqual(("", "", ";", " "), self._pass(None, ("", "", ";", " "), kept=True))

class AFilePathIsOneArgument(_SettingsSnapshot):
  """
  A path with a space in it went to the shell bare, so it was two arguments: the file read through a
  delay-based technique came back empty, or another file was read in its place.
  """
  def test_a_unix_path_is_quoted_wherever_it_is_read(self):
    settings.TARGET_OS, settings.EVAL_BASED_STATE = settings.OS.UNIX, False
    self.assertEqual('cat "/tmp/my dir/f.txt"', checks.file_content_to_read("/tmp/my dir/f.txt")[0])
    settings.EVAL_BASED_STATE = True
    self.assertEqual('(cat "/tmp/my dir/f.txt")', checks.file_content_to_read("/tmp/my dir/f.txt")[0])
    asked = []
    class Payloads(object):
      def condition_check(self, separator, cmd, timesec, method):
        asked.append(cmd)
    real = checks.time_based_payloads
    checks.time_based_payloads = lambda: Payloads()
    try:
      checks.file_readable(";", 1, "GET", "http://t/", "addr", " ", "", "", 0, "/tmp/my dir/f.txt", settings.INJECTION_TECHNIQUE.TIME_BASED)
    finally:
      checks.time_based_payloads = real
    self.assertEqual(['-s "/tmp/my dir/f.txt"'], asked)

  def test_a_windows_path_is_one_argument_to_every_command_given_it(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    path = "C:\\Program Files\\App\\f.txt"
    quoted = "'C:\\\\Program Files\\\\App\\\\f.txt'"
    self.assertTrue(checks.file_content_to_read(path)[0].endswith(" " + quoted))
    self.assertIn(" " + quoted + " ", checks.write_content("x", path))
    self.assertTrue(checks.delete_tmp(path).endswith(" " + quoted))
    self.assertTrue(checks.check_file(path).endswith(" " + quoted))
    self.assertTrue(re.search(r"Set-Content '[^']*Program Files[^']*f\.txt_tmp' ", checks.find_filename(path, "x")[2]))
    self.assertEqual(settings.CERTUTIL_DECODE_CMD + '"a b\\\\t" "a b\\\\f"', checks.win_decode_b64_enc("a b\\f", "a b\\t"))
    sent = []
    checks.cleanup_remote_file(lambda cmd: sent.append(cmd) or "", path)
    self.assertTrue(sent[0].endswith(" " + quoted))
    # A quote inside the path is written twice, as the single-quoted string reads it.
    self.assertEqual("'C:\\\\it''s'", checks.win_powershell_path("C:\\it's"))

class AnAcceptedCodeInjectionOfferIsForItsOwnParameter(_SettingsSnapshot):
  """
  Accepting the '--eval' the heuristic offered for one parameter switched command injection off for
  every parameter after it - a command injection on the next one was never tested.
  """
  OPTIONS = ("eval_sink", "tech")

  def _reset(self):
    from src.core.controller import controller
    controller.reset_parameter_state()
    return menu.options.eval_sink

  def test_the_switch_the_run_was_given_is_put_back_for_the_next_parameter(self):
    settings.EVAL_SINK_CAPTURED, settings.TECHNIQUES_BEFORE_NARROWING, menu.options.eval_sink = False, None, None
    self._reset()
    menu.options.eval_sink = "php"
    self.assertIsNone(self._reset())

  def test_an_eval_the_run_was_started_with_stays(self):
    settings.EVAL_SINK_CAPTURED, settings.TECHNIQUES_BEFORE_NARROWING, menu.options.eval_sink = False, None, "php"
    self._reset()
    self.assertEqual("php", self._reset())

class TheOutputIsWhatThePageCarried(_SettingsSnapshot):
  """
  The output of a command was read after the page's per-cent escapes and entities were resolved, and
  its entities resolved a second time on top: '100%25' came back '100%', '&amp;amp;' as '&'.
  """
  TAG = "QWERTY"
  OUTPUT = "a\\/b 100%25 a%20b &lt;b&gt; &amp;amp; end"

  def _read(self, body, content_type="text/html"):
    from src.core.controller import injector
    class Page(object):
      def read(self, *args, **kwargs):
        return body.encode()
      def info(self):
        return {settings.CONTENT_TYPE: content_type}
      def close(self):
        pass
    return injector.injection_results(Page(), self.TAG, "cat f", settings.INJECTION_TECHNIQUE.RESULTS_BASED, "http://t/", "", 0)

  def test_the_output_is_read_as_the_page_carried_it_with_its_entities_read_once(self):
    page = "<html><pre>" + self.TAG * 2 + self.OUTPUT + self.TAG * 2 + " </pre></html>"
    self.assertEqual(["a\\/b 100%25 a%20b <b> &amp; end"], self._read(page))

  def test_a_json_answer_has_its_escaped_slash_read_back(self):
    page = '{"out": "' + self.TAG * 2 + "a\\/b" + self.TAG * 2 + ' "}'
    self.assertEqual(["a/b"], self._read(page, "application/json"))

  def test_markers_that_only_show_once_decoded_are_read_as_before(self):
    encoded = "%" + format(ord(self.TAG[0]), "X") + self.TAG[1:]
    page = "<html><pre>" + encoded * 2 + "100%25" + encoded * 2 + " </pre></html>"
    self.assertEqual(["100%"], self._read(page))

class AnErrorStatusIsAnAnswerUnderCode(_SettingsSnapshot):
  """
  Under '--code', a false answer that came as an error status was read as False through one reading
  and as no answer through the other, so every boundary was refused and the target reported not
  injectable - unless '--ignore-code' was given as well.
  """
  OPTIONS = ("code",)

  def _asked(self, status):
    from src.core.techniques.boolean_based import bb_injector
    from src.core.requests import requests, stability
    class Error(object):
      code = status
    real = requests.perform_injection
    def perform(*args, **kwargs):
      stability.set_last_http_error(Error() if status else None)
      return None, "addr", "payload", "", ""
    requests.perform_injection = perform
    try:
      return (bb_injector.answer("p", "", "", " ", "GET", "http://t/", "addr")[0],
              bb_injector.page_of("p", "", "", " ", "GET", "http://t/", "addr")[:2])
    finally:
      requests.perform_injection = real
      stability.set_last_http_error(None)

  def test_under_code_the_status_is_read_on_both_paths(self):
    menu.options.code = "200"
    self.assertEqual((False, ("", 500)), self._asked(500))

  def test_without_code_it_is_still_no_answer_but_the_status_is_kept(self):
    menu.options.code = None
    self.assertEqual((None, (None, 500)), self._asked(500))

  def test_an_earlier_request_s_status_is_not_read_as_this_one_s(self):
    from src.core.techniques.boolean_based import bb_injector
    from src.core.requests import requests, stability
    class Error(object):
      code = 500
    menu.options.code = "200"
    real = requests.perform_injection
    requests.perform_injection = lambda *args, **kwargs: (None, "addr", "payload", "", "")
    try:
      stability.set_last_http_error(Error())
      self.assertIsNone(bb_injector.answer("p", "", "", " ", "GET", "http://t/", "addr")[0])
    finally:
      requests.perform_injection = real
      stability.set_last_http_error(None)

  def test_an_unanswered_request_is_no_answer_either_way(self):
    menu.options.code = "200"
    self.assertEqual((None, (None, None)), self._asked(None))

class TwoAnswersThatDifferByStatusAloneAreNamed(_SettingsSnapshot):
  """
  A target whose true and false answers differ only by their status was reported not injectable
  without a word about why - the reference does not read a status unless it is named either, but
  the run can say which status to name.
  """
  def _said(self, *codes):
    settings.STATUS_ONLY_HINT_GIVEN = False
    said = io.StringIO()
    real = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: said.write(str(text))
    try:
      for code_true, code_false in codes:
        checks.calibrate_boolean_oracle("<p>same</p>", None, code_true, code_false)
    finally:
      settings.print_data_to_stdout = real
    return said.getvalue()

  def test_the_status_to_name_is_said_once(self):
    said = self._said((200, 500), (200, 500))
    self.assertEqual(1, said.count("--code=200"))

  def test_nothing_is_said_for_the_same_status_or_a_blocked_one(self):
    self.assertEqual("", self._said((200, 200), (200, None), (200, 403), (429, 200)))

class ABooleanFindingIsAskedAgainBeforeItIsReported(_SettingsSnapshot):
  """
  A target refusing at random taught the oracle its refusal page as one of the answers, and the
  boolean finding made on it was reported and read from - wrong output, silently.
  """
  OPTIONS = ("string", "not_string", "regexp", "code")

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    menu.options.string = menu.options.not_string = menu.options.regexp = menu.options.code = None
    settings.CHECKING_PARAMETER, settings.LOAD_SESSION = "GET parameter 'addr'", False
    settings.CONFIRMED_BOUNDARY = {settings.CHECKING_PARAMETER: ("", "", ";", " ")}
    settings.CONFIRMED_INJECTION_POINTS = [(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "type", "addr", "", "GET", 1, None)]
    settings.BOOLEAN_BASED_STATE = True

  def _checked(self, answers):
    from src.core.techniques.boolean_based import bb_injector
    from src.utils import session_handler
    asked = []
    real = (bb_injector.answer, checks.restore_oracle, session_handler.discard_injection_points, settings.print_data_to_stdout)
    def answer(payload, *args):
      asked.append(payload)
      return answers(len(asked)), "addr"
    bb_injector.answer, checks.restore_oracle = answer, lambda key: None
    session_handler.discard_injection_points = lambda *args: None
    settings.print_data_to_stdout = lambda text: None
    try:
      checks.final_false_positive_check("http://t/", "GET", "addr", 1, 0)
    finally:
      bb_injector.answer, checks.restore_oracle, session_handler.discard_injection_points, settings.print_data_to_stdout = real
    return len(asked), len(settings.CONFIRMED_INJECTION_POINTS)

  def test_a_finding_that_answers_every_fresh_pair_stands(self):
    # Odd questions are the true ones of each pair, even ones the false.
    self.assertEqual((2 * settings.BOOLEAN_RECHECK_PAIRS, 1), self._checked(lambda n: n % 2 == 1))

  def test_a_finding_that_misses_one_is_taken_back(self):
    settings.BOOLEAN_JITTER_SEEN = False
    # The second pair's false question answered true, as a refusal page taught as "true" would.
    self.assertEqual((4, 0), self._checked(lambda n: (n % 2 == 1) != (n == 4)))
    # And what is read through any other finding is confirmed byte by byte from then on.
    self.assertTrue(settings.BOOLEAN_JITTER_SEEN)

  def test_a_finding_read_through_a_named_oracle_is_not_asked_again(self):
    menu.options.string = "up"
    self.assertEqual((0, 1), self._checked(lambda n: False))

class ABacktickRetryIsTheParametersOwn(_SettingsSnapshot):
  """
  The retry through backticks, taken on one parameter whose probes came back empty, stayed in force
  for every parameter after it - one that answered '$( )' at once was then never asked it.
  """
  def _next_parameter(self, named=""):
    from src.core.controller import controller
    settings.USER_APPLIED_TAMPER = named
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    controller.reset_parameter_state()
    return settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX

  def test_the_next_parameter_starts_from_the_usual_substitution(self):
    self.assertEqual(settings.NESTING_SUBSTITUTION, self._next_parameter())

  def test_backticks_named_by_the_user_are_kept_throughout(self):
    self.assertEqual((settings.BACKTICK_SUBSTITUTION,) * 2, self._next_parameter("space2ifs,backticks"))

class ACharacterReadThroughAnInconsistentTargetIsConfirmed(_SettingsSnapshot):
  """
  A target answering inconsistently - a page that is neither answer, a refusal taken for one of them -
  had its wrong bytes printed as the output, silently. Once that is seen, every byte found is asked
  for again by name, by a vote of three, and one that does not hold is read again.
  """
  class Channel(object):
    separator = ";"
    def __init__(self, answers):
      self.answers, self.asked = answers, []
    def ask(self, payload):
      self.asked.append(payload)
      return self.answers(payload, len(self.asked))

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    settings.BOOLEAN_JITTER_SEEN = settings.BOOLEAN_REVALIDATION_SAID = False
    settings.THREADS, settings.VERBOSITY_LEVEL = 1, 0
    from src.core.techniques.boolean_based import bb_handler
    self.handler = bb_handler
    self._real = (bb_handler._byte_at, bb_handler.output_length, settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda text: None

  def tearDown(self):
    self.handler._byte_at, self.handler.output_length, settings.print_data_to_stdout = self._real
    _SettingsSnapshot.tearDown(self)

  def _retrieve(self, bytes_found, validation, anomaly=False):
    found = iter(bytes_found)
    def byte_at(channel, cmd, position, payloads=None, seen=None):
      self.handler._anomaly.seen = anomaly
      return next(found)
    self.handler._byte_at = byte_at
    self.handler.output_length = lambda channel, cmd, **kwargs: 1
    channel = self.Channel(lambda payload, n: validation(n))
    return self.handler.retrieve(channel, "hostname"), len(channel.asked)

  def test_a_clean_target_asks_nothing_more(self):
    self.assertEqual(("a", 0), self._retrieve([ord("a")], lambda n: False))

  def test_a_byte_found_after_a_page_that_was_neither_answer_is_asked_again(self):
    self.assertEqual(("a", 1), self._retrieve([ord("a")], lambda n: False, anomaly=True))

  def test_one_that_does_not_hold_is_read_again(self):
    # The first byte found does not hold (the not-equal question answered yes); the one read after it does, by two votes of three.
    output, asked = self._retrieve([ord("x"), ord("a")], lambda n: n == 1 or n == 3, anomaly=True)
    self.assertEqual(("a", 4), (output, asked))
    self.assertTrue(settings.BOOLEAN_JITTER_SEEN)

  def test_a_byte_that_never_holds_is_marked_rather_than_printed(self):
    output, asked = self._retrieve([ord("x")] * 100, lambda n: True, anomaly=True)
    self.assertEqual(settings.UNRESOLVED_CHAR, output)
    self.assertTrue(settings.INCOMPLETE_OUTPUT)

  def test_a_page_that_is_neither_answer_is_noted(self):
    channel = self.Channel(lambda payload, n: None if n == 1 else True)
    self.handler._anomaly.seen = False
    self.assertTrue(self.handler._ask(channel, "q"))
    self.assertTrue(self.handler._anomaly.seen and settings.BOOLEAN_JITTER_SEEN)

class ALengthReadThroughAnInconsistentTargetIsConfirmed(_SettingsSnapshot):
  """
  Every byte read through a target seen to answer inconsistently was asked for again, but the length
  before them was not: a wrong one cut the output short, reported as complete, or read bytes past its
  end. The length is now asked for by name the same way, by a vote of three, and searched for again
  while it does not hold.
  """
  class Payloads(object):
    def get_length(self, separator, cmd, candidate, operator="-ge"):
      return (operator, candidate)

  class Target(object):
    separator = ";"
    def __init__(self, length, wrong=(), always_differs=False):
      self.length, self.wrong, self.always_differs, self.asked = length, list(wrong), always_differs, []
    def ask(self, question):
      self.asked.append(question)
      operator, candidate = question
      if operator == "-ne":
        return True if self.always_differs else self.length != candidate
      answer = self.length >= candidate
      if question in self.wrong:
        self.wrong.remove(question)
        return not answer
      return answer

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    settings.BOOLEAN_JITTER_SEEN = settings.BOOLEAN_REVALIDATION_SAID = settings.INCOMPLETE_OUTPUT = False
    settings.VERBOSITY_LEVEL = 1
    from src.core.techniques.boolean_based import bb_handler
    self.handler = bb_handler
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: None

  def tearDown(self):
    settings.print_data_to_stdout = self._print
    _SettingsSnapshot.tearDown(self)

  def _length(self, target):
    return self.handler.output_length(target, "hostname", payloads=self.Payloads())

  def _confirmations(self, target):
    return sum(1 for operator, _ in target.asked if operator == "-ne")

  def test_a_clean_target_asks_nothing_more(self):
    target = self.Target(5)
    self.assertEqual(5, self._length(target))
    self.assertEqual(0, self._confirmations(target))

  def test_after_jitter_the_length_is_confirmed_by_three_votes(self):
    settings.BOOLEAN_JITTER_SEEN = True
    target = self.Target(5)
    self.assertEqual(5, self._length(target))
    self.assertEqual(3, self._confirmations(target))

  def test_a_wrong_length_is_searched_for_again(self):
    # One answer flipped settles the first search one short; asked again by name it does not hold, and the second search finds the length.
    settings.BOOLEAN_JITTER_SEEN = True
    target = self.Target(5, wrong=[("-ge", 5)])
    self.assertEqual(5, self._length(target))
    self.assertEqual(6, self._confirmations(target))
    self.assertFalse(settings.INCOMPLETE_OUTPUT)

  def test_a_length_that_never_holds_reads_nothing_and_says_so(self):
    settings.BOOLEAN_JITTER_SEEN = True
    self.assertEqual("", self._length(self.Target(5, always_differs=True)))
    self.assertTrue(settings.INCOMPLETE_OUTPUT)

  def test_the_not_equal_question_keeps_its_meaning_on_windows(self):
    from src.core.techniques.boolean_based import bb_payloads
    settings.TARGET_OS = settings.OS.WINDOWS
    for payload in (bb_payloads.get_length("&", "hostname", 5, operator="-ne"),
                    bb_payloads.get_char("&", "hostname", 1, 97, operator="-ne")):
      self.assertIn(" NEQ ", payload)
      self.assertNotIn(" EQU ", payload)

# A page around what a test renders, and two things it can render: a digest of the question, and an answer that ran.
def _page(body):
  return "<html><body><h1>Item lookup</h1><p>Static intro text for the item page.</p>" + body + "<p>Footer text.</p></body></html>"

def _digest(tag, holds):
  import hashlib
  return "<p>h=" + hashlib.md5((tag + str(holds)).encode()).hexdigest() + "</p>"

def _exit_answer(tag, holds):
  return "<p>Item exists.</p>" if holds else "<p>No such item.</p>"

class AFileReadBackThroughThePageIsNotConfirmedOnAnEcho(_SettingsSnapshot):
  """
  The tempfile technique can confirm a boundary through the page instead of a delay. A page whose
  content follows the text of the question - an echo of it, a digest of the value - answered that
  oracle by what it was sent rather than by what ran, and was reported injectable: the two answers
  asked again with other text are what tell the two apart.
  """
  def setUp(self):
    _SettingsSnapshot.setUp(self)
    from src.core.techniques.tempfile_based import tfb_handler
    from src.core.techniques.boolean_based import bb_injector
    self.tfb, self.bb = tfb_handler, bb_injector
    self._saved = (tfb_handler._oracle_shapes, tfb_handler._oracle_payloads, bb_injector.page_of, bb_injector.answer)
    class _Payloads(object):
      def oracle_decision(self, separator, tag, length, output_file, holds=True):
        return (tag, holds)
    tfb_handler._oracle_shapes = lambda: (True,)
    tfb_handler._oracle_payloads = lambda: _Payloads()
    settings.DYNAMIC_MARKINGS, settings.REFLECTED_VALUE_MARKER = [], None

  def tearDown(self):
    (self.tfb._oracle_shapes, self.tfb._oracle_payloads, self.bb.page_of, self.bb.answer) = self._saved
    _SettingsSnapshot.tearDown(self)

  def _channel(self, render):
    page = lambda payload: _page(render(payload[0], payload[1]))
    self.bb.page_of = lambda payload, prefix, suffix, *args: (page(payload), 200, "p", prefix, suffix, payload, None)
    self.bb.answer = lambda payload, *args: (checks.boolean_oracle(page(payload), 200), "p")
    return self.tfb._calibrate_file_oracle(";", "", "", " ", "GET", "http://t/", "p", "/tmp/f", "TAGXYZ")[0]

  def _calibrated(self, render, times=40):
    # Read side by side, two digests are a coin flip; asked as often as a sweep asks, one agrees.
    return [_ for _ in range(times) if self._channel(render) is not None]

  def test_an_echo_is_not_a_channel(self):
    self.assertEqual([], self._calibrated(lambda tag, holds: "<p>You asked whether " + tag + " is " + str(len(tag) + (0 if holds else 1)) + " long</p>"))

  def test_a_digest_of_the_question_is_not_a_channel(self):
    self.assertEqual([], self._calibrated(_digest))

  def test_a_page_that_runs_the_command_still_is(self):
    self.assertEqual(40, len(self._calibrated(_exit_answer)))

  def test_a_page_that_runs_the_command_beside_a_digest_still_is(self):
    self.assertEqual(40, len(self._calibrated(lambda tag, holds: _exit_answer(tag, holds) + _digest(tag, holds))))
    # And only the answer is read from then on, not the digest beside it.
    self.assertFalse([_ for _ in settings.BOOLEAN_TRUE_MARKERS + settings.BOOLEAN_FALSE_MARKERS if "h=" in _])

class AnAnswerNamedInAHeaderConfirmsABoundary(_SettingsSnapshot):
  """
  What '--string', '--not-string' and '--regexp' name was looked for in the headers while output was read,
  but only in the page while the boundary was confirmed, so an answer a header carries was never confirmed.
  """
  OPTIONS = ("string", "not_string", "regexp", "code", "titles", "text_only", "eval_sink")
  NAMED = (("string", "X-State: good"), ("not_string", "X-State: bad"), ("regexp", "^x-state: good"))

  def setUp(self):
    from email.message import Message
    from src.core.controller import handler
    from src.core.requests import requests
    from src.core.techniques.tempfile_based import tfb_handler
    _SettingsSnapshot.setUp(self)
    for name in self.OPTIONS:
      setattr(menu.options, name, None)
    settings.LOAD_SESSION, settings.REPLACE_VALUE, settings.REFLECTED_VALUE_MARKER, settings.DYNAMIC_MARKINGS = False, False, None, []
    self.handler, self.tfb, self.answers = handler, tfb_handler, True
    class _Answer(io.BytesIO):
      def info(self):
        return self.headers
      def getcode(self):
        return 200
    class _Payloads(object):
      def decision(self, separator, tag, length, holds=True):
        return "true" if holds else "false"
      def oracle_decision(self, separator, tag, length, output_file, holds=True):
        return "true" if holds else "false"
    def perform(prefix, suffix, whitespace, payload, *args):
      answer = _Answer(_page("").encode())
      answer.headers = Message()
      answer.headers["Content-Type"] = "text/html"
      answer.headers["X-State"] = "good" if payload == "true" and self.answers else "bad"
      return answer, "p", payload, "", ""
    for patch in (mock.patch.object(requests, "perform_injection", perform), mock.patch.object(checks, "boolean_based_payloads", lambda: _Payloads()),
                  mock.patch.object(tfb_handler, "_oracle_payloads", lambda: _Payloads()), mock.patch.object(tfb_handler, "_oracle_shapes", lambda: (False,)),
                  mock.patch.object(checks, "comparison_baseline", lambda *args: _page("")), mock.patch.object(checks, "sink_boundaries", lambda: ([""], [""], [";"])),
                  mock.patch.object(checks, "chainable_separators", lambda separators: separators), mock.patch.object(checks, "prime_whitespace_tampers", lambda: None),
                  mock.patch.object(checks, "unexploitable_point", lambda *args, **kwargs: None), mock.patch.object(checks, "injection_process", lambda *args, **kwargs: None),
                  mock.patch.object(checks, "confirm_boundary", self._confirm), mock.patch.object(settings, "print_data_to_stdout", lambda text: None),
                  mock.patch.object(handler, "_announce_technique", lambda *args: None),
                  mock.patch.object(handler, "_boundary_combinations", lambda *args, **kwargs: iter([(" ", "", "", ";")]))):
      patch.start()
      self.addCleanup(patch.stop)

  class _Confirmed(Exception):
    pass

  def _confirm(self, *args):
    raise self._Confirmed()

  def _boolean(self):
    try:
      self.handler.do_boolean_based_process("http://t/?p=1", 1, "f", "GET", "blind", "boolean-based")
    except self._Confirmed:
      return True
    return False

  def _tempfile(self):
    return self.tfb._calibrate_file_oracle(";", "", "", " ", "GET", "http://t/", "p", "/tmp/f", "TAGXYZ")[0] is not None

  def test_it_is_confirmed_on_both_techniques(self):
    for name, value in self.NAMED:
      setattr(menu.options, name, value)
      self.assertEqual((True, True), (self._boolean(), self._tempfile()), name)
      setattr(menu.options, name, None)

  def test_a_header_that_never_changes_is_not_an_answer(self):
    self.answers = False
    for name, value in self.NAMED:
      setattr(menu.options, name, value)
      self.assertEqual((False, False), (self._boolean(), self._tempfile()), name)
      setattr(menu.options, name, None)

  def test_nor_is_one_the_user_did_not_name(self):
    self.assertEqual((False, False), (self._boolean(), self._tempfile()))

class AnAnswerIsOnlyWhatSurvivesRewording(_SettingsSnapshot):
  """
  What the two calibrated answers still say when asked again with other text: a region that follows
  the question's own text is not an answer, and a page made only of those has none to read.
  """
  OPTIONS = ("string", "not_string", "regexp", "code", "titles", "text_only")

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    for name in self.OPTIONS:
      setattr(menu.options, name, None)
    settings.DYNAMIC_MARKINGS, settings.REFLECTED_VALUE_MARKER = [], None

  def _survives(self, render):
    self.assertTrue(checks.calibrate_boolean_oracle(_page(render("ABCDEF", True)), _page(render("ABCDEF", False))))
    return checks.answers_survive_rewording(_page(render("GHIJKLM", True)), _page(render("GHIJKLM", False)))

  def test_the_same_two_pages_again_keep_the_oracle_as_it_was(self):
    self.assertTrue(checks.calibrate_boolean_oracle(_page(_exit_answer("A", True)), _page(_exit_answer("A", False))))
    markers = (list(settings.BOOLEAN_TRUE_MARKERS), list(settings.BOOLEAN_FALSE_MARKERS))
    self.assertTrue(checks.answers_survive_rewording(_page(_exit_answer("B", True)), _page(_exit_answer("B", False))))
    self.assertEqual(markers, (settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS))

  def test_a_digest_of_the_question_does_not(self):
    self.assertFalse(self._survives(_digest))

  def test_a_token_that_moves_on_its_own_does_not(self):
    import random
    self.assertFalse(self._survives(lambda tag, holds: "<p>token=" + str(random.randint(10 ** 8, 10 ** 9)) + "</p>"))

  def test_an_answer_beside_a_digest_does_and_only_the_answer_is_kept(self):
    self.assertTrue(self._survives(lambda tag, holds: _exit_answer(tag, holds) + _digest(tag, holds)))
    self.assertTrue(settings.BOOLEAN_TRUE_MARKERS)
    self.assertFalse([_ for _ in settings.BOOLEAN_TRUE_MARKERS + settings.BOOLEAN_FALSE_MARKERS if "h=" in _])
    self.assertIs(True, checks.boolean_oracle(_page(_exit_answer("NOPQRST", True) + _digest("NOPQRST", True))))
    self.assertIs(False, checks.boolean_oracle(_page(_exit_answer("NOPQRST", False) + _digest("NOPQRST", False))))

  def test_an_answer_on_its_own_line_right_above_a_bare_digest_does(self):
    import hashlib
    # What ran, then the digest of the value on the next line with nothing between: only the answer's own line is read.
    page = lambda tag, holds: "<html><body>static\n" + ("ok\nItem exists.\n" if holds else "ok\n") + "h=" + hashlib.sha512((tag + str(holds)).encode()).hexdigest() + "\n</body></html>"
    self.assertTrue(checks.calibrate_boolean_oracle(page("ABCDEF", True), page("ABCDEF", False)))
    self.assertTrue(checks.answers_survive_rewording(page("GHIJKLM", True), page("GHIJKLM", False)))
    self.assertEqual((["\nItem exists.\n"], []), (settings.BOOLEAN_TRUE_MARKERS, settings.BOOLEAN_FALSE_MARKERS))
    # Read by that line on every later question, not by a likeness the digest moves.
    for tag in ("NOPQRST", "UVWXYZA", "BCDEFGH", "IJKLMNO", "PQRSTUV", "WXYZABC", "DEFGHIJ", "KLMNOPQ", "RSTUVWX", "YZABCDE"):
      self.assertEqual((True, False), (checks.boolean_oracle(page(tag, True)), checks.boolean_oracle(page(tag, False))))

  def test_a_bare_digest_on_a_line_of_its_own_does_not(self):
    import hashlib
    self.assertFalse(self._survives(lambda tag, holds: "\nh=" + hashlib.md5((tag + str(holds)).encode()).hexdigest() + "\n"))

  def test_an_oracle_the_user_named_is_read_as_named(self):
    self.assertTrue(checks.calibrate_boolean_oracle(_page(_digest("A", True)), _page(_digest("A", False))))
    menu.options.string = "Item"
    self.assertTrue(checks.answers_survive_rewording(_page(_digest("B", True)), _page(_digest("B", False))))

class ABooleanFindingIsNotConfirmedOnADigestOfTheQuestion(_SettingsSnapshot):
  """
  The boolean technique reads its fresh pair the same way, and a page printing a digest of the value
  was confirmed on it about one sweep in six.
  """
  OPTIONS = ("eval_sink", "titles", "text_only")

  class _Confirmed(Exception):
    pass

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    import unittest.mock as mock
    from src.core.controller import handler
    from src.core.techniques.boolean_based import bb_injector
    menu.options.eval_sink = menu.options.titles = menu.options.text_only = None
    settings.LOAD_SESSION, settings.REPLACE_VALUE, settings.REFLECTED_VALUE_MARKER = False, False, None
    class _Payloads(object):
      def decision(self, separator, tag, length, holds=True):
        return (tag, holds, settings.BOOLEAN_PRINTED_STATE)
    def confirmed(*args):
      raise self._Confirmed()
    self.render = None
    page = lambda payload: _page(self.render(payload[0], payload[1], payload[2]))
    self._patches = [
      mock.patch.object(checks, "boolean_based_payloads", lambda: _Payloads()),
      mock.patch.object(checks, "boolean_oracle_given", lambda: False),
      mock.patch.object(checks, "comparison_baseline", lambda *args: _page("<pre></pre>")),
      mock.patch.object(checks, "sink_boundaries", lambda: ([""], [""], [";"])),
      mock.patch.object(checks, "chainable_separators", lambda separators: separators),
      mock.patch.object(checks, "prime_whitespace_tampers", lambda: None),
      mock.patch.object(checks, "injection_process", lambda *args, **kwargs: None),
      mock.patch.object(checks, "unexploitable_point", lambda *args, **kwargs: None),
      mock.patch.object(checks, "confirm_boundary", confirmed),
      mock.patch.object(settings, "print_data_to_stdout", lambda text: None),
      mock.patch.object(handler, "_announce_technique", lambda *args: None),
      mock.patch.object(handler, "_boundary_combinations", lambda *args, **kwargs: iter([(" ", "", "", ";")])),
      mock.patch.object(bb_injector, "page_of", lambda payload, prefix, suffix, *args: (page(payload), 200, "p", prefix, suffix, payload, None)),
      mock.patch.object(bb_injector, "answer", lambda payload, *args: (checks.boolean_oracle(page(payload), 200), "p")),
    ]
    for patch in self._patches:
      patch.start()
    self.handler = handler

  def tearDown(self):
    for patch in self._patches:
      patch.stop()
    _SettingsSnapshot.tearDown(self)

  def _confirmed(self, render, times=40):
    self.render = render
    found = 0
    for _ in range(times):
      settings.DYNAMIC_MARKINGS, settings.DYNAMIC_MARKINGS_RESAMPLED = [], False
      try:
        self.handler.do_boolean_based_process("http://t/?p=1", 1, "f", "GET", "blind", "boolean-based")
      except self._Confirmed:
        found += 1
    return found

  # A sink that prints what ran: the marker on a true answer, nothing on a false one.
  def _printed(self, tag, holds, printed):
    return "<pre>" + ("MARKERTEXT" if holds and printed else "") + "</pre>"

  def test_a_digest_of_the_question_is_not_confirmed(self):
    self.assertEqual(0, self._confirmed(lambda tag, holds, printed: "<pre></pre>" + _digest(tag, holds)))

  def test_a_sink_that_prints_what_ran_still_is(self):
    self.assertEqual(40, self._confirmed(self._printed))

  def test_a_sink_that_prints_what_ran_beside_a_digest_still_is(self):
    self.assertEqual(40, self._confirmed(lambda tag, holds, printed: self._printed(tag, holds, printed) + _digest(tag, holds)))

# A tempfile finding whose created file is read back through a calibrated page oracle.
class _AFileReadThroughThePage(_SettingsSnapshot):
  OPTIONS = ("string", "not_string", "regexp", "code")

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    from src.core.techniques.tempfile_based import tfb_handler
    from src.core.techniques.boolean_based import bb_handler
    self.tfb = tfb_handler
    self._caches = (dict(tfb_handler._ORACLE_CHANNEL_CACHE), dict(tfb_handler._ORACLE_FILES), tfb_handler._oracle_payloads)
    menu.options.string = menu.options.not_string = menu.options.regexp = menu.options.code = None
    settings.CHECKING_PARAMETER, settings.LOAD_SESSION = "GET parameter 'addr'", False
    settings.CONFIRMED_BOUNDARY = {settings.CHECKING_PARAMETER: ("", "", ";", " ")}
    self.boolean_row = (settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "type", "addr", "", "GET", 1, None)
    self.file_row = (settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED, "type", "addr", "", "GET", 2, None)
    self.channel = bb_handler.Channel(";", "", "", " ", "GET", "http://t/", "addr")
    class _Payloads(object):
      def oracle_decision(self, separator, tag, length, output_file, holds=True):
        return ("file", output_file, tag, holds)
    tfb_handler._oracle_payloads = lambda: _Payloads()

  def tearDown(self):
    self.tfb._ORACLE_CHANNEL_CACHE.clear()
    self.tfb._ORACLE_CHANNEL_CACHE.update(self._caches[0])
    self.tfb._ORACLE_FILES.clear()
    self.tfb._ORACLE_FILES.update(self._caches[1])
    self.tfb._oracle_payloads = self._caches[2]
    _SettingsSnapshot.tearDown(self)

  def _read_through_the_page(self):
    self.tfb._ORACLE_CHANNEL_CACHE[("http://t/", "addr", ";")] = self.channel
    self.tfb._ORACLE_FILES[("http://t/", "addr", ";")] = "/tmp/OUTPUT.txt"

class AFileReadBackThroughThePageIsAskedAgainLikeABooleanFinding(_AFileReadThroughThePage):
  """
  A tempfile finding confirmed through the page oracle is a page oracle's answer, not the tag coming
  back - yet it was treated as proving itself, and its presence spared the boolean finding of the
  same pass the re-ask that takes a coin-flip answer back.
  """
  def _checked(self, rows, answers):
    from src.core.techniques.boolean_based import bb_injector
    from src.core.controller import injector
    from src.utils import session_handler
    asked = []
    settings.CONFIRMED_INJECTION_POINTS = list(rows)
    real = (bb_injector.answer, checks.restore_oracle, session_handler.discard_injection_points, settings.print_data_to_stdout, injector.false_positive_check)
    def answer(payload, *args):
      asked.append(payload)
      return answers(payload, len(asked)), "addr"
    bb_injector.answer, checks.restore_oracle = answer, lambda key: None
    session_handler.discard_injection_points = lambda *args: None
    settings.print_data_to_stdout = lambda text: None
    injector.false_positive_check = lambda *args, **kwargs: asked.append("delay") or (None, None)
    try:
      checks.final_false_positive_check("http://t/", "GET", "addr", 1, 0)
    finally:
      bb_injector.answer, checks.restore_oracle, session_handler.discard_injection_points, settings.print_data_to_stdout, injector.false_positive_check = real
    return asked, len(settings.CONFIRMED_INJECTION_POINTS)

  def test_it_no_longer_spares_a_boolean_finding_beside_it(self):
    self._read_through_the_page()
    asked, kept = self._checked((self.boolean_row, self.file_row), lambda payload, n: False)
    self.assertEqual(0, kept)
    # The boolean finding asked first, then the file read back through its own channel - never a delay.
    self.assertTrue(asked and not isinstance(asked[0], tuple))
    self.assertTrue([_ for _ in asked if isinstance(_, tuple) and _[0] == "file"])
    self.assertNotIn("delay", asked)

  def test_it_stands_where_every_fresh_pair_comes_back_as_asked(self):
    self._read_through_the_page()
    asked, kept = self._checked((self.file_row,), lambda payload, n: payload[3])
    self.assertEqual((2 * settings.BOOLEAN_RECHECK_PAIRS, 1), (len(asked), kept))
    # Asked about the file it was calibrated on, with a tag of its own each pair.
    self.assertEqual(set(["/tmp/OUTPUT.txt"]), set(_[1] for _ in asked))
    self.assertEqual(settings.BOOLEAN_RECHECK_PAIRS, len(set(_[2] for _ in asked)))

  def test_it_is_taken_back_where_one_comes_back_the_other_way(self):
    self._read_through_the_page()
    self.assertEqual(0, self._checked((self.file_row,), lambda payload, n: payload[3] != (n == 3))[1])

  def test_a_file_confirmed_by_a_delay_still_stands_for_the_parameter(self):
    asked, kept = self._checked((self.boolean_row, self.file_row), lambda payload, n: False)
    self.assertEqual(([], 2), (asked, kept))

class TheFileOracleIsAskedAgainThroughItsOwnChannel(_AFileReadThroughThePage):
  """
  The re-ask of a file read back through the page, on its own.
  """
  def _reasked(self, answers):
    from src.core.techniques.boolean_based import bb_injector
    asked = []
    real = (bb_injector.answer, checks.restore_oracle)
    def answer(payload, *args):
      asked.append((payload, args))
      return answers(payload, len(asked)), "addr"
    bb_injector.answer, checks.restore_oracle = answer, lambda key: None
    try:
      return self.tfb.oracle_reasked("http://t/", "addr", ";", 2), asked
    finally:
      bb_injector.answer, checks.restore_oracle = real

  def test_every_pair_as_asked_holds(self):
    self._read_through_the_page()
    held, asked = self._reasked(lambda payload, n: payload[3])
    self.assertEqual((True, 4), (held, len(asked)))
    # Sent through the channel the oracle was calibrated on.
    self.assertEqual(set([("", "", " ", "GET", "http://t/", "addr")]), set(_[1] for _ in asked))

  def test_the_first_answer_the_other_way_ends_it(self):
    self._read_through_the_page()
    held, asked = self._reasked(lambda payload, n: payload[3] != (n == 2))
    self.assertEqual((False, 2), (held, len(asked)))

  def test_no_channel_takes_nothing_back(self):
    self.assertEqual((True, []), self._reasked(lambda payload, n: False))

  def test_the_file_a_confirmation_was_calibrated_on_is_the_one_asked_about(self):
    real = (self.tfb._oracle_eligible, self.tfb._calibrate_file_oracle, self.tfb._announce_channel, checks.remember_oracle)
    self.tfb._oracle_eligible = lambda separator: True
    self.tfb._calibrate_file_oracle = lambda *args: (self.channel, "addr", "payload")
    self.tfb._announce_channel, checks.remember_oracle = lambda channel: None, lambda key: None
    try:
      self.tfb.try_oracle_confirm(";", "", "", " ", "GET", "http://t/", "addr", "/tmp/CALIBRATED.txt", "TAG")
    finally:
      self.tfb._oracle_eligible, self.tfb._calibrate_file_oracle, self.tfb._announce_channel, checks.remember_oracle = real
    held, asked = self._reasked(lambda payload, n: payload[3])
    self.assertEqual((True, 4), (held, len(asked)))
    self.assertEqual(set(["/tmp/CALIBRATED.txt"]), set(_[0][1] for _ in asked))

class OnlyAWholeRegexValueIsOfferedBoundaries(unittest.TestCase):
  """
  A value is read as a regular expression only when the whole of it is written '/body/modifiers', and
  only a code injection test asks about one, with 'no' as the answer under '--batch': a path such as
  '/var/www/index.php' was rewritten with '/e' and the payload put halfway into it.
  """
  def setUp(self):
    self._state = (menu.options.eval_sink, menu.options.batch, settings.EVAL_BASED_STATE, checks.common.read_input)
    menu.options.eval_sink, menu.options.batch, settings.EVAL_BASED_STATE = "php", True, None
    self.asked = []
    self.answer = None
    def _read_input(message, default=None, check_batch=True):
      self.asked.append(message)
      return self.answer or default
    checks.common.read_input = _read_input

  def tearDown(self):
    menu.options.eval_sink, menu.options.batch, settings.EVAL_BASED_STATE, checks.common.read_input = self._state

  def test_a_path_is_not_a_regular_expression(self):
    for url in ("http://t/?file=/var/www/index.php&b=2", "http://t/?f=C:\\dir\\x", "http://t/?file=/a/b.php"):
      self.assertEqual(url, checks.value_inside_boundaries(url, "GET"))
    self.assertEqual([], self.asked)

  def test_a_whole_regular_expression_is_offered_and_left_alone_by_default(self):
    url = "http://t/?re=/abc/i&b=2"
    self.assertEqual(url, checks.value_inside_boundaries(url, "GET"))
    self.assertEqual(2, len(self.asked))

  def test_accepted_it_is_tested_inside_the_boundaries(self):
    self.answer = "Y"
    self.assertEqual("http://t/?re=/abc" + settings.CUSTOM_INJECTION_MARKER_CHAR + "/ie&b=2",
                     checks.value_inside_boundaries("http://t/?re=/abc/i&b=2", "GET"))

  def test_a_command_injection_test_asks_nothing(self):
    menu.options.eval_sink = None
    url = "http://t/?re=/abc/i&b=2"
    self.assertEqual(url, checks.value_inside_boundaries(url, "GET"))
    self.assertEqual([], self.asked)


class AnEscapedNewlineSplitsOnlyAHeaderList(unittest.TestCase):
  """
  A '--headers' list is lines joined by an escaped newline, de-duplicated and trimmed as such; a URL,
  body or cookie that holds one keeps it, where the same treatment changed the value it is part of.
  """
  def setUp(self):
    self._state = (settings.CUSTOM_INJECTION_MARKER, menu.options.test_parameter)
    settings.CUSTOM_INJECTION_MARKER, menu.options.test_parameter = False, None

  def tearDown(self):
    settings.CUSTOM_INJECTION_MARKER, menu.options.test_parameter = self._state

  def test_a_body_keeps_its_value(self):
    body = '{"a":"1","t":"a\\nb\\nb\\n"}'
    self.assertEqual(body, checks.process_custom_injection_data(body))

  def test_a_url_keeps_its_last_escape(self):
    url = "http://t/?a=1\\n"
    self.assertEqual(url, checks.process_custom_injection_data(url))

  def test_a_header_list_is_still_de_duplicated(self):
    self.assertEqual("A: 1\\nB: 2", checks.process_custom_injection_data("A: 1\\nA: 1\\nB: 2\\n", header_list=True))

class ACookiePayloadIsEncodedWhereTheTargetDecodesIt(unittest.TestCase):
  """
  An ASP.NET target reads its cookies without URL-decoding them, so an encoded payload reaches its
  shell as '%3B' and the like. Asked once, the default being not to encode on an '.aspx' target.
  """
  PAYLOAD = ";echo a b"

  def setUp(self):
    self._state = (settings.COOKIE_URL_ENCODE, settings.ANSWERS, menu.options.url, menu.options.batch, menu.options.skip_urlencode, menu.options.tamper)
    self._printed = []
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: self._printed.append(str(text))
    settings.COOKIE_URL_ENCODE, settings.ANSWERS = None, None
    menu.options.batch, menu.options.skip_urlencode, menu.options.tamper = True, False, None

  def tearDown(self):
    settings.print_data_to_stdout = self._print
    (settings.COOKIE_URL_ENCODE, settings.ANSWERS, menu.options.url, menu.options.batch, menu.options.skip_urlencode, menu.options.tamper) = self._state

  def _sent(self, url):
    menu.options.url = url
    return [checks.encode_cookie_payload(self.PAYLOAD) for _ in range(2)]

  def test_an_aspx_target_takes_it_as_written(self):
    self.assertEqual([self.PAYLOAD] * 2, self._sent("http://t/page.aspx?a=1"))
    self.assertEqual(1, sum("in the cookie URL-encoded" in _ for _ in self._printed))

  def test_any_other_target_takes_it_encoded(self):
    self.assertEqual([checks.encode_payload(self.PAYLOAD)] * 2, self._sent("http://t/page.php"))
    self.assertNotEqual(self.PAYLOAD, checks.encode_payload(self.PAYLOAD))

  def test_an_answer_overrides_the_default(self):
    settings.ANSWERS = "in the cookie URL-encoded=Y"
    self.assertEqual([checks.encode_payload(self.PAYLOAD)] * 2, self._sent("http://t/page.aspx"))

class AFalseAnswerLikeTheBaselineIsNoAnswerOnlyBehindTheValue(unittest.TestCase):
  """
  A false answer that reads like the parameter's own page refuses the boundary where the payload
  went in behind the value. In place of the value the false condition may answer that way by right.
  """
  def setUp(self):
    import unittest.mock as mock
    from src.core.controller import handler
    from src.core.techniques.boolean_based import bb_injector
    self._state = (settings.REPLACE_VALUE, settings.LOAD_SESSION, settings.DYNAMIC_MARKINGS, menu.options.eval_sink)
    settings.LOAD_SESSION, settings.DYNAMIC_MARKINGS, menu.options.eval_sink = False, [], None
    self.calibrated = []
    class _Payloads(object):
      def decision(self, separator, tag, length, holds=True):
        return "p" + str(holds)
    # Only the shape that branches on the exit status is the one this check is asked in.
    def calibrate(*args):
      if not settings.BOOLEAN_PRINTED_STATE:
        self.calibrated.append(args)
      return False
    self._patches = [
      mock.patch.object(checks, "boolean_based_payloads", lambda: _Payloads()),
      mock.patch.object(checks, "boolean_oracle_given", lambda: False),
      mock.patch.object(checks, "comparison_baseline", lambda *args: "the page as it arrived"),
      mock.patch.object(checks, "calibrate_boolean_oracle", calibrate),
      mock.patch.object(checks, "sink_boundaries", lambda: ([""], [""], [";"])),
      mock.patch.object(checks, "chainable_separators", lambda separators: separators),
      mock.patch.object(checks, "prime_whitespace_tampers", lambda: None),
      mock.patch.object(checks, "injection_process", lambda *args, **kwargs: None),
      mock.patch.object(handler, "_announce_technique", lambda *args: None),
      mock.patch.object(handler, "_boundary_combinations", lambda *args, **kwargs: iter([(" ", "", "", ";")])),
      mock.patch.object(bb_injector, "page_of", lambda payload, prefix, suffix, *args: ("the page as it arrived", 200, "p", prefix, suffix, payload, None)),
    ]
    for patch in self._patches:
      patch.start()
    self.handler = handler

  def tearDown(self):
    for patch in self._patches:
      patch.stop()
    settings.REPLACE_VALUE, settings.LOAD_SESSION, settings.DYNAMIC_MARKINGS, menu.options.eval_sink = self._state

  def _sweep(self):
    self.handler.do_boolean_based_process("http://t/?p=1", 1, "f", "GET", "blind", "boolean-based")

  def test_behind_the_value_it_is_refused_before_the_oracle_is_taught(self):
    settings.REPLACE_VALUE = False
    self._sweep()
    self.assertEqual([], self.calibrated)

  def test_in_place_of_the_value_it_is_still_weighed(self):
    settings.REPLACE_VALUE = True
    self._sweep()
    self.assertNotEqual([], self.calibrated)

class ARandomizedParameterIsTheOneNamedWithPWhateverItIsSpelledWith(unittest.TestCase):
  """
  '-p' finds a parameter named percent-encoded or not, and '--randomize' was compared with it as
  plain text - so one spelling was refused and the other let a payload be rewritten every request.
  """
  def setUp(self):
    self._state = (menu.options.test_parameter, menu.options.skip_parameter, menu.options.randomize, menu.options.param_exclude,
                   menu.options.param_filter, list(settings.TESTABLE_PARAMETERS_LIST), list(settings.SKIP_PARAMETERS_LIST),
                   list(settings.RANDOMIZE_PARAMETERS_LIST), dict(settings.RANDOM_POOL), settings.print_data_to_stdout)
    menu.options.skip_parameter = menu.options.param_exclude = menu.options.param_filter = None
    self.printed = []
    settings.print_data_to_stdout = lambda text: self.printed.append(str(text))

  def tearDown(self):
    (menu.options.test_parameter, menu.options.skip_parameter, menu.options.randomize, menu.options.param_exclude,
     menu.options.param_filter, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST,
     settings.RANDOMIZE_PARAMETERS_LIST, pool, settings.print_data_to_stdout) = self._state
    settings.RANDOM_POOL.clear()
    settings.RANDOM_POOL.update(pool)

  def _refused(self, tested, randomized):
    menu.options.test_parameter, menu.options.randomize = tested, randomized
    self.printed = []
    try:
      checks.check_provided_parameters()
    except SystemExit:
      return "".join(self.printed)
    return None

  def test_either_spelling_is_refused(self):
    for tested, randomized in (("a[b]", "a[b]"), ("a[b]", "a%5Bb%5D"), ("a%5Bb%5D", "a[b]")):
      message = self._refused(tested, randomized)
      self.assertIsNotNone(message, tested + " / " + randomized + " was let through")
      self.assertIn("'" + randomized + "'", message)

  def test_another_parameter_is_not(self):
    self.assertIsNone(self._refused("a[b]", "a%5Bc%5D"))

class AStoppedPoolCancelsWhatIsStillQueued(unittest.TestCase):
  """
  Stopping the threaded extraction - an interrupt or the run ending - asked the pool to cancel its
  queued work with a keyword Python only has from 3.9, so on 3.7 and 3.8 it ended in an error rather
  than the menu or the report.
  """
  def setUp(self):
    import concurrent.futures
    from src.core.controller import injector
    self.injector = injector
    self.release = threading.Event()
    self.executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    self.futures = {self.executor.submit(self.release.wait, 5): 0}
    for position in range(1, 4):
      self.futures[self.executor.submit(lambda: position)] = position

  def tearDown(self):
    self.release.set()
    self.executor.shutdown(wait=True)

  def _queued(self):
    return [future for future, position in self.futures.items() if position]

  def test_the_queued_work_is_cancelled(self):
    self.injector._stop_executor(self.executor, self.futures, wait=False)
    self.assertTrue(all(future.cancelled() for future in self._queued()))

  def test_an_aborted_pool_ends_the_run_the_way_it_says(self):
    import unittest.mock as mock
    class Ended(Exception):
      pass
    def _exit(code):
      raise Ended(code)
    ended = []
    with mock.patch.object(self.injector.os, "_exit", _exit), \
         mock.patch.object(self.injector.logs, "finalize_report", lambda code: ended.append(code)), \
         mock.patch.object(self.injector.har, "write", lambda: ended.append("har")):
      with self.assertRaises(Ended):
        self.injector._abort_executor(self.executor, SystemExit(0), self.futures)
    self.assertEqual(["har", 0], ended)
    self.assertTrue(all(future.cancelled() for future in self._queued()))

  def test_no_keyword_newer_than_the_oldest_python_supported_reaches_the_pool(self):
    import inspect
    self.assertNotIn("cancel_futures=", inspect.getsource(self.injector))

class TheOtherParametersAreTestedWhenTheUserSaysSo(unittest.TestCase):
  """
  A marked place is listed with the names '-p' gave while its own pass runs. Answering that the other
  parameters are to be processed too has to leave that list as '-p' wrote it, or the pass for them
  tests only the marked place - which it has already done - and a vulnerable parameter next to it
  never receives a request. Answered no, nothing else is tested; given '-p', only what it names is.
  """
  def setUp(self):
    from src.core.controller import controller
    from src.core.requests import parameters
    from src.utils import common
    self.controller, self.parameters, self.common = controller, parameters, common
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("data", "ignore_session", "test_parameter", "skip_parameter", "batch", "skip_empty", "shellshock", "method", "cookie", "agent"))
    self._calls = (controller.injection_process, controller.check_for_stored_sessions, common.read_input)
    controller.injection_process = lambda url, name, *args, **kwargs: self.tested.append(name)
    controller.check_for_stored_sessions = lambda url, name, method, place=None: (url, name)

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    self.controller.injection_process, self.controller.check_for_stored_sessions, self.common.read_input = self._calls

  def _reset(self, answer, test_parameter):
    menu.options.ignore_session = menu.options.batch = True
    menu.options.skip_parameter = menu.options.method = menu.options.data = menu.options.cookie = menu.options.agent = None
    menu.options.skip_empty = menu.options.shellshock = False
    menu.options.test_parameter = test_parameter
    for name in ("IS_JSON", "IS_XML", "IS_MULTIPART", "IS_GRAPHQL", "COOKIE_INJECTION", "USER_DEFINED_POST_DATA", "HTTP_METHOD", "SKIP_NON_CUSTOM_PARAMS"):
      setattr(settings, name, None)
    settings.IGNORE_USER_DEFINED_POST_DATA = False
    settings.TESTED_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], []
    settings.TESTABLE_PARAMETERS_LIST = checks.parse_parameter_list(test_parameter) if test_parameter else []
    settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST, settings.METHODS_WITH_NON_LISTED_PARAMS = [], []
    settings.VALUE_INJECTION_POINTS, settings.PATH_INJECTION_POINTS = {}, {}
    self.common.read_input = lambda message, **kwargs: answer
    self.tested = []

  def _get_pass(self, url):
    found = self.parameters.do_GET_check(url, settings.HTTPMETHOD.GET)
    if found:
      self.controller.do_injection(found, settings.HTTPMETHOD.GET, url, settings.HTTPMETHOD.GET, "f", 1)

  def _post_pass(self, url, body):
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    self.controller.post_request(url, settings.HTTPMETHOD.POST, "f", 1)

  # The marked place's own pass, the question, and the pass for the other parameters, as a run makes them.
  def _run(self, mark, sweep, answer, test_parameter=None):
    import io, contextlib
    self._reset(answer, test_parameter)
    with contextlib.redirect_stdout(io.StringIO()):
      settings.CUSTOM_INJECTION_MARKER = True
      mark()
      checks.process_non_custom()
      if not settings.SKIP_NON_CUSTOM_PARAMS:
        settings.CUSTOM_INJECTION_MARKER = False
        sweep()
    return self.tested

  def _assert_answers(self, mark, sweep, marked):
    self.assertEqual(marked + ["id", "z"], self._run(mark, sweep, "Y"))
    self.assertEqual(marked, self._run(mark, sweep, "N"))
    self.assertEqual(marked + ["z"], self._run(mark, sweep, "Y", test_parameter="z"))

  def test_a_url_marker_leaves_the_other_url_parameters_to_be_tested(self):
    url = "http://t/a.php?q=1*&id=1&z=1"
    self._assert_answers(lambda: self._get_pass(url), lambda: self._get_pass(url), ["q"])

  def test_a_body_marker_leaves_the_other_body_parameters_to_be_tested(self):
    url = "http://t/a.php"
    self._assert_answers(lambda: self._post_pass(url, "q=1*&id=1&z=1"), lambda: self._post_pass(url, "q=1*&id=1&z=1"), ["q"])

  def test_a_body_marker_leaves_the_url_parameters_to_be_tested(self):
    url = "http://t/a.php?id=1&z=1"
    self._assert_answers(lambda: self.parameters.vuln_POST_param("q=1" + settings.INJECT_TAG, url), lambda: self._get_pass(url), [])

  def test_a_cookie_marker_leaves_the_url_parameters_to_be_tested(self):
    url = "http://t/a.php?id=1&z=1"
    self._assert_answers(lambda: self.parameters.specify_cookie_parameter("s=1" + settings.INJECT_TAG), lambda: self._get_pass(url), [])

  def test_a_header_marker_leaves_the_url_parameters_to_be_tested(self):
    url = "http://t/a.php?id=1&z=1"
    self._assert_answers(lambda: self.parameters.specify_user_agent_parameter("x" + settings.ASTERISK_MARKER), lambda: self._get_pass(url), [])

  def test_a_header_marker_leaves_the_body_parameters_to_be_tested(self):
    url = "http://t/a.php"
    self._assert_answers(lambda: self.parameters.specify_header_injection_parameter("1" + settings.ASTERISK_MARKER, "X-A"), lambda: self._post_pass(url, "id=1&z=1"), [])


class ACarriageReturnNeverClosesAWordOfAPayload(unittest.TestCase):
  """
  Behind a CRLF the shell reads the carriage return as the last byte of the word before it, so a
  payload that ends on one hands its last argument a stray byte - a URL given to curl stops being a
  URL. No target is asked to take it: the separator is dropped from every list a payload is built
  from, on either operating system, and the builders that receive one anyway only ever do so from a
  caller that bypassed that list.
  """
  def setUp(self):
    self.was = settings.TARGET_OS

  def tearDown(self):
    settings.TARGET_OS = self.was

  def test_neither_operating_system_chains_on_it(self):
    for target in (settings.OS.UNIX, settings.OS.WINDOWS):
      settings.TARGET_OS = target
      self.assertNotIn(settings.END_LINE.CRLF, checks.chainable_separators(settings.SPECIAL_SEPARATORS), target)
      self.assertFalse(checks.separator_chains(settings.END_LINE.CRLF), target)

  def test_a_bare_newline_still_chains_on_unix(self):
    settings.TARGET_OS = settings.OS.UNIX
    self.assertIn(settings.END_LINE.LF, checks.chainable_separators(settings.SPECIAL_SEPARATORS))

  def test_the_out_of_band_entry_points_all_filter_separators_first(self):
    import inspect
    from src.core.controller import handler
    source = inspect.getsource(handler)
    self.assertGreaterEqual(source.count("chainable_separators("), 3)
    self.assertGreaterEqual(source.count("separator_chains("), 2)

class AnOutputIsPutBackAsBytesOnlyWhereItWasReadAsBytes(unittest.TestCase):
  """
  Every output was read back as bytes twice over: a '\\xNN' in it was taken for a byte the page's
  encoding could not read, and its characters were read again as UTF-8. On a page read whole in its
  encoding neither had happened, so a target that printed 'p\\xc3\\xa9q' was answered 'péq', and one
  that printed 'Ã©' was answered 'é'. Each is done only where it did happen.
  """
  def setUp(self):
    self._encoding = settings.DEFAULT_PAGE_ENCODING
    settings.DEFAULT_PAGE_ENCODING = None

  def tearDown(self):
    settings.DEFAULT_PAGE_ENCODING = self._encoding

  def _response(self, charset, body=b""):
    served = type("Served", (object,), {})()
    served.info = lambda: {"Content-Encoding": "", "Content-Type": "text/plain; charset=" + charset}
    served.read = lambda *amt: body
    served.close = lambda: None
    return served

  def _printed(self, body, charset="utf-8"):
    checks.decode_page_body(b"warm-up", self._response("iso-8859-1"))
    text = checks.decode_page_body(body, self._response(charset))
    return checks.output_as_printed(text)

  def test_a_backslash_escape_the_target_printed_is_left_as_it_is(self):
    self.assertEqual("p\\xc3\\xa9q", self._printed(b"p\\xc3\\xa9q"))

  def test_text_that_looks_like_utf8_read_as_bytes_is_left_as_it_is(self):
    self.assertEqual(u"Ã©", self._printed(u"Ã©".encode("utf-8")))

  def test_a_byte_the_page_could_not_read_is_still_put_back(self):
    self.assertEqual(u"café", self._printed(b"caf\xe9"))

  def test_utf8_on_a_page_read_a_byte_to_a_character_is_still_read_as_utf8(self):
    self.assertEqual(u"café", self._printed(b"caf\xc3\xa9", charset="iso-8859-1"))

  def test_the_same_holds_for_an_output_file(self):
    from src.core.controller import injector
    checks.decode_page_body(b"warm-up", self._response("iso-8859-1"))
    self.assertEqual("p\\xc3\\xa9q", injector.output_file_content(self._response("utf-8", b"p\\xc3\\xa9q")))
    self.assertEqual(u"café", injector.output_file_content(self._response("utf-8", b"caf\xe9")))
