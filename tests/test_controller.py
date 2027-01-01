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
import os
import unittest
from unittest import mock

from src.utils import settings
from src.core.controller import checks, controller
from src.core.parse import cmdline as menu

class AStaticParameterIsWorthSayingSo(unittest.TestCase):
  """
  The boolean-based technique tells its true from its false by how far two pages differ, so a
  parameter that changes no page at all has no answer to give it. Asked for that technique as well
  as for '--skip-static', which was the only thing asking before - a run that spent the whole
  boundary matrix on such a parameter reported a target as not injectable without ever saying the
  one thing it had already measured.
  """
  def setUp(self):
    self._state = (menu.options.skip_static, menu.options.tech, menu.options.eval_sink)
    menu.options.eval_sink = False

  def tearDown(self):
    menu.options.skip_static, menu.options.tech, menu.options.eval_sink = self._state

  def test_the_technique_that_compares_pages_asks(self):
    menu.options.skip_static = False
    menu.options.tech = "b"
    self.assertTrue(controller.dynamism_worth_asking())

  def test_a_run_that_names_no_technique_runs_that_one_too(self):
    menu.options.skip_static = False
    menu.options.tech = ""
    self.assertTrue(controller.dynamism_worth_asking())

  def test_nothing_reading_a_page_by_comparing_it_leaves_the_request_unspent(self):
    menu.options.skip_static = False
    for tech in ("r", "t", "f", "rtf"):
      menu.options.tech = tech
      self.assertFalse(controller.dynamism_worth_asking(), tech + " spent a request on a remark")

  def test_the_switch_that_acts_on_the_answer_still_asks_on_its_own(self):
    menu.options.skip_static = True
    menu.options.tech = "r"
    self.assertTrue(controller.dynamism_worth_asking())

class TechniquesCarryingEitherSink(unittest.TestCase):
  """
  A technique that reaches both sinks is run against whichever one this run is testing: it is left
  out by the flag that skips that sink, it reports the sink it actually proved, and it names the
  injection for what it was rather than for the one the other sink would have been.
  """
  ARGS = ("http://t/a.php?x=1", 5, "f", "GET")

  def setUp(self):
    self._state = (settings.IDENTIFIED_COMMAND_INJECTION, settings.SKIP_CODE_INJECTIONS,
                   settings.SKIP_COMMAND_INJECTIONS, settings.OOB_STATE,
                   settings.BOOLEAN_BASED_STATE, settings.VERBOSITY_LEVEL,
                   menu.options.eval_sink, menu.options.oob, menu.options.tech)
    self._handlers = (controller.oob_handler.exploitation, controller.bb_handler.exploitation)
    settings.IDENTIFIED_COMMAND_INJECTION = False
    settings.SKIP_CODE_INJECTIONS = False
    settings.SKIP_COMMAND_INJECTIONS = False
    settings.VERBOSITY_LEVEL = 0
    menu.options.oob = True
    menu.options.tech = ""
    # Named rather than left standing for all of them, so the per-language sweep answers at once.
    menu.options.eval_sink = None
    self.sent = []
    def answered(url, timesec, filename, http_request_method, injection_type, technique, *rest):
      self.sent.append((technique, injection_type))
      return "proved"
    controller.oob_handler.exploitation = answered
    controller.bb_handler.exploitation = answered

  def tearDown(self):
    (settings.IDENTIFIED_COMMAND_INJECTION, settings.SKIP_CODE_INJECTIONS,
     settings.SKIP_COMMAND_INJECTIONS, settings.OOB_STATE,
     settings.BOOLEAN_BASED_STATE, settings.VERBOSITY_LEVEL,
     menu.options.eval_sink, menu.options.oob, menu.options.tech) = self._state
    (controller.oob_handler.exploitation, controller.bb_handler.exploitation) = self._handlers

  def run_oob(self):
    controller.oob_command_injection_technique(*self.ARGS)

  def run_boolean(self):
    controller.boolean_based_technique(*self.ARGS)

  def test_the_out_of_band_technique_is_left_out_with_the_sink_it_carries(self):
    # It had a skip flag of its own that nothing ever wrote, so no sink being settled could leave
    # it out and it was the one technique that ran whatever had already been established.
    settings.SKIP_COMMAND_INJECTIONS = True
    self.run_oob()
    self.assertEqual([], self.sent)

  def test_a_settled_command_sink_does_not_leave_out_the_code_injection_pass(self):
    menu.options.eval_sink = "php"
    settings.SKIP_COMMAND_INJECTIONS = True
    self.run_oob()
    self.assertEqual(1, len(self.sent))

  def test_a_settled_code_sink_leaves_out_the_code_injection_pass(self):
    menu.options.eval_sink = "php"
    settings.SKIP_CODE_INJECTIONS = True
    self.run_oob()
    self.assertEqual([], self.sent)

  def test_what_the_out_of_band_technique_proved_is_the_sink_it_was_run_against(self):
    menu.options.eval_sink = "php"
    self.run_oob()
    self.assertEqual([(settings.INJECTION_TECHNIQUE.OOB, settings.INJECTION_TYPE.BLIND_CE)], self.sent)
    self.assertTrue(settings.OOB_STATE)

  def test_a_code_injection_finding_is_not_recorded_as_a_command_one(self):
    # The flag is what makes the run say a command shell answered as well, which casts doubt on a
    # code injection finding - so a technique that only ever proved the code sink leaves it alone.
    menu.options.eval_sink = "php"
    for run in (self.run_oob, self.run_boolean):
      settings.IDENTIFIED_COMMAND_INJECTION = False
      run()
      self.assertFalse(settings.IDENTIFIED_COMMAND_INJECTION, run.__name__ + " claimed command injection")

  def test_a_command_injection_finding_still_is(self):
    for run in (self.run_oob, self.run_boolean):
      settings.IDENTIFIED_COMMAND_INJECTION = False
      run()
      self.assertTrue(settings.IDENTIFIED_COMMAND_INJECTION, run.__name__ + " proved nothing")

  def test_the_flag_nothing_ever_wrote_is_gone(self):
    self.assertFalse(hasattr(settings, "SKIP_OOB_INJECTIONS"))

  def test_a_shell_answering_does_not_settle_a_sink_that_was_asked_for_by_name(self):
    """
    Pinned on the source, since reaching the conclusion itself takes a live channel and a target
    that answers on it. Both heuristics set the flag the code injection techniques read, so a shell
    answering either of them would otherwise leave every one of them skipping itself.
    """
    import inspect
    for heuristic in (controller.oob_heuristic_basic, controller.command_injection_heuristic_basic):
      source = inspect.getsource(heuristic)
      self.assertIn("if not menu.options.eval_sink:", source,
                    heuristic.__name__ + " settles the sink whatever was asked for")

class SkippingTheTimeBasedTechniqueRunsNothingInItsPlace(unittest.TestCase):
  """
  Skipped under its own name it ran the file-based flow labelled as the time-based one, and left the
  timing flag set for every request after it.
  """
  def test_the_answer_skip_ends_it_with_the_flag_cleared(self):
    from src.core.techniques.time_based import tb_handler
    from src.utils import common
    state = (tb_handler.checks.response_times_unsteady, common.read_input, tb_handler.tb_injection_handler,
             settings.TIME_RELATED_ATTACK, settings.RESPONSE_DELAYS, settings.ADJUST_TIME_DELAY_DISABLED)
    ran = []
    tb_handler.checks.response_times_unsteady = lambda: True
    common.read_input = lambda *args, **kwargs: "s"
    tb_handler.tb_injection_handler = lambda *args: ran.append(args)
    try:
      self.assertFalse(tb_handler.exploitation("http://t/", 3, "f", "GET", 0, "type", settings.INJECTION_TECHNIQUE.TIME_BASED))
      self.assertEqual([], ran)
      self.assertFalse(settings.TIME_RELATED_ATTACK)
    finally:
      (tb_handler.checks.response_times_unsteady, common.read_input, tb_handler.tb_injection_handler,
       settings.TIME_RELATED_ATTACK, settings.RESPONSE_DELAYS, settings.ADJUST_TIME_DELAY_DISABLED) = state

class AnUnknownSystemIsAskedAboutWhereTheHeuristicWasSkipped(unittest.TestCase):
  """
  Skipping the heuristic left the question of which shell the target runs unasked and unanswered, and
  the run tested the one it started with - so Windows was never reached, and nothing said so.
  """
  NAMES = ("OS_IDENTIFICATION_PENDING", "CHECK_BOTH_OS", "OS_CHECKS_NUM", "print_data_to_stdout")

  def setUp(self):
    from src.core.controller import checks
    self.checks = checks
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._define = checks.define_target_os
    settings.print_data_to_stdout = lambda *args: None
    self.asked = []
    def answered_no():
      self.asked.append(True)
      settings.CHECK_BOTH_OS = True
    checks.define_target_os = answered_no

  def tearDown(self):
    self.checks.define_target_os = self._define
    for name, value in self._saved.items():
      setattr(settings, name, value)

  def test_a_no_adds_the_other_shell_to_the_walk(self):
    settings.OS_IDENTIFICATION_PENDING, settings.CHECK_BOTH_OS, settings.OS_CHECKS_NUM = True, False, 2
    targets = [settings.OS.UNIX]
    controller.settle_unknown_os(targets)
    self.assertEqual([settings.OS.UNIX, settings.OS.WINDOWS], targets)
    self.assertFalse(settings.OS_IDENTIFICATION_PENDING)

  def test_a_system_something_already_answered_for_is_not_asked_about(self):
    settings.OS_IDENTIFICATION_PENDING = False
    targets = [settings.OS.UNIX]
    controller.settle_unknown_os(targets)
    self.assertEqual([], self.asked)
    self.assertEqual([settings.OS.UNIX], targets)

  def test_it_is_asked_once(self):
    settings.OS_IDENTIFICATION_PENDING, settings.CHECK_BOTH_OS, settings.OS_CHECKS_NUM = True, False, 2
    controller.settle_unknown_os([settings.OS.UNIX])
    controller.settle_unknown_os([settings.OS.UNIX])
    self.assertEqual(1, len(self.asked))

  def test_the_skipped_heuristic_reaches_it(self):
    import inspect
    source = inspect.getsource(controller.do_injection if hasattr(controller, "do_injection") else controller)
    self.assertIn("settle_unknown_os(os_targets)", inspect.getsource(controller))

class AStoredOutputIsServedOnlyWhereItIsSaidToBe(unittest.TestCase):
  """
  A command the user gave was answered out of the session on a later run - the output it had then,
  printed as if it had just run, and a command that changes something never run at all. What the
  run asks for itself is still read back from the session, and said to be.
  """
  def setUp(self):
    from src.core.controller import checks, execution, enumeration, handler, proof
    from src.core.techniques.boolean_based import bb_injector
    from src.utils import session_handler, logs
    self.modules = (checks, execution, enumeration, handler, proof, bb_injector, session_handler, logs)
    self._saved = (session_handler.export_stored_cmd, session_handler.store_cmd, execution.make_simple_execute_cmd, execution.select_injector,
                   execution.read_command_output, handler.pseudo_terminal_shell_generic, proof.register, bb_injector.injection,
                   settings.print_data_to_stdout, menu.options.ignore_session, menu.options.os_cmd, settings.TIME_RELATED_ATTACK, settings.INCOMPLETE_OUTPUT,
                   logs.executed_command)
    self.said, self.sent = [], []
    logs.executed_command = lambda *args: None
    session_handler.export_stored_cmd = lambda url, cmd, vuln_parameter: "stored"
    session_handler.store_cmd = lambda *args: None
    execution.make_simple_execute_cmd = lambda *args, **kwargs: (lambda cmd: self.sent.append(cmd) or "fresh")
    execution.select_injector = lambda technique: None
    execution.read_command_output = lambda send, technique, cmd: self.sent.append(cmd) or "fresh"
    proof.register = lambda *args, **kwargs: None
    bb_injector.injection = lambda separator, cmd, *args: self.sent.append(cmd) or "fresh"
    settings.print_data_to_stdout = self.said.append
    menu.options.ignore_session = False
    menu.options.os_cmd = "id"
    settings.TIME_RELATED_ATTACK = False
    settings.INCOMPLETE_OUTPUT = False

  def tearDown(self):
    checks, execution, enumeration, handler, proof, bb_injector, session_handler, logs = self.modules
    (session_handler.export_stored_cmd, session_handler.store_cmd, execution.make_simple_execute_cmd, execution.select_injector,
     execution.read_command_output, handler.pseudo_terminal_shell_generic, proof.register, bb_injector.injection,
     settings.print_data_to_stdout, menu.options.ignore_session, menu.options.os_cmd, settings.TIME_RELATED_ATTACK, settings.INCOMPLETE_OUTPUT,
     logs.executed_command) = self._saved

  def _shell(self, open_shell):
    handler = self.modules[3]
    captured = []
    handler.pseudo_terminal_shell_generic = lambda url, filename, technique, no_result, execute_cmd, *args, **kwargs: captured.append(execute_cmd)
    open_shell(handler)
    return captured[0]

  def test_os_cmd_is_run_again(self):
    enumeration = self.modules[2]
    enumeration.single_os_cmd_exec(";", 0, "TAG", "id", "", "", " ", 1, "GET", "http://t/?a=1", "a", "", "", None, 0, settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    self.assertEqual(["id"], self.sent)
    self.assertTrue(any("'fresh'" in str(line) for line in self.said))

  def test_a_command_typed_into_the_shell_is_run_again(self):
    execute_cmd = self._shell(lambda handler: handler.pseudo_terminal_shell(None, ";", 0, "TAG", "", "", "", " ", "GET", "http://t/?a=1", "a", "", "", settings.INJECTION_TECHNIQUE.RESULTS_BASED, False, 0, "", "", 0))
    self.assertEqual("fresh", execute_cmd("id"))

  def test_a_command_typed_into_the_boolean_shell_is_run_again(self):
    execute_cmd = self._shell(lambda handler: handler.boolean_based_pseudo_terminal_shell(";", "", "", " ", "a", "GET", "http://t/?a=1", "", settings.INJECTION_TECHNIQUE.BOOLEAN_BASED))
    self.assertEqual("fresh", execute_cmd("id"))

  def test_what_the_run_asks_for_itself_is_resumed_and_said_to_be(self):
    execution = self.modules[1]
    execute_cmd = execution.make_execute_cmd(None, ";", 0, "TAG", "", "", " ", 1, "GET", "http://t/?a=1", "a", "", "", 0, settings.INJECTION_TECHNIQUE.RESULTS_BASED, "")
    self.assertEqual(("stored", False), execute_cmd("hostname"))
    self.assertEqual([], self.sent)
    self.assertTrue(any("session" in str(line) and "--ignore-session" in str(line) for line in self.said))

class _ATimeRelatedRead(unittest.TestCase):
  """
  The single-threaded time-related read driven against a stand-in target that answers late for the bytes given.
  """
  class Quit(Exception):
    pass

  def _read(self, data, stored_partial=None, quit_at_end=False):
    import io, types, contextlib
    from unittest import mock
    from src.core.controller import injector, checks, execution
    from src.core.requests import requests
    from src.utils import session_handler
    stored = []
    fake = types.SimpleNamespace(get_length=lambda sep, cmd, cand, *a, **k: ("L", cand), condition_check=lambda *a, **k: ("L", 0),
                                 get_char=lambda sep, cmd, pos, cand, *a, **k: (pos, cand, k.get("operator", "-le")))
    # Late (100) for a length or an ordinal the stand-in output satisfies, on time (0) otherwise.
    def perform(prefix, suffix, whitespace, payload, vuln_parameter, *args):
      if payload[0] == "L":
        return (100 if payload[1] <= len(data) else 0), vuln_parameter, payload, prefix, suffix
      pos, cand, op = payload
      late = cand <= data[pos - 1] if op == "-le" else cand == data[pos - 1]
      return (100 if late else 0), vuln_parameter, payload, prefix, suffix
    real_display = checks.progress_display_text
    def display(chars, furthest, total):
      if quit_at_end and furthest == total:
        raise KeyboardInterrupt()
      return real_display(chars, furthest, total)
    def quit_now(*args):
      raise self.Quit()
    patches = [mock.patch.object(execution, "select_payloads_module", lambda technique: fake),
               mock.patch.object(session_handler, "export_stored_cmd", lambda *args: stored_partial),
               mock.patch.object(session_handler, "store_cmd", lambda url, cmd, value, vuln_parameter: stored.append(value)),
               mock.patch.object(injector, "retrieval_concurrency", lambda: 1),
               mock.patch.object(checks, "time_related_attaks_msg", lambda *args, **kwargs: None),
               mock.patch.object(checks, "warm_up_response_baseline", lambda *args, **kwargs: None),
               mock.patch.object(checks, "handle_exploitation_interrupt", quit_now),
               mock.patch.object(checks, "progress_display_text", display),
               mock.patch.object(requests, "perform_injection", perform),
               mock.patch.object(menu.options, "ignore_session", False),
               mock.patch.object(menu.options, "disable_stats", True),
               mock.patch.object(settings, "ADJUST_TIME_DELAY_CHOICE", False),
               mock.patch.object(settings, "TARGET_OS", settings.OS.UNIX),
               mock.patch.object(settings, "RESUME_PARTIAL_OUTPUT", True),
               mock.patch.object(settings, "CALIBRATED_TIMESEC", None)]
    patches += [mock.patch.object(settings, name, getattr(settings, name)) for name in ("DETECTION_PHASE", "EXPLOITATION_PHASE", "INCOMPLETE_OUTPUT", "JITTER_SEEN", "ADJUST_TIME_DELAY_DISABLED")]
    for patch in patches:
      patch.start()
    result = None
    try:
      with contextlib.redirect_stdout(io.StringIO()):
        if quit_at_end:
          self.assertRaises(self.Quit, injector.time_related_injection, ";", 100, "TAG", "id", "", "", " ", 1, "GET", "http://t/", "a", "", None, None, 0, settings.INJECTION_TECHNIQUE.TIME_BASED)
        else:
          result = injector.time_related_injection(";", 100, "TAG", "id", "", "", " ", 1, "GET", "http://t/", "a", "", None, None, 0, settings.INJECTION_TECHNIQUE.TIME_BASED)
    finally:
      for patch in patches:
        patch.stop()
    return result, stored

class AnOutputOfSpacesAloneIsKept(_ATimeRelatedRead):
  """
  An output of nothing but spaces was handed back as no output at all, and reported as a command that
  printed nothing. A position that could not be read is marked, so spaces are only ever what was printed.
  """
  def test_spaces_alone_come_back_as_they_were_printed(self):
    result, _ = self._read([32, 32, 32])
    self.assertEqual("   ", result[1])

  def test_spaces_around_text_are_kept_too(self):
    result, _ = self._read([32, 97, 32])
    self.assertEqual(" a ", result[1])

class AnOutputPastTheLimitIsReadUpToIt(_ATimeRelatedRead):
  """
  The check that answers can be told apart compared a length that must hold with one taken as out of
  reach - twice '--maxlen' and a hundred more. An output longer than that reached it, both answered
  late, and the run said the command printed nothing instead of reading it up to the limit.
  """
  def test_an_output_far_past_the_limit_is_read_up_to_it(self):
    data = [97 + (_ % 26) for _ in range(320)]
    result, _ = self._read(data)
    self.assertEqual("".join(chr(_) for _ in data[:100]), result[1])

  def test_an_output_within_the_limit_is_read_whole(self):
    result, _ = self._read([97, 98, 99])
    self.assertEqual("abc", result[1])

  def test_below_at_and_past_the_old_bound_alike(self):
    # The harness reads with a limit of 100, so the old bound was 300.
    for length in (299, 300, 301):
      data = [97 + (_ % 26) for _ in range(length)]
      result, _ = self._read(data)
      self.assertEqual("".join(chr(_) for _ in data[:100]), result[1], length)

class AValueReadWholeBeforeAQuitIsKeptAsText(_ATimeRelatedRead):
  """
  Quitting once every character was read keeps the answer as text: a UTF-8 target's accented letter
  is stored as the one character it is, not as the two bytes it was read as.
  """
  def test_the_stored_answer_is_the_decoded_text(self):
    _, stored = self._read([99, 97, 102, 195, 169], stored_partial=settings.PARTIAL_VALUE_MARKER + "5:1=99,2=97,3=102", quit_at_end=True)
    self.assertEqual(["caf\xe9"], stored)

class AByteBelowThePoolIsStillRead(_ATimeRelatedRead):
  """
  A control byte below the lowest character the run asks about first is still read, as the boolean read does.
  """
  def test_a_low_byte_comes_back_as_itself(self):
    result, _ = self._read([97, 3, 98])
    self.assertEqual("a\x03b", result[1])

class WhatTheWorkersFinishAfterAnInterruptIsKept(unittest.TestCase):
  """
  Ctrl-C during a threaded time-related read waited for the workers already asking, then kept only
  what the loop had taken before the interrupt: the characters those workers went on to read were
  thrown away, and a value read whole was stored as one character of it.
  """
  class Quit(Exception):
    pass

  def test_every_character_a_worker_finished_is_stored(self):
    import io, time, types, threading, contextlib
    from unittest import mock
    from src.core.controller import injector, checks, execution
    from src.core.requests import requests
    from src.utils import session_handler
    data, stored, main = [99, 97, 102], [], threading.current_thread()
    fake = types.SimpleNamespace(get_length=lambda sep, cmd, cand, *a, **k: ("L", cand), condition_check=lambda *a, **k: ("L", 0),
                                 get_char=lambda sep, cmd, pos, cand, *a, **k: (pos, cand, k.get("operator", "-le")))
    # Each later position takes longer, so the first one is back while the others are still being read.
    def perform(prefix, suffix, whitespace, payload, vuln_parameter, *args):
      if payload[0] == "L":
        return (100 if payload[1] <= len(data) else 0), vuln_parameter, payload, prefix, suffix
      pos, cand, op = payload
      time.sleep(0.05 * pos)
      late = cand <= data[pos - 1] if op == "-le" else cand == data[pos - 1]
      return (100 if late else 0), vuln_parameter, payload, prefix, suffix
    real_display, interrupted = checks.progress_display_text, []
    # Ctrl-C as the first answer is shown.
    def display(chars, furthest, total):
      if threading.current_thread() is main and not interrupted and furthest >= 1:
        interrupted.append(1)
        raise KeyboardInterrupt()
      return real_display(chars, furthest, total)
    def quit_now(*args):
      raise self.Quit()
    patches = [mock.patch.object(execution, "select_payloads_module", lambda technique: fake),
               mock.patch.object(session_handler, "export_stored_cmd", lambda *args: None),
               mock.patch.object(session_handler, "store_cmd", lambda url, cmd, value, vuln_parameter: stored.append(value)),
               mock.patch.object(injector, "retrieval_concurrency", lambda: 3),
               mock.patch.object(checks, "time_related_attaks_msg", lambda *args, **kwargs: None),
               mock.patch.object(checks, "warm_up_response_baseline", lambda *args, **kwargs: None),
               mock.patch.object(checks, "handle_exploitation_interrupt", quit_now),
               mock.patch.object(checks, "progress_display_text", display),
               mock.patch.object(requests, "perform_injection", perform),
               mock.patch.object(menu.options, "ignore_session", False),
               mock.patch.object(menu.options, "disable_stats", True),
               mock.patch.object(settings, "THREADS", 3),
               mock.patch.object(settings, "ADJUST_TIME_DELAY_CHOICE", False),
               mock.patch.object(settings, "TARGET_OS", settings.OS.UNIX),
               mock.patch.object(settings, "RESUME_PARTIAL_OUTPUT", True),
               mock.patch.object(settings, "CALIBRATED_TIMESEC", None)]
    patches += [mock.patch.object(settings, name, getattr(settings, name)) for name in ("DETECTION_PHASE", "EXPLOITATION_PHASE", "INCOMPLETE_OUTPUT", "JITTER_SEEN", "ADJUST_TIME_DELAY_DISABLED")]
    for patch in patches:
      patch.start()
    try:
      with contextlib.redirect_stdout(io.StringIO()):
        self.assertRaises(self.Quit, injector.time_related_injection, ";", 100, "TAG", "id", "", "", " ", 1, "GET", "http://t/", "a", "", None, None, 0, settings.INJECTION_TECHNIQUE.TIME_BASED)
    finally:
      for patch in patches:
        patch.stop()
    self.assertEqual([1], interrupted)
    self.assertEqual(["caf"], stored)

class TheFileOracleIsReAskedAsAPageNotADelay(unittest.TestCase):
  """
  A tempfile finding leaves the timing switch on, and with it on a request hands back its time rather
  than its page - so the re-ask has to turn it off, or every answer reads as none and the finding goes.
  """
  def test_every_answer_is_asked_with_the_switch_off_and_it_is_put_back(self):
    import types
    from unittest import mock
    from src.core.techniques.tempfile_based import tfb_handler
    from src.core.techniques.boolean_based import bb_injector
    from src.core.controller import checks
    seen = []
    def answer(payload, *args):
      seen.append(settings.TIME_RELATED_ATTACK)
      return payload[3], "addr"
    channel = types.SimpleNamespace(prefix="", suffix="", whitespace=" ", http_request_method="GET", url="http://t/", vuln_parameter="addr")
    key = ("http://t/", "addr", ";")
    with mock.patch.dict(tfb_handler._ORACLE_CHANNEL_CACHE, {key: channel}), \
         mock.patch.dict(tfb_handler._ORACLE_FILES, {key: "/tmp/OUTPUT.txt"}), \
         mock.patch.object(tfb_handler, "_oracle_payloads", lambda: types.SimpleNamespace(oracle_decision=lambda sep, tag, n, f, holds: (sep, tag, f, holds))), \
         mock.patch.object(bb_injector, "answer", answer), \
         mock.patch.object(checks, "restore_oracle", lambda key: None), \
         mock.patch.object(settings, "TIME_RELATED_ATTACK", True):
      self.assertTrue(tfb_handler.oracle_reasked("http://t/", "addr", ";", 2))
      self.assertTrue(settings.TIME_RELATED_ATTACK)
    self.assertEqual([False] * 4, seen)



class EachParameterWritesAnOutputFileOfItsOwn(unittest.TestCase):
  """
  The name chosen for the output file was kept for the whole target, so a second parameter wrote,
  stored and deleted the first one's file under its own tag, and the first one's was never marked deleted.
  """
  def setUp(self):
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = (menu.options.eval_sink, menu.options.tech, menu.options.oob_transport)
    # Paths read the POSIX way, whatever an earlier test left the target as.
    settings.TARGET_OS, settings.CUSTOM_FILENAME = settings.OS.UNIX, ""

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.eval_sink, menu.options.tech, menu.options.oob_transport = self._options

  def test_the_next_parameter_names_its_own_file(self):
    from src.core.controller import injector
    first = injector.select_output_filename(settings.INJECTION_TECHNIQUE.FILE_BASED, "/tmp/", "AAAAAA", prompt=False)
    controller.reset_parameter_state()
    second = injector.select_output_filename(settings.INJECTION_TECHNIQUE.FILE_BASED, "/tmp/", "BBBBBB", prompt=False)
    self.assertEqual(("AAAAAA" + settings.OUTPUT_FILE_EXT, "BBBBBB" + settings.OUTPUT_FILE_EXT), (first, second))

  def test_one_parameter_keeps_its_name_from_one_technique_to_the_next(self):
    from src.core.controller import injector
    injector.select_output_filename(settings.INJECTION_TECHNIQUE.FILE_BASED, "/tmp/", "AAAAAA", prompt=False)
    self.assertEqual("/tmp/AAAAAA" + settings.OUTPUT_FILE_EXT, injector.select_output_filename(settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED, "/tmp/", "BBBBBB", prompt=False))

if __name__ == "__main__":
  unittest.main()

class EachCommandRunsOnceInTheFormSettledBeforeIt(unittest.TestCase):
  """
  How a results-based answer is read - plainly, or exactly as printed through a more complex
  payload - is settled before the first command the user asked for, and every command then runs a
  single time. Settled after an output was read, the only way to read that output exactly is to run
  the command again, and a command with an effect of its own would have it twice. The target is
  asked first whether it has 'awk', by name: where it does not, there is nothing to ask the user.
  """
  def setUp(self):
    from src.core.controller import execution
    from src.utils import common
    self.execution, self.common = execution, common
    self._kept = (settings.RESULTS_BASED_EXACT_OUTPUT, settings.EXACT_OUTPUT_CHOICE,
                  settings.EXPLOITATION_STARTED, settings.TIME_RELATED_ATTACK, settings.URL_RELOAD,
                  common.read_input, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
                  dict(settings.TAMPER_SCRIPTS), settings.TARGET_OS, menu.options.interpreter,
                  menu.options.batch)
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    settings.EXACT_OUTPUT_CHOICE = None
    settings.EXPLOITATION_STARTED = True
    settings.TIME_RELATED_ATTACK = False
    settings.URL_RELOAD = False
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False
    settings.TARGET_OS = settings.OS.UNIX
    menu.options.interpreter = None
    menu.options.batch = False
    self.asked, self.sent, self.commands = [], [], []

  def tearDown(self):
    (settings.RESULTS_BASED_EXACT_OUTPUT, settings.EXACT_OUTPUT_CHOICE,
     settings.EXPLOITATION_STARTED, settings.TIME_RELATED_ATTACK, settings.URL_RELOAD,
     self.common.read_input, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
     scripts, settings.TARGET_OS, menu.options.interpreter, menu.options.batch) = self._kept
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(scripts)

  def _answers(self, answer):
    asked = self.asked
    def read_input(message, default=None, check_batch=True):
      asked.append(message)
      return answer
    self.common.read_input = read_input

  def fire(self, answers, cmd="id"):
    # What the target answers, in the order it is asked - each a list of what the markers enclosed,
    # an empty one being markers that never came back.
    sent, said, commands = self.sent, list(answers), self.commands
    class Injector(object):
      @staticmethod
      def injection(*args, **kwargs):
        sent.append(settings.RESULTS_BASED_EXACT_OUTPUT)
        commands.append(args[2])
        return "response"
      @staticmethod
      def injection_results(*args, **kwargs):
        return said.pop(0)
    run = self.execution.make_simple_execute_cmd(
      Injector, ";", 10, "TAG", "", "", " ", 5, "GET", "http://t/", "p", None, "f",
      0, settings.INJECTION_TECHNIQUE.RESULTS_BASED, "")
    return run(cmd)

  def test_a_yes_reads_the_first_command_exactly_and_runs_it_once(self):
    self._answers("y")
    self.assertEqual("a  b", self.fire([["/usr/bin/awk"], ["a  b"]], cmd="ls"))
    self.assertEqual([settings.AWK_PRESENCE_CHECK, "ls"], self.commands)
    self.assertEqual([False, True], self.sent)
    self.assertEqual(1, len(self.asked))

  def test_a_no_reads_it_plainly_and_runs_it_once(self):
    self._answers("n")
    self.assertEqual("a b", self.fire([["/usr/bin/awk"], ["a b"]], cmd="ls"))
    self.assertEqual([settings.AWK_PRESENCE_CHECK, "ls"], self.commands)
    self.assertEqual([False, False], self.sent)

  def test_a_target_without_awk_is_not_asked_about_it(self):
    self._answers("y")
    self.assertEqual("a b", self.fire([[""], ["a b"]], cmd="ls"))
    self.assertEqual([], self.asked)
    self.assertEqual([settings.AWK_PRESENCE_CHECK, "ls"], self.commands)
    self.assertFalse(settings.RESULTS_BASED_EXACT_OUTPUT)

  def test_batch_sends_neither_the_check_nor_the_question(self):
    self._answers("y")
    menu.options.batch = True
    self.assertEqual("a b", self.fire([["a b"]], cmd="ls"))
    self.assertEqual(["ls"], self.commands)
    self.assertEqual([], self.asked)

  def test_batch_with_a_yes_given_by_name_checks_and_reads_exactly(self):
    self._answers("y")
    menu.options.batch = True
    kept, settings.ANSWERS = settings.ANSWERS, "preserve whitespace=y"
    try:
      self.assertEqual("a  b", self.fire([["/usr/bin/awk"], ["a  b"]], cmd="ls"))
    finally:
      settings.ANSWERS = kept
    self.assertEqual([settings.AWK_PRESENCE_CHECK, "ls"], self.commands)
    self.assertEqual([False, True], self.sent)

  def test_batch_with_a_no_given_by_name_sends_nothing_extra(self):
    menu.options.batch = True
    kept, settings.ANSWERS = settings.ANSWERS, "preserve whitespace=n"
    try:
      self.fire([["a b"]], cmd="ls")
    finally:
      settings.ANSWERS = kept
    self.assertEqual(["ls"], self.commands)

  def test_the_form_is_settled_once_for_the_target(self):
    self._answers("y")
    self.fire([["/usr/bin/awk"], ["x"]], cmd="ls")
    self.commands[:] = []
    self.fire([["y"]], cmd="id")
    self.assertEqual(["id"], self.commands)
    self.assertEqual(1, len(self.asked))

  def test_nothing_is_asked_before_the_commands_the_user_asked_for(self):
    # A web root, a shell type - the run's own commands during detection are read plainly.
    self._answers("y")
    settings.EXPLOITATION_STARTED = False
    self.assertEqual("/var/www", self.fire([["/var/www"]], cmd="pwd"))
    self.assertEqual(["pwd"], self.commands)
    self.assertIsNone(settings.EXACT_OUTPUT_CHOICE)

  def test_nothing_is_asked_where_a_yes_would_change_nothing(self):
    self._answers("y")
    settings.TARGET_OS = settings.OS.WINDOWS
    self.fire([["a b"]])
    settings.TARGET_OS = settings.OS.UNIX
    menu.options.interpreter = "python"
    self.fire([["a b"]])
    menu.options.interpreter = None
    settings.TAMPER_SCRIPTS["space2ifs"] = True
    self.fire([["a b"]])
    self.assertEqual([], self.asked)
    self.assertEqual(["id", "id", "id"], self.commands)

  def test_an_empty_output_is_not_a_reason_to_run_the_command_again(self):
    # The markers came back around nothing: the command ran and printed nothing.
    settings.RESULTS_BASED_EXACT_OUTPUT = True
    settings.EXACT_OUTPUT_CHOICE = True
    self.assertEqual("", self.fire([[""]], cmd="touch f"))
    self.assertEqual(["touch f"], self.commands)
    self.assertTrue(settings.RESULTS_BASED_EXACT_OUTPUT)

  def test_an_unanswered_complex_payload_is_sent_once_more_the_plain_way(self):
    # No markers at all: the payload never ran, so the plain one runs the command the first time.
    settings.RESULTS_BASED_EXACT_OUTPUT = True
    settings.EXACT_OUTPUT_CHOICE = True
    self.assertEqual("a b", self.fire([[], ["a b"]], cmd="ls"))
    self.assertEqual([True, False], self.sent)
    self.assertFalse(settings.RESULTS_BASED_EXACT_OUTPUT)

class WhatStoodInForOneParametersValueIsNotCarriedToTheNext(unittest.TestCase):
  """
  A parameter the sink did not need the value of leaves that value on record. The next parameter is
  tested with its own value from the first request, so a finding of its own written out with the
  last one's value in front of it names a request that was never sent.
  """
  def setUp(self):
    self._state = (settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE_STOOD_IN_FOR,
                   settings.TECHNIQUES_BEFORE_NARROWING, menu.options.tech)

  def tearDown(self):
    (settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE_STOOD_IN_FOR,
     settings.TECHNIQUES_BEFORE_NARROWING, menu.options.tech) = self._state

  def test_the_value_that_was_stood_in_for_is_put_down_with_the_parameter(self):
    settings.TESTABLE_VALUE_OPTIMIZED = True
    settings.TESTABLE_VALUE_STOOD_IN_FOR = "127.0.0.1"
    controller.reset_parameter_state()
    self.assertFalse(settings.TESTABLE_VALUE_OPTIMIZED)
    self.assertEqual("", settings.TESTABLE_VALUE_STOOD_IN_FOR)

class ANameIsTestedWhateverItIsSpelledWith(unittest.TestCase):
  """
  A form built by ASP.NET names its fields "ctl00$Main$txtHost", one built by JSF "form:host", and a
  SOAP or JSON document can name an element or a key "ns:host". Each is a parameter like any other;
  only a candidate the parser split out of a body it could not read is left out.
  """
  def setUp(self):
    from src.core.requests import parameters
    self.parameters = parameters
    # Splitting and testing a body settle the run's state (the value under test, the format, the lists
    # of names), so every plain setting is put back afterwards, not only the ones set here.
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = (menu.options.data, menu.options.ignore_session, menu.options.test_parameter, menu.options.skip_parameter, menu.options.batch)
    self._calls = (controller.injection_process, controller.check_for_stored_sessions)
    self.tested = []
    controller.injection_process = lambda url, name, *args, **kwargs: self.tested.append(name)
    controller.check_for_stored_sessions = lambda url, name, method, place=None: (url, name)
    # The JSON and XML bodies are taken as they are, without the question a run would put.
    menu.options.ignore_session = menu.options.batch = True
    menu.options.test_parameter = menu.options.skip_parameter = None

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.data, menu.options.ignore_session, menu.options.test_parameter, menu.options.skip_parameter, menu.options.batch = self._options
    controller.injection_process, controller.check_for_stored_sessions = self._calls

  def _post(self, body):
    for name in ("IS_JSON", "IS_XML", "IS_GRAPHQL"):
      setattr(settings, name, False)
    settings.TESTED_PARAMETERS_LIST, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], [], []
    settings.POST_DATA_PARAM_DELIMITER = "&"
    menu.options.data = settings.USER_DEFINED_POST_DATA = body
    found = self.parameters.do_POST_check(body, settings.HTTPMETHOD.POST)
    controller.do_injection(found, settings.HTTPMETHOD.POST, "http://t/a.aspx", settings.HTTPMETHOD.POST, "f", 1)
    return self.tested

  def test_form_names_carrying_symbols_are_tested(self):
    tested = self._post("ctl00$Main$txtHost=1&form:host=2&user@host=3&other=4")
    for name in ("ctl00$Main$txtHost", "form:host", "user@host", "other"):
      self.assertIn(name, tested)

  def test_a_json_key_carrying_a_colon_is_tested(self):
    self.assertIn("ns:host", self._post('{"ns:host":"1","other":"2"}'))

  def test_a_fragment_the_parser_could_not_read_is_still_left_out(self):
    tested = self._post('{\n  "a": [\n    1,\n    2,\n    {\n      "d": "x"\n    }\n  ],\n  "e": "y"\n}')
    self.assertIn("e", tested)
    self.assertFalse([_ for _ in tested if "\n" in _ or settings.INJECT_TAG in _])

class AnOutputWithCharactersLeftUnreadIsNotKept(unittest.TestCase):
  """
  A command answered one character at a time can come back with characters that were never read.
  Kept as the command's answer, the next run would print it as the real output without asking again;
  an output read in full is kept and served as before.
  """
  def setUp(self):
    import tempfile
    from src.core.controller import execution, handler, proof
    from src.utils import session_handler
    self.execution, self.handler, self.proof, self.session = execution, handler, proof, session_handler
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = menu.options.ignore_session
    self._print = settings.print_data_to_stdout
    self._register = proof.register
    self._dir = tempfile.mkdtemp(prefix="commix-output-")
    settings.SESSION_FILE = os.path.join(self._dir, "session.db")
    settings.print_data_to_stdout = lambda *args, **kwargs: None
    settings.TIME_RELATED_ATTACK = False
    menu.options.ignore_session = False
    self.url, self.log = "http://t/a.php?a=1", os.path.join(self._dir, "logs.txt")

  def tearDown(self):
    import shutil
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.ignore_session = self._options
    settings.print_data_to_stdout = self._print
    self.proof.register = self._register
    shutil.rmtree(self._dir, ignore_errors=True)

  def _answering(self, output, incomplete, asked):
    def injection(*args, **kwargs):
      asked.append(1)
      settings.INCOMPLETE_OUTPUT = incomplete
      return output
    return injection

  def _twice(self, run, cmd):
    run(cmd)
    settings.INCOMPLETE_OUTPUT = False
    run(cmd)

  def _executor(self, output, incomplete, asked):
    import types
    return self.execution.make_execute_cmd(types.SimpleNamespace(injection=self._answering(output, incomplete, asked)), ";", 100, "TAG",
                                           "", "", " ", 1, "GET", self.url, "a", None, None, 0,
                                           settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "")

  def _shell(self, module, opener, output, incomplete, asked):
    captured = {}
    def register(technique, parameter, method, execute_cmd):
      captured["run"] = execute_cmd
      raise StopIteration
    self.proof.register = register
    saved = module.injection
    module.injection = self._answering(output, incomplete, asked)
    self.addCleanup(setattr, module, "injection", saved)
    try:
      opener()
    except StopIteration:
      pass
    return captured["run"]

  def test_the_enumeration_and_file_read_runner_asks_again(self):
    asked = []
    run = self._executor("uid=33(www-data) gr?ups=33", True, asked)
    self._twice(run, "id")
    self.assertEqual(2, len(asked))

  def test_an_output_read_in_full_is_still_served_from_the_session(self):
    asked = []
    run = self._executor("www-data", False, asked)
    self._twice(run, "whoami")
    self.assertEqual(1, len(asked))

  def test_the_record_an_interrupted_extraction_left_is_not_overwritten(self):
    from src.core.controller import checks
    self.session.store_cmd(self.url, "hostname", settings.PARTIAL_VALUE_MARKER + "8:1=117,2=105", "a")
    self._executor("ui??????", True, [])("hostname")
    self.assertFalse(checks.usable_stored_cmd(self.session.export_stored_cmd(self.url, "hostname", "a")))

  def test_the_boolean_shell_asks_again(self):
    from src.core.techniques.boolean_based import bb_injector
    asked = []
    run = self._shell(bb_injector, lambda: self.handler.boolean_based_pseudo_terminal_shell(
      ";", "", "", " ", "a", "GET", self.url, self.log, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED), "Lin?x", True, asked)
    self._twice(run, "uname")
    self.assertEqual(2, len(asked))

  def test_the_out_of_band_shell_asks_again(self):
    from src.core.techniques.oob import oob_injector
    asked = []
    run = self._shell(oob_injector, lambda: self.handler.oob_pseudo_terminal_shell(
      ";", "", "", " ", "a", "GET", self.url, self.log, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, None), "Lin?x", True, asked)
    self._twice(run, "uname")
    self.assertEqual(2, len(asked))

  def test_the_out_of_band_shell_runs_a_command_again_whose_output_is_stored_in_full(self):
    # A command typed into a shell is run now, as the main shell runs it: a stored answer is what it printed before.
    from src.core.techniques.oob import oob_injector
    asked = []
    run = self._shell(oob_injector, lambda: self.handler.oob_pseudo_terminal_shell(
      ";", "", "", " ", "a", "GET", self.url, self.log, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, None), "Linux", False, asked)
    self._twice(run, "uname")
    self.assertEqual(2, len(asked))
    self.assertEqual("Linux", self.session.export_stored_cmd(self.url, "uname", "a"))

class TheHeuristicEscapesAJsonValueAsTheTechniquesDo(unittest.TestCase):
  """
  A payload carrying a quote or a backslash, put into a JSON string unescaped, broke the document -
  the heuristic, and the code-injection one always, never reached a JSON sink.
  """
  NAMES = ("IS_JSON", "IS_XML", "IS_GRAPHQL", "IS_MULTIPART", "IGNORE_USER_DEFINED_POST_DATA", "TESTABLE_VALUE",
           "USER_DEFINED_POST_DATA", "CUSTOM_INJECTION_MARKER", "TAMPER_SCRIPTS", "VERBOSITY_LEVEL")

  def setUp(self):
    from src.core.requests import requests, headers
    self._requests, self._headers = requests, headers
    self._state = dict((name, copy.deepcopy(getattr(settings, name))) for name in self.NAMES)
    self._options = (menu.options.data, menu.options.cookie)
    self._sent = (requests.get_request_response, headers.do_check)
    self.bodies = []
    requests.get_request_response = lambda request, **_: self.bodies.append(request.data)
    headers.do_check = lambda request: None
    settings.IS_JSON, settings.IS_XML, settings.IS_GRAPHQL, settings.IS_MULTIPART = True, False, False, False
    settings.IGNORE_USER_DEFINED_POST_DATA, settings.TESTABLE_VALUE, settings.VERBOSITY_LEVEL = False, "1", 0
    settings.CUSTOM_INJECTION_MARKER = False
    menu.options.data, menu.options.cookie = '{"a":"1' + settings.INJECT_TAG + '","b":"2"}', None

  def tearDown(self):
    for name, value in self._state.items():
      setattr(settings, name, value)
    menu.options.data, menu.options.cookie = self._options
    self._requests.get_request_response, self._headers.do_check = self._sent

  def test_a_quote_and_a_backslash_leave_a_document(self):
    import json
    payload = '1";echo "a\\b%41'
    controller.heuristic_request("http://t/", "POST", "a", payload, " ", "POST")
    document = json.loads(self.bodies[0].decode("utf-8"))
    self.assertEqual("2", document["b"])
    self.assertIn('";echo "a\\b%41', document["a"])

class ARepeatedNameIsTestedAtItsLastOccurrenceAndSaysSo(unittest.TestCase):
  """
  A name given more than once is tested once, at its last occurrence - which is the one PHP reads,
  and not the one a Java servlet or Flask reads - so the run says, once, that the earlier ones are not.
  """
  def setUp(self):
    from src.core.requests import parameters
    self.parameters = parameters
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = (menu.options.data, menu.options.ignore_session, menu.options.test_parameter, menu.options.skip_parameter, menu.options.batch)
    self._calls = (controller.injection_process, controller.check_for_stored_sessions)
    self.tested = []
    controller.injection_process = lambda url, name, *args, **kwargs: self.tested.append((name, menu.options.data))
    controller.check_for_stored_sessions = lambda url, name, method, place=None: (url, name)
    menu.options.ignore_session = menu.options.batch = True
    menu.options.test_parameter = menu.options.skip_parameter = None

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.data, menu.options.ignore_session, menu.options.test_parameter, menu.options.skip_parameter, menu.options.batch = self._options
    controller.injection_process, controller.check_for_stored_sessions = self._calls

  def _post(self, body):
    import io, contextlib
    for name in ("IS_JSON", "IS_XML", "IS_GRAPHQL"):
      setattr(settings, name, False)
    settings.TESTED_PARAMETERS_LIST, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], [], []
    settings.POST_DATA_PARAM_DELIMITER = "&"
    menu.options.data = settings.USER_DEFINED_POST_DATA = body
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
      found = self.parameters.do_POST_check(body, settings.HTTPMETHOD.POST)
      controller.do_injection(found, settings.HTTPMETHOD.POST, "http://t/a.php", settings.HTTPMETHOD.POST, "f", 1)
    return out.getvalue()

  def test_the_last_occurrence_is_tested_and_the_others_are_said_not_to_be(self):
    said = self._post("a=FIRST&a=SECOND&b=2")
    self.assertEqual(["a", "b"], [name for name, _ in self.tested])
    self.assertIn("a=FIRST&a=SECOND" + settings.INJECT_TAG, self.tested[0][1])
    self.assertEqual(1, said.count("Parameter 'a' appears more than once"))
    self.assertNotIn("Parameter 'b' appears", said)

  def test_names_given_once_say_nothing(self):
    self.assertNotIn("appears more than once", self._post("a=1&b=2"))


class AFormSentUnencodedIsSaidOnce(unittest.TestCase):
  """
  '--skip-urlencode' keeps the form's own Content-Type, so a form parser still reads the body and a
  '&', '+' or '%' of a payload is its to split or decode - said once, not left to be found out.
  """
  def setUp(self):
    import copy
    from src.core.controller import controller
    from src.core.parse import cmdline as menu
    self.controller, self.menu = controller, menu
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "data", "skip_urlencode", "test_parameter", "skip_empty"))
    self._do_injection, self._print = controller.do_injection, settings.print_data_to_stdout
    self._printed = []
    controller.do_injection = lambda *args, **kwargs: None
    settings.print_data_to_stdout = lambda text: self._printed.append(str(text))
    menu.options.batch, menu.options.test_parameter, menu.options.skip_empty = True, None, False
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []
    settings.IS_JSON = settings.IS_XML = settings.IS_MULTIPART = settings.IS_GRAPHQL = False

  def tearDown(self):
    self.controller.do_injection, settings.print_data_to_stdout = self._do_injection, self._print
    for name, value in self._options.items():
      setattr(self.menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _said(self, body, skip_urlencode=True):
    self.menu.options.skip_urlencode = skip_urlencode
    settings.USER_DEFINED_POST_DATA = self.menu.options.data = body
    for _ in range(2):
      self.controller.post_request("http://t/x.php", settings.HTTPMETHOD.POST, "", 1)
    return sum("--skip-urlencode" in _ for _ in self._printed)

  def test_a_form_is_said_once(self):
    self.assertEqual(1, self._said("a=1&b=2"))

  def test_nothing_is_said_without_the_switch(self):
    self.assertEqual(0, self._said("a=1&b=2", skip_urlencode=False))

  def test_nothing_is_said_of_a_json_body(self):
    self.assertEqual(0, self._said('{"a":"1"}'))


class AQueryStringSentUnencodedIsSaidOnce(AFormSentUnencodedIsSaidOnce):
  """
  A query string carries the same risk as a form: the target decodes it, and a '+' of a payload
  arrives as a space - said once, as it is for a form.
  """
  def _said(self, query, skip_urlencode=True):
    self.menu.options.skip_urlencode = skip_urlencode
    settings.USER_DEFINED_POST_DATA = self.menu.options.data = ""
    for _ in range(2):
      self.controller.get_request("http://t/x.php?" + query, settings.HTTPMETHOD.GET, "", 1)
    return sum("--skip-urlencode" in _ for _ in self._printed)

  # Not a form here, and no body to be JSON.
  test_a_form_is_said_once = test_nothing_is_said_of_a_json_body = None

  def test_a_query_string_is_said_once(self):
    self.assertEqual(1, self._said("a=1&b=2"))

class AFormBodyLeftUntaggedIsNotTested(unittest.TestCase):
  """
  A single form field set aside - a token, or empty under '--skip-empty' - comes back without the tag:
  tested, it went out unchanged hundreds of times under the name of a parameter.
  """
  def setUp(self):
    import copy
    from src.core.controller import controller
    from src.core.parse import cmdline as menu
    self.controller, self.menu = controller, menu
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "data", "skip_urlencode", "test_parameter", "skip_empty"))
    self._do_injection, self._print = controller.do_injection, settings.print_data_to_stdout
    self.tested = []
    controller.do_injection = lambda found, *args, **kwargs: self.tested.extend(found)
    settings.print_data_to_stdout = lambda text: None
    menu.options.batch, menu.options.test_parameter, menu.options.skip_urlencode = True, None, False
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []
    settings.IS_JSON = settings.IS_XML = settings.IS_MULTIPART = settings.IS_GRAPHQL = False

  def tearDown(self):
    self.controller.do_injection, settings.print_data_to_stdout = self._do_injection, self._print
    for name, value in self._options.items():
      setattr(self.menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _tested(self, body, skip_empty=False):
    self.menu.options.skip_empty = skip_empty
    settings.USER_DEFINED_POST_DATA = self.menu.options.data = body
    self.controller.post_request("http://t/x.php", settings.HTTPMETHOD.POST, "", 1)
    return self.tested

  def test_a_token_alone_is_not_tested(self):
    self.assertEqual([], self._tested("csrftoken=abc"))

  def test_an_empty_value_skipped_is_not_tested(self):
    self.assertEqual([], self._tested("name=", skip_empty=True))

  def test_a_field_of_its_own_is_still_tested(self):
    tested = self._tested("name=a")
    self.assertEqual(1, len(tested))
    self.assertIn(settings.INJECT_TAG, tested[0])


class AValueWithSeveralMarkersIsOnePlacePerMarker(unittest.TestCase):
  """
  Each marker in a value is a place of its own, as each one in a path is: tested in a pass of its
  own with its tag alone and the other markers taken out, the text around them kept, and named by
  its place among them ('a#1' first) - in the query, the body of every format and a cookie alike.
  A value with one marker is tested and named as it always was, and '-p' can name one place alone.
  """
  def setUp(self):
    from src.core.requests import parameters
    from src.core.controller import checks
    self.parameters, self.checks = parameters, checks
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._names = ("data", "cookie", "ignore_session", "test_parameter", "skip_parameter", "batch", "skip_empty", "shellshock", "prefix", "suffix")
    self._options = dict((name, getattr(menu.options, name)) for name in self._names)
    self._calls = (controller.injection_process, controller.check_for_stored_sessions)
    controller.injection_process = self._record
    controller.check_for_stored_sessions = lambda url, name, method, place=None: self.looked_up.append(name) or (url, name)
    self._fresh()

  def _fresh(self):
    self.tested, self.looked_up = [], []
    menu.options.ignore_session = menu.options.batch = True
    menu.options.test_parameter = menu.options.skip_parameter = menu.options.prefix = menu.options.suffix = None
    menu.options.skip_empty = menu.options.shellshock = False
    for name in ("IS_JSON", "IS_XML", "IS_MULTIPART", "IS_GRAPHQL", "COOKIE_INJECTION"):
      setattr(settings, name, False)
    settings.TESTED_PARAMETERS_LIST, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], [], []
    settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST, settings.USER_DEFINED_POST_DATA = [], None
    settings.CUSTOM_INJECTION_MARKER, settings.POST_DATA_PARAM_DELIMITER = True, "&"
    settings.VALUE_INJECTION_POINTS, settings.PATH_INJECTION_POINTS = {}, {}

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    controller.injection_process, controller.check_for_stored_sessions = self._calls

  def _record(self, url, name, *args, **kwargs):
    carrier = menu.options.cookie if settings.COOKIE_INJECTION else menu.options.data if args[0] == settings.HTTPMETHOD.POST and "?" not in url else url
    payload, _ = self.parameters.prefixes("<P>", "")
    payload, _ = self.parameters.suffixes(payload, "")
    self.tested.append((name, carrier.count(settings.INJECT_TAG), self.checks.process_injectable_value(payload, carrier)))

  def _run(self, place, given, test_parameter=None):
    import io, contextlib
    if test_parameter:
      menu.options.test_parameter = test_parameter
      settings.TESTABLE_PARAMETERS_LIST = self.checks.parse_parameter_list(test_parameter)
    with contextlib.redirect_stdout(io.StringIO()):
      if place == settings.HTTPMETHOD.GET:
        found = self.parameters.do_GET_check(given, place)
      elif place == settings.COOKIE:
        settings.COOKIE_INJECTION = True
        menu.options.cookie = given
        found = self.parameters.do_cookie_check(given)
      else:
        menu.options.data = settings.USER_DEFINED_POST_DATA = given
        found = self.parameters.do_POST_check(given, place)
      found = [found] if isinstance(found, str) else [_ for _ in found if settings.INJECT_TAG in _]
      controller.do_injection(found, place, "http://t/a.php", place, "f", 1)
    return [name for name, _, _ in self.tested]

  def test_each_marker_in_a_query_value_is_tested_in_a_pass_of_its_own(self):
    self.assertEqual(["a#1", "a#2"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2"))
    self.assertEqual([1, 1], [tags for _, tags, _ in self.tested])
    self.assertEqual(["?a=<P>x&b=2", "?a=x<P>&b=2"], [sent[sent.index("?"):] for _, _, sent in self.tested])

  def test_a_marker_after_text_and_one_at_the_end_are_two_places(self):
    self.assertEqual(["a#1", "a#2"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=1*2*&b=2"))
    self.assertEqual(["?a=1<P>2&b=2", "?a=12<P>&b=2"], [sent[sent.index("?"):] for _, _, sent in self.tested])

  def test_a_value_with_one_marker_is_named_and_sent_as_before(self):
    self.assertEqual(["a"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=x*&b=2"))
    self.assertEqual("?a=x<P>&b=2", self.tested[0][2][self.tested[0][2].index("?"):])

  def test_markers_side_by_side_are_one_place(self):
    self.assertEqual(["a"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=**&b=2"))
    self.assertEqual(1, self.tested[0][1])

  def test_every_body_format_and_a_cookie_take_one_place_per_marker(self):
    post = settings.HTTPMETHOD.POST
    for place, given in ((post, "a=*x*&b=2"), (post, '{"a":"*x*","b":"2"}'), (post, "<r><a>*x*</a><b>2</b></r>"),
                         (post, "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n*x*\r\n--B--\r\n"),
                         (post, 'query { q(a: "*x*", b: "2") { id } }'), (settings.COOKIE, "a=*x*; b=2")):
      self._fresh()
      self.assertEqual(["a#1", "a#2"], self._run(place, given), given)
      self.assertEqual([1, 1], [sent.count("<P>") for _, _, sent in self.tested], given)

  def test_the_request_names_a_body_place_the_way_the_test_did(self):
    self._run(settings.HTTPMETHOD.POST, '{"a":"*x*","b":"2"}')
    menu.options.data = [_ for _ in settings.VALUE_INJECTION_POINTS.items() if _[1] == "#2"][0][0]
    found = self.parameters.do_POST_check(menu.options.data, settings.HTTPMETHOD.POST)
    self.assertEqual("a#2", self.parameters.vuln_POST_param("".join(str(_) for _ in found), "http://t/a.php"))

  def test_the_stored_session_is_looked_up_by_the_place(self):
    self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2")
    self.assertEqual(["a#1", "a#2"], self.looked_up)

  def test_one_place_of_a_value_can_be_named_alone(self):
    self.assertEqual(["a#2"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2", test_parameter="a#2"))
    self._fresh()
    self.assertEqual(["a#1", "a#2"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2", test_parameter="a"))

  def test_one_place_of_a_path_can_be_named_alone(self):
    self.assertEqual(["#2"], self._run(settings.HTTPMETHOD.GET, "http://t/x/1*/y/2*", test_parameter="#2"))

  def test_the_tag_written_out_in_two_values_is_not_taken_for_places_of_one(self):
    settings.CUSTOM_INJECTION_MARKER = False
    self.assertEqual(["a"], self._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=1" + settings.INJECT_TAG + "&b=2" + settings.INJECT_TAG))


class AHeaderValueWithSeveralMarkersIsOnePlacePerMarker(unittest.TestCase):
  """
  A header's value is split the way a parameter's is: each marker in it is a place tested in a pass
  of its own, with that marker alone and the text around it kept, named by its place among them
  ('User-Agent#1' first), and a finding of one is stored under that name. A header with one marker
  is tested and named as it always was, and '-p' can name one place alone, in any case.
  """
  def setUp(self):
    from src.core.requests import parameters, requests
    self.parameters, self.requests = parameters, requests
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._names = ("agent", "referer", "host", "cookie", "test_parameter", "skip_parameter", "ignore_session", "prefix", "suffix", "tamper")
    self._options = dict((name, getattr(menu.options, name)) for name in self._names)
    self._calls = (controller.injection_process, controller.check_for_stored_sessions, requests.user_agent_injection, requests.custom_header_injection)
    controller.injection_process = self._record
    controller.check_for_stored_sessions = lambda url, name, method, place=None: self.looked_up.append(name) or (url, name)
    requests.user_agent_injection = requests.custom_header_injection = lambda url, payload, method: 0
    self.tested, self.looked_up, self.named, self.given = [], [], [], []
    menu.options.ignore_session = True
    menu.options.test_parameter = menu.options.skip_parameter = menu.options.prefix = menu.options.suffix = None
    menu.options.referer = menu.options.host = menu.options.cookie = menu.options.tamper = None
    for name in ("COOKIE_INJECTION", "CUSTOM_HEADER_INJECTION", "USER_AGENT_INJECTION", "REFERER_INJECTION", "HOST_INJECTION", "LOAD_SESSION"):
      setattr(settings, name, None)
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST = [], [], []
    settings.CUSTOM_INJECTION_MARKER, settings.VALUE_INJECTION_POINTS = True, {}
    settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.WHITESPACES = [], settings.OS.UNIX, [settings.SINGLE_WHITESPACE]

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    controller.injection_process, controller.check_for_stored_sessions, self.requests.user_agent_injection, self.requests.custom_header_injection = self._calls

  def _record(self, url, name, *args, **kwargs):
    payload, _ = self.parameters.prefixes("<P>", "")
    payload, _ = self.parameters.suffixes(payload, "")
    self.tested.append((name, settings.HTTP_HEADER, payload))
    self.given.append(menu.options.agent)
    self.named.append(self.requests.perform_injection("", "", settings.SINGLE_WHITESPACE, "<P>", "", settings.HTTPMETHOD.GET, url)[1])

  def _user_agent(self, value, test_parameter=None):
    import io, contextlib
    menu.options.agent, settings.USER_AGENT_INJECTION = value, True
    if test_parameter:
      menu.options.test_parameter = test_parameter
    with contextlib.redirect_stdout(io.StringIO()):
      controller.http_headers_injection("http://t/a.php", settings.HTTPMETHOD.GET, "f", 1)
    return self.tested

  def test_each_marker_in_the_user_agent_is_tested_in_a_pass_of_its_own(self):
    self.assertEqual([("user-agent#1", "user-agent#1", "zqz<P>x"), ("user-agent#2", "user-agent#2", "zqzx<P>")], self._user_agent("zqz*x*"))
    # Spelled as it was given, each with its own marker alone, and given back once both are tested.
    self.assertEqual(["zqz*x", "zqzx*"], self.given)
    self.assertEqual("zqz*x*", menu.options.agent)

  def test_a_user_agent_with_one_marker_is_named_and_sent_as_before(self):
    self.assertEqual([("user-agent", "user-agent", "zqz<P>y")], self._user_agent("zqz*y"))
    self.assertEqual(["user-agent"], self.named)

  def test_a_finding_and_its_stored_session_are_named_by_the_place(self):
    self._user_agent("*x*")
    self.assertEqual(["user-agent#1", "user-agent#2"], self.looked_up)
    self.assertEqual(["user-agent#1", "user-agent#2"], self.named)

  def test_one_place_of_a_header_can_be_named_alone_in_any_case(self):
    self.assertEqual(["user-agent#2"], [name for name, _, _ in self._user_agent("*x*", test_parameter="User-Agent#2")])
    self.tested = []
    self.assertEqual(["user-agent#1"], [name for name, _, _ in self._user_agent("*x*", test_parameter="user-agent#1")])

  def test_each_marker_in_a_custom_header_is_tested_in_a_pass_of_its_own(self):
    import io, contextlib
    settings.CUSTOM_HEADERS_NAMES = ["X-Foo: zqz" + settings.ASTERISK_MARKER + "x" + settings.ASTERISK_MARKER]
    with contextlib.redirect_stdout(io.StringIO()):
      controller.custom_headers_checks("http://t/a.php", settings.HTTPMETHOD.GET, "f", 1)
    self.assertEqual([("x-foo#1", "x-foo#1", "zqz<P>x"), ("x-foo#2", "x-foo#2", "zqzx<P>")], self.tested)
    self.assertEqual(["x-foo#1", "x-foo#2"], self.named)

  def test_a_marked_value_is_kept_whole_past_a_colon(self):
    import io, contextlib
    marker = settings.ASTERISK_MARKER
    for value, tested in (('{"a": "1' + marker + '"}', '{"a": "1<P>"}'), ("a: b: c" + marker, "a: b: c<P>")):
      self.tested, settings.CUSTOM_HEADERS_NAMES = [], ["X-Foo: " + value]
      with contextlib.redirect_stdout(io.StringIO()):
        controller.custom_headers_checks("http://t/a.php", settings.HTTPMETHOD.GET, "f", 1)
      self.assertEqual([("x-foo", "x-foo", tested)], self.tested)

  def test_the_heuristic_request_goes_under_the_header_s_own_name(self):
    from src.core.requests import headers
    sent, calls = [], (self.requests.get_request_response, headers.do_check)
    self.requests.get_request_response = lambda request, **_: sent.append(sorted(name for name, _ in request.header_items()))
    headers.do_check = lambda request: None
    try:
      settings.USER_AGENT_INJECTION, settings.CUSTOM_HEADER_VALUE, menu.options.agent = True, "", "*x*"
      controller.heuristic_request("http://t/a.php", settings.HTTPMETHOD.GET, "user-agent#2", "<P>", " ", settings.USER_AGENT)
      settings.USER_AGENT_INJECTION, settings.CUSTOM_HEADER_INJECTION, settings.CUSTOM_HEADER_NAME = None, True, "X-Foo"
      settings.CUSTOM_HEADER_VALUE = settings.INJECT_TAG + "x"
      controller.heuristic_request("http://t/a.php", settings.HTTPMETHOD.GET, "x-foo#1", "<P>", " ", settings.CUSTOM_HEADER_PLACE)
    finally:
      self.requests.get_request_response, headers.do_check = calls
    self.assertEqual([["User-agent"], ["X-foo"]], sent)
    self.assertEqual("X-Foo", settings.CUSTOM_HEADER_NAME)

  def test_one_place_of_a_custom_header_can_be_named_alone(self):
    import io, contextlib
    settings.CUSTOM_HEADERS_NAMES = ["X-Foo: " + settings.ASTERISK_MARKER + "x" + settings.ASTERISK_MARKER]
    menu.options.test_parameter = "X-Foo#2"
    with contextlib.redirect_stdout(io.StringIO()):
      controller.custom_headers_checks("http://t/a.php", settings.HTTPMETHOD.GET, "f", 1)
    self.assertEqual([("x-foo#2", "x-foo#2", "x<P>")], self.tested)


class TheTextAroundAMarkerInAJsonOrGraphQLValueIsKept(unittest.TestCase):
  """
  Whatever a value carries around its marker reaches the target with the payload in its place, as it
  does in a query, a form, XML and multipart: in a JSON or GraphQL value the text in front of it was
  dropped from every request, and the second place of a value lost the text the first one held.
  """
  def setUp(self):
    from src.core.requests import parameters
    from src.core.controller import checks
    self.parameters, self.checks = parameters, checks
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("data", "ignore_session", "test_parameter", "skip_parameter", "batch", "skip_empty", "prefix", "suffix"))
    self._calls = (controller.injection_process, controller.check_for_stored_sessions)
    controller.injection_process = self._record
    controller.check_for_stored_sessions = lambda url, name, method, place=None: (url, name)
    menu.options.ignore_session = menu.options.batch = True
    menu.options.test_parameter = menu.options.skip_parameter = menu.options.prefix = menu.options.suffix = None
    menu.options.skip_empty = False
    for name in ("IS_JSON", "IS_XML", "IS_MULTIPART", "IS_GRAPHQL", "COOKIE_INJECTION"):
      setattr(settings, name, False)
    settings.TESTED_PARAMETERS_LIST, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], [], []
    settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST, settings.VALUE_INJECTION_POINTS = [], {}
    settings.CUSTOM_INJECTION_MARKER, settings.POST_DATA_PARAM_DELIMITER = True, "&"
    self.tested = []

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    controller.injection_process, controller.check_for_stored_sessions = self._calls

  def _record(self, url, name, *args, **kwargs):
    payload, _ = self.parameters.prefixes("<P>", "")
    payload, _ = self.parameters.suffixes(payload, "")
    self.tested.append(self.checks.process_injectable_value(payload, menu.options.data))

  def _sent(self, body):
    import io, contextlib
    body = self.checks.process_custom_injection_data(body)
    menu.options.data = settings.USER_DEFINED_POST_DATA = body
    with contextlib.redirect_stdout(io.StringIO()):
      found = self.parameters.do_POST_check(body, settings.HTTPMETHOD.POST)
      found = [found] if isinstance(found, str) else [_ for _ in found if settings.INJECT_TAG in _]
      controller.do_injection(found, settings.HTTPMETHOD.POST, "http://t/a.php", settings.HTTPMETHOD.POST, "f", 1)
    return self.tested

  def test_the_text_in_front_of_a_json_marker_is_sent(self):
    self.assertEqual(['{"a":"zqz<P>","b":"2"}'], self._sent('{"a":"zqz*","b":"2"}'))

  def test_each_place_of_a_json_value_keeps_the_rest_of_it(self):
    self.assertEqual(['{"a":"zqz<P>x","b":"2"}', '{"a":"zqzx<P>","b":"2"}'], self._sent('{"a":"zqz*x*","b":"2"}'))

  def test_the_text_behind_an_xml_marker_is_sent_once(self):
    sent = self._sent("<r><a>zqz*y</a><b>2</b></r>")
    self.assertEqual(1, len(sent))
    self.assertIn("<a>zqz<P>y</a>", sent[0])

  def test_the_text_behind_a_multipart_marker_is_sent_once(self):
    body = '--BB\r\nContent-Disposition: form-data; name="a"\r\n\r\nzqz*y\r\n--BB--\r\n'
    self.assertEqual(['--BB\r\nContent-Disposition: form-data; name="a"\r\n\r\nzqz<P>y\r\n--BB--\r\n'], self._sent(body))

  def test_the_text_behind_a_json_marker_is_sent_once(self):
    self.assertEqual(['{"a":"<P>y","b":"2"}'], self._sent('{"a":"*y","b":"2"}'))

  def test_the_text_in_front_of_a_graphql_marker_is_sent(self):
    self.assertEqual(['query { q(a: "zqz<P>", b: "2") { id } }'], self._sent('query { q(a: "zqz*", b: "2") { id } }'))
    self.tested = []
    self.assertEqual(['query { q(a: "zqz<P>x", b: "2") { id } }', 'query { q(a: "zqzx<P>", b: "2") { id } }'],
                     self._sent('query { q(a: "zqz*x*", b: "2") { id } }'))

  def test_the_text_in_front_of_a_marker_in_a_graphql_document_sent_as_json_is_sent(self):
    self.assertEqual(['{"query":"query { q(a: \\"zqz<P>y\\") { id } }"}'], self._sent('{"query":"query { q(a: \\"zqz*y\\") { id } }"}'))


class ANameTestedInAnEarlierPassIsNotSaidToBeMissing(unittest.TestCase):
  """
  A parameter whose value carries a marker is tested in the pass for markers, and the pass for the
  other parameters that follows no longer sees it as one to test - which is no reason to say it is
  not in the request. Nor is a value tested as its places ('a#1', 'a#2') a missing 'a'. A name the
  request really does not carry is still said once.
  """
  def setUp(self):
    from src.core.requests import parameters
    from src.core.controller import checks
    self.parameters, self.checks = parameters, checks
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("data", "ignore_session", "test_parameter", "skip_parameter", "batch", "skip_empty", "shellshock", "method"))
    self._calls = (controller.injection_process, controller.check_for_stored_sessions)
    controller.injection_process = lambda url, name, *args, **kwargs: self.tested.append(name)
    controller.check_for_stored_sessions = lambda url, name, method, place=None: (url, name)
    menu.options.ignore_session = menu.options.batch = True
    menu.options.test_parameter = menu.options.skip_parameter = menu.options.method = menu.options.data = None
    menu.options.skip_empty = menu.options.shellshock = False
    for name in ("IS_JSON", "IS_XML", "IS_MULTIPART", "IS_GRAPHQL", "COOKIE_INJECTION", "USER_DEFINED_POST_DATA", "HTTP_METHOD"):
      setattr(settings, name, None)
    settings.TESTED_PARAMETERS_LIST, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], [], []
    settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST, settings.METHODS_WITH_NON_LISTED_PARAMS = [], []
    settings.VALUE_INJECTION_POINTS, settings.PATH_INJECTION_POINTS = {}, {}
    self.tested = []

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    controller.injection_process, controller.check_for_stored_sessions = self._calls

  def _warnings(self, url, test_parameter=None):
    import io, contextlib
    if test_parameter:
      menu.options.test_parameter = test_parameter
      settings.TESTABLE_PARAMETERS_LIST = self.checks.parse_parameter_list(test_parameter)
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
      # The pass for markers, then the one for the other parameters, as a run with a marker makes them.
      for marker in (True, False):
        settings.CUSTOM_INJECTION_MARKER = marker
        found = self.parameters.do_GET_check(url, settings.HTTPMETHOD.GET)
        if found:
          controller.do_injection(found, settings.HTTPMETHOD.GET, url, settings.HTTPMETHOD.GET, "f", 1)
    return said.getvalue().count("not inside the")

  def test_a_named_parameter_with_a_marker_is_not_said_to_be_missing(self):
    self.assertEqual(0, self._warnings("http://t/a.php?a=zqz*&b=2", test_parameter="a"))
    self.assertIn("a", self.tested)

  def test_a_parameter_with_a_marker_is_not_said_to_be_missing_unasked(self):
    self.assertEqual(0, self._warnings("http://t/a.php?a=zqz*&b=2"))

  def test_a_value_tested_as_its_places_is_not_said_to_be_missing(self):
    self.assertEqual(0, self._warnings("http://t/a.php?a=*x*&b=2", test_parameter="a"))
    self.assertEqual(["a#1", "a#2"], self.tested[:2])

  def test_one_place_named_alone_is_not_said_to_be_missing(self):
    self.assertEqual(0, self._warnings("http://t/a.php?a=*x*&b=2", test_parameter="a#2"))
    self.assertEqual(["a#2"], self.tested[:1])

  def test_a_name_the_request_does_not_carry_is_still_said_once(self):
    self.assertEqual(1, self._warnings("http://t/a.php?a=zqz*&b=2", test_parameter="a,zz"))

  def test_a_place_the_value_does_not_have_is_still_said(self):
    self.assertEqual(1, self._warnings("http://t/a.php?a=*x*&b=2", test_parameter="a#3"))

class AHeaderFoundBeforeAtAPlaceOfItsValueIsTestedFirst(unittest.TestCase):
  """
  Headers found before are tested first, but the session was asked about the header's bare name: a
  finding stored for a place of its value ('referer#2') never moved its header to the front.
  """
  def setUp(self):
    self._state = (controller.has_stored_session, controller.check_for_stored_sessions, controller.injection_process,
                   menu.options.agent, menu.options.referer, menu.options.host, menu.options.test_parameter, menu.options.skip_parameter,
                   settings.CUSTOM_INJECTION_MARKER, dict(settings.VALUE_INJECTION_POINTS), settings.USER_AGENT_INJECTION,
                   settings.REFERER_INJECTION, settings.HOST_INJECTION, list(settings.TESTABLE_PARAMETERS_LIST), list(settings.SKIP_PARAMETERS_LIST),
                   settings.HTTP_HEADER)
    self.order = []
    controller.has_stored_session = lambda url, name, method, place=None: name == "referer#2"
    controller.check_for_stored_sessions = lambda url, name, method, place=None: (self.order.append(name), (url, name))[1]
    controller.injection_process = lambda *args, **kwargs: False
    menu.options.agent, menu.options.referer, menu.options.host = "ua", "a*b*", "h"
    menu.options.test_parameter = menu.options.skip_parameter = None
    settings.CUSTOM_INJECTION_MARKER, settings.VALUE_INJECTION_POINTS = True, {}
    settings.USER_AGENT_INJECTION = settings.REFERER_INJECTION = settings.HOST_INJECTION = None
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], []

  def tearDown(self):
    (controller.has_stored_session, controller.check_for_stored_sessions, controller.injection_process,
     menu.options.agent, menu.options.referer, menu.options.host, menu.options.test_parameter, menu.options.skip_parameter,
     settings.CUSTOM_INJECTION_MARKER, settings.VALUE_INJECTION_POINTS, settings.USER_AGENT_INJECTION,
     settings.REFERER_INJECTION, settings.HOST_INJECTION, settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST,
     settings.HTTP_HEADER) = self._state

  def test_the_header_holding_the_stored_place_goes_first(self):
    controller.http_headers_injection("http://t/", "GET", "f", 1)
    self.assertTrue(self.order and self.order[0].startswith("referer"), self.order)

class ANameGivenToPIsMatchedTheSameWayEverywhere(unittest.TestCase):
  """
  Cookie, header and Shellshock checks compared '-p' and '--skip' names as plain text: a cookie named
  URL-encoded was not one, '-p id' asked for the cookie 'sid', and a header named in another case was
  neither tested alone nor skipped.
  """
  def setUp(self):
    self._state = (list(settings.TESTABLE_PARAMETERS_LIST), list(settings.SKIP_PARAMETERS_LIST), menu.options.cookie, menu.options.cdel,
                   settings.COOKIE_INJECTION, settings.INJECTION_MARKER_LOCATION.COOKIE, settings.SKIP_NON_CUSTOM_PARAMS,
                   settings.INJECTION_LEVEL, menu.options.level, controller.cookie_injection)
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], []
    settings.COOKIE_INJECTION = settings.INJECTION_MARKER_LOCATION.COOKIE = settings.SKIP_NON_CUSTOM_PARAMS = False
    settings.INJECTION_LEVEL, menu.options.level, menu.options.cdel = 1, None, None
    self.cookie_tested = []
    controller.cookie_injection = lambda *args: self.cookie_tested.append(True)

  def tearDown(self):
    (settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, menu.options.cookie, menu.options.cdel,
     settings.COOKIE_INJECTION, settings.INJECTION_MARKER_LOCATION.COOKIE, settings.SKIP_NON_CUSTOM_PARAMS,
     settings.INJECTION_LEVEL, menu.options.level, controller.cookie_injection) = self._state

  def test_a_cookie_named_encoded_is_the_cookie(self):
    from src.core.requests import cookies
    settings.TESTABLE_PARAMETERS_LIST = ["user%5Bid%5D"]
    self.assertTrue(cookies.cookie_under_test("user[id]"))

  def test_a_name_inside_another_cookie_name_is_not_that_cookie(self):
    settings.TESTABLE_PARAMETERS_LIST, menu.options.cookie = ["id"], "sid=1; lang=en"
    controller.cookies_checks("http://t/", "GET", "f", 1)
    self.assertEqual([], self.cookie_tested)
    settings.TESTABLE_PARAMETERS_LIST = ["sid"]
    controller.cookies_checks("http://t/", "GET", "f", 1)
    self.assertEqual([True], self.cookie_tested)

  def test_a_shellshock_header_is_named_in_any_case(self):
    from src.core.modules.shellshock import shellshock
    settings.TESTABLE_PARAMETERS_LIST = ["User-Agent"]
    self.assertEqual((True, False), (shellshock._header_testable("User-Agent"), shellshock._header_testable("Referer")))
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], ["User-Agent"]
    self.assertEqual((False, True), (shellshock._header_testable("User-Agent"), shellshock._header_testable("Referer")))

class ACustomHeaderNamedInAnyCaseIsTheOneTested(unittest.TestCase):
  """
  A custom header named with '-p' in another case ('-p x-foo' for 'X-Foo') was not recognised as
  named, and was handled as a marker the user never wrote.
  """
  def setUp(self):
    from src.core.controller import checks
    self.checks = checks
    self._state = (settings.CUSTOM_HEADER_CHECK, list(settings.TESTABLE_PARAMETERS_LIST), settings.CUSTOM_HEADER_INJECTION, settings.CUSTOM_INJECTION_MARKER,
                   list(settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST), menu.options.data, menu.options.agent, menu.options.referer, menu.options.host,
                   menu.options.header, menu.options.headers, menu.options.cookie, menu.options.batch)
    menu.options.data = menu.options.agent = menu.options.referer = menu.options.host = menu.options.header = menu.options.headers = menu.options.cookie = None
    # Answered by default rather than waited for, should the header be read as a marker again.
    menu.options.batch = True

  def tearDown(self):
    (settings.CUSTOM_HEADER_CHECK, settings.TESTABLE_PARAMETERS_LIST, settings.CUSTOM_HEADER_INJECTION, settings.CUSTOM_INJECTION_MARKER,
     settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST, menu.options.data, menu.options.agent, menu.options.referer, menu.options.host,
     menu.options.header, menu.options.headers, menu.options.cookie, menu.options.batch) = self._state

  def test_named_in_another_case(self):
    settings.CUSTOM_HEADER_CHECK, settings.TESTABLE_PARAMETERS_LIST, settings.CUSTOM_HEADER_INJECTION = "X-Foo", ["x-foo"], False
    self.checks.custom_injection_marker_character("http://t/?a=1", "GET")
    self.assertTrue(settings.CUSTOM_HEADER_INJECTION)

class ARetryPassIsNotTakenWithAScriptTheTargetCannotTake(unittest.TestCase):
  """
  A retry pass adopted its script whatever shell the target runs: on Windows the script was then
  dropped as needing a POSIX shell, and the whole pass was sent again with the very same payloads -
  asked about first, and re-announced at every pass after it.
  """
  TECHNIQUES = ("results_based_command_injection_technique", "dynamic_code_evaluation_technique",
                "boolean_based_technique", "timebased_technique", "filebased_command_injection_technique",
                "oob_command_injection_technique")

  def setUp(self):
    import unittest.mock as mock
    from src.core.controller import checks
    self._settings = {}
    for name, value in vars(settings).items():
      if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)):
        self._settings[name] = copy.deepcopy(value)
    self._options = copy.deepcopy(vars(menu.options))
    self.passes, self.asked = [], []
    def first_technique(*args):
      self.passes.append(list(settings.AUTO_TAMPER))
    def read_input(message, default=None, check_batch=True):
      self.asked.append(message)
      return "Y"
    self._patches = [mock.patch.object(controller, name, lambda *args: None) for name in self.TECHNIQUES[1:]]
    self._patches += [
      mock.patch.object(controller, self.TECHNIQUES[0], first_technique),
      mock.patch.object(controller, "check_parameter_dynamism", lambda *args: None),
      mock.patch.object(controller, "attempt_skip_testable_value", lambda url, *args: url),
      mock.patch.object(controller, "settle_unknown_os", lambda *args: None),
      mock.patch.object(controller.modules_handler, "load_modules", lambda *args: None),
      mock.patch.object(checks, "injection_techniques_status", lambda: False),
      mock.patch.object(checks, "final_false_positive_check", lambda *args: None),
      mock.patch.object(checks, "put_back_boundary_of_discarded", lambda *args: None),
      mock.patch.object(checks, "set_aside_unreadable_findings", lambda *args: None),
      mock.patch.object(checks, "settle_held_findings", lambda *args: None),
      mock.patch.object(controller.common, "read_input", read_input),
      mock.patch.object(settings, "print_data_to_stdout", lambda *args: None),
    ]
    for patch in self._patches:
      patch.start()
    for name in ("WHITESPACE_RETRY_CHOICE", "DASHLESS_RETRY_CHOICE", "PRINTER_RETRY_CHOICE", "BACKTICK_RETRY_CHOICE",
                 "REPLACE_VALUE_RETRY_CHOICE", "USER_APPLIED_TAMPER", "TECHNIQUES_BEFORE_NARROWING", "PRINTER_ANSWERED", "VALUE_SKIPPED_EARLY"):
      setattr(settings, name, None)
    settings.AUTO_TAMPER, settings.MULTI_ENCODED_PAYLOAD, settings.PARAM_FILTER_PLACES, settings.STORED_TECHNIQUES = [], [], [], {}
    settings.LOAD_SESSION = settings.CHECK_BOTH_OS = settings.PERFORM_BASIC_SCANS = settings.WAF_ENABLED = settings.EVAL_BASED_STATE = False
    settings.IDENTIFIED_TARGET_OS, settings.TESTABLE_VALUE, settings.USER_APPLIED_TECHNIQUE = False, "", True
    for name in ("tamper", "eval_sink", "interpreter", "param_exclude", "web_root", "failed_tries", "prefix"):
      setattr(menu.options, name, None)
    menu.options.skip_heuristics, menu.options.smart, menu.options.skip_static, menu.options.tech = True, False, False, "c"

  def tearDown(self):
    for patch in self._patches:
      patch.stop()
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def _test(self, target_os):
    settings.TARGET_OS = target_os
    controller.injection_process("http://t/?addr=1", "addr", "GET", "f", 1, "GET")

  def test_on_windows_only_the_pass_that_applies_is_taken_and_asked(self):
    self._test(settings.OS.WINDOWS)
    self.assertEqual([[], ["space2htab"]], self.passes)
    self.assertEqual(1, len(self.asked))
    self.assertIn("whitespace", self.asked[0])

  # An interpreter's program is not the shell line the whitespace script can rewrite, so that pass is not taken.
  def test_with_an_interpreter_the_ifs_pass_is_not_taken(self):
    menu.options.interpreter = "python"
    self._test(settings.OS.UNIX)
    self.assertNotIn("space2ifs", self.passes[-1])
    self.assertIn("space2htab", self.passes[-1])

  def test_a_posix_target_still_takes_every_pass(self):
    self._test(settings.OS.UNIX)
    self.assertEqual(["space2ifs", "space2htab", "dashlesstest", "printf2echo", "backticks"], self.passes[-1])

class ThePipesAreTriedOnceMoreWithTheSubstitutionThatNests(ARetryPassIsNotTakenWithAScriptTheTargetCannotTake):
  """
  A page that shows nothing takes the retry with backticks at the heuristic test, and every pass after it was written with them:
  through those a pipe reads no output, so an injection only a pipe reaches was left unread, or not found at all.
  """
  def setUp(self):
    super().setUp()
    import unittest.mock as mock
    menu.options.tech = ""
    self.seen = []
    self.found_on = None
    def technique(*args):
      self.seen.append((list(settings.SEPARATORS), settings.CMD_SUB_PREFIX))
      if self.found_on and settings.CMD_SUB_PREFIX == self.found_on:
        settings.FILE_BASED_STATE = True
    from src.core.controller import checks
    for patch in (mock.patch.object(controller, self.TECHNIQUES[0], technique),
                  mock.patch.object(checks, "warm_up_response_baseline", lambda *args, **kwargs: None),
                  mock.patch.object(checks, "injection_techniques_status", lambda: settings.FILE_BASED_STATE)):
      patch.start()
      self._patches.append(patch)
    settings.FILE_BASED_STATE = False
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    settings.SEPARATORS = list(settings.SEPARATORS_LVL1)
    self.pipes = [_ for _ in settings.SEPARATORS if _ in ("|", "||")]

  # The passes themselves are the parent's to check.
  test_on_windows_only_the_pass_that_applies_is_taken_and_asked = None
  test_with_an_interpreter_the_ifs_pass_is_not_taken = None
  test_a_posix_target_still_takes_every_pass = None

  def _run(self, target_os=settings.OS.UNIX):
    import unittest.mock as mock
    separators = list(settings.SEPARATORS)
    # Left as the heuristic test leaves it, the reset at the start of a parameter having come before that.
    with mock.patch.object(controller, "reset_parameter_state", lambda *args: None, create=True):
      self._test(target_os)
    self.assertEqual(separators, settings.SEPARATORS)
    return separators

  def test_the_pass_is_the_second_one_and_only_of_the_pipes(self):
    separators = self._run()
    self.assertEqual((separators, "`"), self.seen[0])
    self.assertEqual((self.pipes, "$("), self.seen[1])
    # Where it found nothing, what follows is written as it was.
    self.assertEqual((separators, "`"), self.seen[2])

  def test_what_it_finds_ends_the_passes_and_keeps_its_substitution(self):
    self.found_on = "$("
    self._run()
    self.assertEqual(2, len(self.seen))
    self.assertEqual("$(", settings.CMD_SUB_PREFIX)

  def test_a_time_based_finding_it_does_not_replace_stands_without_the_passes_behind_it(self):
    import unittest.mock as mock
    from src.core.controller import checks
    held = [{"points": [(settings.INJECTION_TECHNIQUE.TIME_BASED,)]}, None, None]
    def settle(findings):
      if findings:
        del findings[:]
        settings.FILE_BASED_STATE = True
    with mock.patch.object(checks, "set_aside_unreadable_findings", lambda *args: held.pop(0)), \
         mock.patch.object(checks, "settle_held_findings", settle):
      self._run()
    self.assertEqual(2, len(self.seen))

  def test_it_is_not_taken_with_a_script_the_run_named_nor_on_windows(self):
    for target_os, tamper in ((settings.OS.WINDOWS, None), (settings.OS.UNIX, "backticks")):
      with self.subTest(target_os=target_os, tamper=tamper):
        self.seen = []
        menu.options.tamper = tamper
        self._run(target_os)
        self.assertNotIn(self.pipes, [separators for separators, _ in self.seen])

class APlaceNamedWithSkipIsNotTestedForCarryingAMarker(unittest.TestCase):
  """
  A marked place was tested whatever '--skip' said, right after the run said it was skipping it.
  A marker asks for a place to be tested and '--skip' asks for it not to be, which only '-p' outranks.
  """
  # The run the marker tests drive, set up and taken down around each test here.
  def _harness(self, kind, method):
    harness = kind(method)
    harness.setUp()
    self.addCleanup(harness.tearDown)
    return harness

  def test_a_place_of_a_query_value_named_with_skip_is_left_out(self):
    query = self._harness(AValueWithSeveralMarkersIsOnePlacePerMarker, "_run")
    settings.SKIP_PARAMETERS_LIST = ["a#1"]
    self.assertEqual(["a#2"], query._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2"))

  def test_a_marked_body_value_named_with_skip_is_left_out(self):
    query = self._harness(AValueWithSeveralMarkersIsOnePlacePerMarker, "_run")
    settings.SKIP_PARAMETERS_LIST = ["a"]
    self.assertEqual([], query._run(settings.HTTPMETHOD.POST, "a=x*&b=2"))

  def test_p_still_ranks_above_skip(self):
    from src.core.controller import checks
    self._harness(AValueWithSeveralMarkersIsOnePlacePerMarker, "_run")
    menu.options.test_parameter, settings.SKIP_PARAMETERS_LIST = "a#1", ["a#1"]
    self.assertFalse(checks.point_skipped("a#1"))
    menu.options.test_parameter = None
    self.assertTrue(checks.point_skipped("a#1"))

  def test_a_place_of_a_header_named_with_skip_is_left_out_in_any_case(self):
    header = self._harness(AHeaderValueWithSeveralMarkersIsOnePlacePerMarker, "_user_agent")
    settings.SKIP_PARAMETERS_LIST = ["User-Agent#1"]
    self.assertEqual(["user-agent#2"], [name for name, _, _ in header._user_agent("*x*")])

  def test_a_place_of_a_custom_header_named_with_skip_is_left_out(self):
    import io, contextlib
    header = self._harness(AHeaderValueWithSeveralMarkersIsOnePlacePerMarker, "_user_agent")
    settings.CUSTOM_HEADERS_NAMES = ["X-Foo: " + settings.ASTERISK_MARKER + "x" + settings.ASTERISK_MARKER]
    settings.SKIP_PARAMETERS_LIST = ["x-foo#2"]
    with contextlib.redirect_stdout(io.StringIO()):
      controller.custom_headers_checks("http://t/a.php", settings.HTTPMETHOD.GET, "f", 1)
    self.assertEqual(["x-foo#1"], [name for name, _, _ in header.tested])

class AMarkedHeaderIsNamedByItsAliasToo(unittest.TestCase):
  """
  'ua', 'useragent' and 'user-agent' name the same header, and '--skip' or '-p' given one of them for
  a marked header, or for a place in its value, reached it only when spelled 'user-agent'.
  """
  def setUp(self):
    self.header = AHeaderValueWithSeveralMarkersIsOnePlacePerMarker("_user_agent")
    self.header.setUp()
    self.addCleanup(self.header.tearDown)

  def _tested(self, value, test_parameter=None):
    return [name for name, _, _ in self.header._user_agent(value, test_parameter)]

  def test_a_marked_header_skipped_by_its_alias_is_left_out(self):
    settings.SKIP_PARAMETERS_LIST = ["ua"]
    self.assertEqual([], self._tested("x*"))

  def test_a_place_of_a_header_skipped_by_its_alias_is_left_out(self):
    settings.SKIP_PARAMETERS_LIST = ["UA#1"]
    self.assertEqual(["user-agent#2"], self._tested("*x*"))

  def test_a_place_of_a_header_named_by_its_alias_with_p_is_tested_alone(self):
    self.assertEqual(["user-agent#2"], self._tested("*x*", "useragent#2"))

  def test_an_alias_of_another_header_leaves_this_one_alone(self):
    settings.SKIP_PARAMETERS_LIST = ["ref"]
    self.assertEqual(["user-agent"], self._tested("x*"))

class ANameGivenToSkipLeavesOutEveryPlaceOfItsValue(unittest.TestCase):
  """
  '-p' given a name tests every place a value with several markers carries, while '--skip' given the
  same name left them all in - it only reached a value with one marker.
  """
  def test_every_place_of_a_query_value(self):
    query = AValueWithSeveralMarkersIsOnePlacePerMarker("_run")
    query.setUp()
    self.addCleanup(query.tearDown)
    settings.SKIP_PARAMETERS_LIST = ["a"]
    self.assertEqual([], query._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2"))

  def test_every_place_of_a_header_value(self):
    header = AHeaderValueWithSeveralMarkersIsOnePlacePerMarker("_user_agent")
    header.setUp()
    self.addCleanup(header.tearDown)
    settings.SKIP_PARAMETERS_LIST = ["ua"]
    self.assertEqual([], [name for name, _, _ in header._user_agent("*x*")])

  def test_a_place_named_leaves_the_others(self):
    query = AValueWithSeveralMarkersIsOnePlacePerMarker("_run")
    query.setUp()
    self.addCleanup(query.tearDown)
    settings.SKIP_PARAMETERS_LIST = ["a#2"]
    self.assertEqual(["a#1"], query._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=*x*&b=2"))

class AShellSettledMidPassIsNotSweptAgain(unittest.TestCase):
  """
  Where neither shell is known both are swept, one pass each. A pass that set out as one and was
  settled as the other by what the target answered has already swept that other one - running it
  again costs a second full pass and writes over what was identified.
  """
  def setUp(self):
    harness = ARetryPassIsNotTakenWithAScriptTheTargetCannotTake("_test")
    harness.setUp()
    self.addCleanup(harness.tearDown)
    self.swept = []
    def first_technique(*args):
      if not self.swept:
        settings.TARGET_OS, settings.IDENTIFIED_TARGET_OS = settings.OS.WINDOWS, True
      self.swept.append(settings.TARGET_OS)
    import unittest.mock as mock
    patch = mock.patch.object(controller, harness.TECHNIQUES[0], first_technique)
    patch.start()
    self.addCleanup(patch.stop)
    for name in ("WHITESPACE_RETRY_CHOICE", "DASHLESS_RETRY_CHOICE", "PRINTER_RETRY_CHOICE", "BACKTICK_RETRY_CHOICE", "REPLACE_VALUE_RETRY_CHOICE"):
      setattr(settings, name, False)
    settings.CHECK_BOTH_OS, settings.OS_CHECKS_NUM, settings.OS_HINTED = True, 2, False

  def test_the_shell_a_pass_settled_on_is_swept_once(self):
    settings.TARGET_OS = settings.OS.UNIX
    controller.injection_process("http://t/?addr=1", "addr", "GET", "f", 1, "GET")
    self.assertEqual([settings.OS.WINDOWS], self.swept)

class EndingTheDetectionPhaseEndsItForEveryParameterLeft(unittest.TestCase):
  """
  "(e)nd detection phase" is an answer about the whole phase, not about the parameter it was given
  on - the parameters still waiting are not tested either.
  """
  def setUp(self):
    harness = AValueWithSeveralMarkersIsOnePlacePerMarker("_run")
    harness.setUp()
    self.addCleanup(harness.tearDown)
    self.harness, self.tested = harness, []
    def ended_on_the_first(url, name, *args, **kwargs):
      self.tested.append(name)
      settings.END_DETECTION = True
    controller.injection_process = ended_on_the_first
    settings.CUSTOM_INJECTION_MARKER, settings.END_DETECTION = False, False

  def test_no_parameter_after_the_one_it_was_said_on_is_tested(self):
    self.harness._run(settings.HTTPMETHOD.GET, "http://t/a.php?a=1&b=2&c=3")
    self.assertEqual(1, len(self.tested))


class AFileWrittenByDelayIsWrittenWhereItWasAsked(unittest.TestCase):
  """
  A time-related write was joined to a read of the file by a URL-encoded separator: where the
  target does not decode it (a header, a JSON body) the file was written as '<dest>%3Bcat'.
  """
  def setUp(self):
    import tempfile
    from src.core.controller import file_access, execution, checks
    self.file_access, self.execution, self.checks = file_access, execution, checks
    self._saved = (execution.select_injector, execution.make_simple_execute_cmd, checks.check_file_to_write, checks.file_write_status, settings.print_data_to_stdout)
    self._settings = dict((name, getattr(settings, name)) for name in ("TIME_RELATED_ATTACK", "TARGET_OS", "VERBOSITY_LEVEL"))
    self._cleanup = menu.options.cleanup
    handle, self.local = tempfile.mkstemp()
    os.write(handle, b"hi")
    os.close(handle)
    self.fired = []
    execution.select_injector = lambda technique: None
    execution.make_simple_execute_cmd = lambda *args, **kwargs: (lambda cmd: self.fired.append(cmd) or "2")
    checks.check_file_to_write = lambda: (self.local, "/tmp/W.txt", "hi")
    checks.file_write_status = lambda shell, dest, size: True
    settings.print_data_to_stdout = lambda text: None
    settings.TIME_RELATED_ATTACK, settings.TARGET_OS, settings.VERBOSITY_LEVEL = True, settings.OS.UNIX, 0
    menu.options.cleanup = False

  def tearDown(self):
    (self.execution.select_injector, self.execution.make_simple_execute_cmd, self.checks.check_file_to_write, self.checks.file_write_status, settings.print_data_to_stdout) = self._saved
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.cleanup = self._cleanup
    os.remove(self.local)

  def test_the_write_carries_no_read_of_the_file(self):
    self.file_access.file_write(";", "", "TAG", "", "", "", " ", 1, "GET", "http://t/", "addr", "", "", "", "", settings.INJECTION_TECHNIQUE.TIME_BASED)
    self.assertEqual(2, len(self.fired))
    self.assertEqual(self.checks.write_content("hi", "/tmp/W.txt"), self.fired[0])
    self.assertNotIn("%3B", self.fired[0])
    self.assertEqual(self.checks.check_file_size("/tmp/W.txt"), self.fired[1])


class AUserCommandIsNotFinishedFromAnInterruptedRun(unittest.TestCase):
  """
  A user's command is run afresh every time, yet its time-related reading took the length and the
  characters an interrupted earlier run left: a different output came back as that one, then stored.
  """
  class Looked(Exception):
    pass

  class Measured(Exception):
    pass

  def setUp(self):
    import types
    from src.core.controller import execution, injector, checks
    from src.utils import session_handler
    self.execution, self.injector, self.checks, self.session = execution, injector, checks, session_handler
    self._saved = (session_handler.export_stored_cmd, injector.retrieval_concurrency, checks.time_related_attaks_msg, checks.warm_up_response_baseline)
    self._settings = dict((name, getattr(settings, name)) for name in ("RESUME_PARTIAL_OUTPUT", "ADJUST_TIME_DELAY_CHOICE", "TARGET_OS"))
    self._options = (menu.options.ignore_session, menu.options.disable_stats)
    looked, measured = self.Looked, self.Measured
    def export(*args):
      raise looked()
    def concurrency():
      raise measured()
    session_handler.export_stored_cmd, injector.retrieval_concurrency = export, concurrency
    checks.time_related_attaks_msg = checks.warm_up_response_baseline = lambda *args, **kwargs: None
    settings.ADJUST_TIME_DELAY_CHOICE, settings.TARGET_OS = False, settings.OS.UNIX
    menu.options.ignore_session, menu.options.disable_stats = False, None
    self.types = types

  def tearDown(self):
    (self.session.export_stored_cmd, self.injector.retrieval_concurrency, self.checks.time_related_attaks_msg, self.checks.warm_up_response_baseline) = self._saved
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.ignore_session, menu.options.disable_stats = self._options

  def _read(self):
    self.injector.time_related_injection(";", 100, "TAG", "id", "", "", " ", 1, "GET", "http://t/", "a", "", None, None, 0, settings.INJECTION_TECHNIQUE.TIME_BASED)

  def test_an_enumeration_command_still_looks_for_the_partial_result(self):
    settings.RESUME_PARTIAL_OUTPUT = True
    self.assertRaises(self.Looked, self._read)

  def test_a_users_command_does_not(self):
    settings.RESUME_PARTIAL_OUTPUT = False
    self.assertRaises(self.Measured, self._read)

  def test_only_a_users_command_runs_with_it_off(self):
    seen = []
    injector = self.types.SimpleNamespace(injection=lambda *args: seen.append(settings.RESUME_PARTIAL_OUTPUT) or "out")
    self.session.export_stored_cmd = lambda *args: None
    saved_store = self.session.store_cmd
    self.session.store_cmd = lambda *args: None
    try:
      for resume in (False, True):
        run = self.execution.make_execute_cmd(injector, ";", 100, "TAG", "", "", " ", 1, "GET", "http://t/", "a", None, None, 0,
                                              settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "", resume=resume)
        run("id")
    finally:
      self.session.store_cmd = saved_store
    self.assertEqual([False, True], seen)
    self.assertTrue(settings.RESUME_PARTIAL_OUTPUT)


class AQuitInASingleThreadKeepsWhatWasRead(unittest.TestCase):
  """
  Quitting a single-threaded time-related reading ends the run on the spot, and the characters it had
  read were never stored: the next run began again from the first. The threaded reading stores them.
  """
  class Quit(Exception):
    pass

  def _read(self):
    import io, sys, contextlib
    import unittest.mock as mock
    from src.core.controller import injector, checks
    from src.core.requests import requests
    from src.utils import session_handler
    stored, timed = [], []
    def perform(prefix, suffix, whitespace, payload, vuln_parameter, *args):
      caller = sys._getframe(1).f_code.co_name
      if caller in ("_char_delayed", "_delayed"):
        raise KeyboardInterrupt()
      # The oracle check pairs a question that cannot hold with one that must: only the second is late.
      if caller == "_probe_time":
        timed.append(caller)
        return (100 if len(timed) % 2 == 0 else 0), vuln_parameter, payload, prefix, suffix
      return 0, vuln_parameter, payload, prefix, suffix
    def quit_now(*args):
      raise self.Quit()
    patches = [mock.patch.object(session_handler, "export_stored_cmd", lambda *args: settings.PARTIAL_VALUE_MARKER + "4:1=65"),
               mock.patch.object(session_handler, "store_cmd", lambda url, cmd, value, vuln_parameter: stored.append(value)),
               mock.patch.object(injector, "retrieval_concurrency", lambda: 1),
               mock.patch.object(checks, "time_related_attaks_msg", lambda *args, **kwargs: None),
               mock.patch.object(checks, "warm_up_response_baseline", lambda *args, **kwargs: None),
               mock.patch.object(checks, "handle_exploitation_interrupt", quit_now),
               mock.patch.object(requests, "perform_injection", perform),
               mock.patch.object(menu.options, "ignore_session", False),
               mock.patch.object(settings, "ADJUST_TIME_DELAY_CHOICE", False),
               mock.patch.object(settings, "TARGET_OS", settings.OS.UNIX),
               mock.patch.object(settings, "RESUME_PARTIAL_OUTPUT", True),
               mock.patch.object(settings, "CALIBRATED_TIMESEC", None)]
    # Put back as they were: the reading sets them for the run it belongs to.
    patches += [mock.patch.object(settings, name, getattr(settings, name)) for name in ("DETECTION_PHASE", "EXPLOITATION_PHASE", "INCOMPLETE_OUTPUT", "JITTER_SEEN", "ADJUST_TIME_DELAY_DISABLED")]
    for patch in patches:
      patch.start()
    try:
      with contextlib.redirect_stdout(io.StringIO()):
        self.assertRaises(self.Quit, injector.time_related_injection, ";", 100, "TAG", "id", "", "", " ", 1, "GET", "http://t/", "a", "", None, None, 0, settings.INJECTION_TECHNIQUE.TIME_BASED)
    finally:
      for patch in patches:
        patch.stop()
    return stored

  def test_what_was_read_is_stored_before_the_question(self):
    self.assertEqual([settings.PARTIAL_VALUE_MARKER + "4:1=65"], self._read())

class TheLastPollOfAnOutOfBandWaitIsStillRead(unittest.TestCase):
  """
  Both waits polled, slept and then tested the deadline, so whatever the last poll brought in was
  never looked at - and with a timeout no longer than the poll interval only the check made as the
  requests went out counted. The answer is read once more after the last poll, as the third wait does.
  """
  class _Channel(object):
    def __init__(self, polls_needed):
      self.polls, self.polls_needed = 0, polls_needed
    def poll_now(self):
      self.polls += 1
    def seen(self, token, protocol=None):
      return ["interaction"] if self.polls >= self.polls_needed else []
    def new_payload(self):
      return "tok", "tok.oob.example"

  class _Payloads(object):
    class Reached(Exception):
      pass
    def transports(self):
      return ["curl"]
    def proof(self, transport):
      return "", "", ""
    def decision(self, *args):
      return "payload"
    def required_protocol(self, transport):
      return "http"
    def supports_exfiltration(self, transport):
      return True
    def tried_http_clients(self):
      raise self.Reached()

  def setUp(self):
    import types
    from src.core.controller import handler, checks
    from src.core.techniques.oob import oob_payloads
    self.handler, self.checks, self.oob_payloads = handler, checks, oob_payloads
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = (menu.options.os, menu.options.eval_sink, menu.options.oob_transport)
    menu.options.os, menu.options.eval_sink, menu.options.oob_transport = None, None, None
    self.clock = [0.0]
    clock = types.SimpleNamespace(time=lambda: self.clock[0], sleep=lambda seconds: self.clock.__setitem__(0, self.clock[0] + seconds))
    saved = [(controller, "time", controller.time), (handler, "time", handler.time),
             (checks, "init_oob_channel", checks.init_oob_channel), (oob_payloads, "heuristic_payload", oob_payloads.heuristic_payload),
             (controller, "heuristic_request", controller.heuristic_request), (controller, "announce_heuristic_finding", controller.announce_heuristic_finding),
             (checks, "prime_whitespace_tampers", checks.prime_whitespace_tampers), (handler, "_prioritize_confirmed_boundary", handler._prioritize_confirmed_boundary),
             (handler, "_boundary_combinations", handler._boundary_combinations), (checks, "grammar_separators", checks.grammar_separators),
             (checks, "separator_chains", checks.separator_chains), (handler, "oob_inject", handler.oob_inject),
             (checks, "injection_process", checks.injection_process)]
    for module, name, value in saved:
      self.addCleanup(setattr, module, name, value)
    controller.time = handler.time = clock
    controller.heuristic_request = lambda *args: None
    controller.announce_heuristic_finding = lambda *args: None
    oob_payloads.heuristic_payload = lambda channel, target_os: ("payload", [("tok", "curl")])
    checks.prime_whitespace_tampers = lambda: None
    handler._prioritize_confirmed_boundary = lambda prefixes, suffixes, separators, whitespaces: (prefixes, suffixes, separators, whitespaces)
    handler._boundary_combinations = lambda *args, **kwargs: [(" ", "", "", ";")]
    checks.grammar_separators = lambda: []
    checks.separator_chains = lambda separator: True
    handler.oob_inject = lambda *args: (None, "a", "payload", "", "")
    checks.injection_process = lambda *args, **kwargs: None
    settings.VERBOSITY_LEVEL, settings.OOB_WAIT_POLL_INTERVAL, settings.OOB_TIMEOUT, settings.OOB_EAGER_POLLS = 0, 2, 2, 0
    settings.IDENTIFIED_COMMAND_INJECTION, settings.OOB_HEURISTIC_TRANSPORT = False, ""

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.os, menu.options.eval_sink, menu.options.oob_transport = self._options

  def test_the_heuristic_reads_what_the_last_poll_brought_in(self):
    # Polled once as the requests go out and once inside the wait - the second one is the last before the timeout.
    channel = self._Channel(2)
    self.checks.init_oob_channel = lambda: channel
    controller.oob_heuristic_basic("http://t/", "GET", "a", settings.HTTPMETHOD.GET)
    self.assertEqual("curl", settings.OOB_HEURISTIC_TRANSPORT)
    self.assertTrue(settings.IDENTIFIED_COMMAND_INJECTION)

  def test_the_sweep_reads_what_the_last_poll_brought_in(self):
    payloads = self._Payloads()
    with self.assertRaises(payloads.Reached):
      self.handler._oob_sweep(False, "type", [""], [""], [";"], "http://t/", 1, "f", "GET",
                              settings.INJECTION_TECHNIQUE.OOB, self._Channel(1), payloads, None)

class TheOutOfBandHeuristicSaysNothingAboutTheNextParameter(unittest.TestCase):
  """
  Which client the heuristic heard from, and which it did not, was never put back: every parameter
  after the first was swept with the first one's clients, a name lookup alone where that is all it had.
  """
  def setUp(self):
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = (menu.options.eval_sink, menu.options.tech, menu.options.oob_transport)
    menu.options.oob_transport = None

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.eval_sink, menu.options.tech, menu.options.oob_transport = self._options

  def test_the_next_parameter_is_swept_with_every_client(self):
    from src.core.techniques.oob import oob_payloads
    every = oob_payloads.transports()
    settings.OOB_HEURISTIC_TRANSPORT, settings.OOB_HEURISTIC_HTTP_SILENT = "dns", ["curl", "wget", "python"]
    self.assertNotEqual(every, oob_payloads.transports())
    controller.reset_parameter_state()
    self.assertEqual(("", []), (settings.OOB_HEURISTIC_TRANSPORT, settings.OOB_HEURISTIC_HTTP_SILENT))
    self.assertEqual(every, oob_payloads.transports())

  def test_the_client_the_last_parameter_was_found_with_is_not_the_only_one_tried(self):
    # Found over a name lookup, the next parameter was swept with that lookup alone and its HTTP client never tried.
    from src.core.techniques.oob import oob_payloads
    every = oob_payloads.transports()
    settings.OOB_TRANSPORT = "dns"
    self.assertEqual(["dns"], oob_payloads.transports())
    controller.reset_parameter_state()
    self.assertEqual("", settings.OOB_TRANSPORT)
    self.assertEqual(every, oob_payloads.transports())

  def test_a_client_named_with_oob_transport_holds_for_every_parameter(self):
    from src.core.techniques.oob import oob_payloads
    menu.options.oob_transport = "wget"
    settings.OOB_TRANSPORT = "wget"
    controller.reset_parameter_state()
    self.assertEqual(["wget"], oob_payloads.transports())


class TheOutputFileIsDeletedWithoutTheInterpreter(unittest.TestCase):
  """
  With an interpreter given, every command of the file-based technique is handed to it to write
  its output into the file - the delete too, which then ran before the interpreter opened the file
  for writing and so left an empty one behind, behind a ' #' that also ended the wrapper's own
  bracket. The delete is sent plain.
  """
  def setUp(self):
    from src.core.controller import handler
    from src.core.techniques.file_based import fb_injector
    from src.utils import session_handler
    self.handler = handler
    self.sent = []
    self.patches = [
      mock.patch.object(settings, "print_data_to_stdout", lambda *a, **k: None),
      mock.patch.object(session_handler, "check_file_deleted", lambda *a: False),
      mock.patch.object(session_handler, "mark_file_deleted", lambda *a: None),
      mock.patch.object(checks, "output_file_still_served", lambda: False),
      mock.patch.object(checks, "temp_file_left", lambda *a: False),
      mock.patch.object(checks, "forget_leftover_file", lambda *a: None),
      mock.patch.object(fb_injector, "injection", lambda *args: self.sent.append(args)),
    ]
    for patch in self.patches:
      patch.start()
    self.was = settings.TARGET_OS

  def tearDown(self):
    settings.TARGET_OS = self.was
    for patch in self.patches:
      patch.stop()

  def _delete(self, technique, interpreter):
    self.handler.delete_previous_shell(";", "TAG", "", "", " ", "GET", "http://t/a.php", "addr", "out.txt", interpreter, "f", technique)
    self.assertEqual(1, len(self.sent))
    return self.sent[0]

  def test_the_interpreter_is_not_asked_to_run_it(self):
    settings.TARGET_OS = settings.OS.UNIX
    for technique in (settings.INJECTION_TECHNIQUE.FILE_BASED, settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED):
      self.sent = []
      args = self._delete(technique, "python")
      self.assertIsNone(args[10], technique)

  def test_the_command_is_the_removal_of_that_file(self):
    settings.TARGET_OS = settings.OS.UNIX
    args = self._delete(settings.INJECTION_TECHNIQUE.FILE_BASED, "python")
    self.assertTrue(args[2].startswith(settings.DEL), args[2])
    self.assertIn("out.txt", args[2])


class AParameterOfTheQueryIsNotNamedAfterTheBody(unittest.TestCase):
  """
  A marked URL parameter tested beside an unmarked JSON body was reported as 'GET JSON parameter'.
  """
  def setUp(self):
    self._state = (settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART)

  def tearDown(self):
    settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART = self._state

  def test_a_query_parameter_carries_no_body_kind(self):
    settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART = True, True, True
    self.assertEqual("", controller.body_kind_label(settings.HTTPMETHOD.GET))

  def test_a_body_parameter_names_its_kind(self):
    settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART = True, False, False
    self.assertEqual(" JSON", controller.body_kind_label(settings.HTTPMETHOD.POST))
    settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART = False, True, False
    self.assertEqual(" SOAP/XML", controller.body_kind_label(settings.HTTPMETHOD.POST))
    settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART = False, False, True
    self.assertEqual(" multipart", controller.body_kind_label(settings.HTTPMETHOD.POST))
    settings.IS_JSON, settings.IS_XML, settings.IS_MULTIPART = False, False, False
    self.assertEqual("", controller.body_kind_label(settings.HTTPMETHOD.POST))



class AnOutputShownTwiceIsReadOnce(unittest.TestCase):
  """
  A page that prints the command's output at two places carries the markers twice, and each copy was
  joined onto the one before it - 'hello' came back as 'hellohello'.
  """
  def test_the_copies_are_one_output(self):
    from src.core.controller import execution
    results_based = settings.INJECTION_TECHNIQUE.RESULTS_BASED
    self.assertEqual("hello", execution._answer_text(["hello", "hello"], results_based))
    self.assertEqual("ab", execution._answer_text(["a", "b"], results_based))

class TheCodeHeuristicReadsAnInterpretersErrorButNotACast(unittest.TestCase):
  """
  An interpreter complaining about the probe is evidence of an eval sink; a shell complaining, or an
  application failing to cast the value before any language saw it, is not.
  """
  TRACEBACK = "<pre>Traceback (most recent call last):\n  File \"app.py\", line 9, in do_GET\n    n = int(v)\n"

  def setUp(self):
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = (menu.options.eval_sink, menu.options.tamper)
    for module, name in ((controller, "heuristic_request"), (controller, "announce_heuristic_finding"), (checks, "process_page_content")):
      self.addCleanup(setattr, module, name, getattr(module, name))
    self.addCleanup(settings.set_eval_grammar, settings.EVAL_GRAMMAR.NAME)
    self.found = []
    controller.heuristic_request = lambda url, *args: (object(), url)
    controller.announce_heuristic_finding = lambda detail: self.found.append(detail)
    menu.options.tamper = None
    settings.IDENTIFIED_WARNINGS = settings.IDENTIFIED_EVAL_PROBE = False
    settings.SKIP_COMMAND_INJECTIONS = False
    settings.ORIGINAL_PAGE = "<html><body>Item 5</body></html>"

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.eval_sink, menu.options.tamper = self._options

  def answer(self, language, page, baseline=None):
    menu.options.eval_sink = language
    settings.set_eval_grammar(language)
    if baseline is not None:
      settings.ORIGINAL_PAGE = baseline
    checks.process_page_content = lambda response, action=None: page
    controller.code_injections_heuristic_basic("http://t/?id=5", "GET", "id", "GET")
    return settings.IDENTIFIED_WARNINGS

  def test_a_nashorn_reference_error_is_found(self):
    page = "<section><b>ReferenceError: \"process\" is not defined in &lt;eval> at line number 1</b></section>"
    self.assertTrue(self.answer("javascript", page))
    self.assertEqual(["identified evaluated language: 'JavaScript'"], self.found)

  def test_a_python_eval_error_is_found(self):
    page = self.TRACEBACK.replace("app.py\", line 9, in do_GET\n    n = int(v)", "<string>\", line 1") + "NameError: name 'x' is not defined\n</pre>"
    self.assertTrue(self.answer("python", page))

  def test_a_value_the_application_failed_to_cast_is_not(self):
    page = self.TRACEBACK + "ValueError: invalid literal for int() with base 10: '5x'\n</pre>"
    self.assertFalse(self.answer("python", page))
    self.assertEqual([], self.found)

  def test_a_cast_error_the_page_always_shows_does_not_hide_one_the_probe_caused(self):
    page = "<p>ValueError: invalid literal (see FAQ)</p><pre>File \"<string>\", line 1\nSyntaxError: invalid syntax</pre>"
    self.assertTrue(self.answer("python", page, baseline="<p>ValueError: invalid literal (see FAQ)</p>"))

  def test_a_shell_error_still_sets_the_page_aside(self):
    page = "<pre>sh: -c: line 0: syntax error near unexpected token `;'</pre>"
    self.assertFalse(self.answer("perl", page))

class ATargetThatStopsAnsweringEndsTheRun(unittest.TestCase):
  """
  Told the target is not responding, a single-target run ends there; returning instead let the
  next pass of the run start the same target over and test it all again.
  """
  def setUp(self):
    from socket import error as SocketError
    from src.core import main
    from src.utils import logs, session_handler
    self.main, self.error = main, SocketError
    self._state = (main.check_value_inside_boundaries, session_handler.store_waf_status, logs.print_logs_notification,
                   settings.print_data_to_stdout, settings.MULTI_TARGETS, settings.CRAWLING, menu.options.flush_session)
    self.said = []
    settings.print_data_to_stdout = lambda text: self.said.append(settings.strip_ansi_codes(str(text)))
    session_handler.store_waf_status = lambda url: None
    logs.print_logs_notification = lambda filename, url: None
    menu.options.flush_session = False
    def refused(url, http_request_method):
      raise SocketError("connection reset")
    main.check_value_inside_boundaries = refused

  def tearDown(self):
    from src.utils import logs, session_handler
    (self.main.check_value_inside_boundaries, session_handler.store_waf_status, logs.print_logs_notification,
     settings.print_data_to_stdout, settings.MULTI_TARGETS, settings.CRAWLING, menu.options.flush_session) = self._state

  def test_a_single_target_ends_with_a_failure(self):
    settings.MULTI_TARGETS = settings.CRAWLING = False
    with self.assertRaises(SystemExit) as ended:
      self.main.main("", "http://127.0.0.1:9/x.php?a=1", "GET")
    self.assertEqual(settings.EXIT_FAILURE, ended.exception.code)
    self.assertIn("The target host is not responding.", " ".join(self.said))

  def test_one_of_many_targets_hands_over_to_the_next(self):
    settings.MULTI_TARGETS, settings.CRAWLING = True, False
    self.assertIsNone(self.main.main("", "http://127.0.0.1:9/x.php?a=1", "GET"))
    self.assertIn("The target host is not responding.", " ".join(self.said))
