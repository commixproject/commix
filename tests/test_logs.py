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

import os
import json
import shutil
import tempfile
import unittest

from src.utils import logs
from src.utils import settings
from src.core.parse import cmdline as menu

class AFindingReadsTheSameWhereverItIsRead(unittest.TestCase):
  """
  The line a finding is written out as is one line, whether it is read off the screen, out of the
  log file or out of the report. The command beside it is the exception, and says why: it carries
  the request as it went out, because that is what brings the finding back.
  """
  PAYLOAD = "QQE;echo TAG;"

  def setUp(self):
    self.directory = tempfile.mkdtemp()
    self._state = (menu.options.no_logging, menu.options.results_file, menu.options.report_json,
                   menu.options.url, menu.options.data, settings.REPORT_JSON,
                   settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR,
                   settings.LOGGED_FINDINGS_HEADER, settings.LAST_LOGGED_PARAMETER)
    menu.options.no_logging = True
    menu.options.results_file = None
    menu.options.data = None
    menu.options.url = "http://t/a.php?addr=QQE"
    menu.options.report_json = os.path.join(self.directory, "report.json")
    settings.REPORT_JSON = {}
    settings.LOGGED_FINDINGS_HEADER = False
    settings.LAST_LOGGED_PARAMETER = None
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "QQE", "127.0.0.1"
    logs.add_finding(os.path.join(self.directory, "logs.txt"), settings.INJECTION_TYPE.RESULTS_BASED_CI,
                     settings.INJECTION_TECHNIQUE.RESULTS_BASED, "GET", "addr", self.PAYLOAD)
    self.finding = settings.REPORT_JSON["findings"][0]

  def tearDown(self):
    (menu.options.no_logging, menu.options.results_file, menu.options.report_json,
     menu.options.url, menu.options.data, settings.REPORT_JSON,
     settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR,
     settings.LOGGED_FINDINGS_HEADER, settings.LAST_LOGGED_PARAMETER) = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  def test_the_reported_payload_carries_the_parameters_own_value(self):
    self.assertEqual("127.0.0.1;echo TAG;", self.finding["payload"])

  def test_the_command_carries_what_was_sent_instead(self):
    # It is run as it stands, so the stand-in the sink ignores has to stay in it.
    self.assertIn(self.PAYLOAD, self.finding["reproduce"])

  def test_the_difference_between_the_two_is_said_rather_than_left_there(self):
    self.assertTrue(any("QQE" in caveat for caveat in self.finding["reproduce_caveats"]))

  def test_the_report_on_disk_says_the_same(self):
    with open(menu.options.report_json, encoding=settings.DEFAULT_CODEC) as handle:
      self.assertEqual("127.0.0.1;echo TAG;", json.load(handle)["findings"][0]["payload"])

class AFindingFoundWithTheValueIsWrittenOutAsItWas(unittest.TestCase):
  """
  Nothing stood in for the value, so there is nothing to put back - and a value carried over from a
  parameter tested earlier is not this parameter's to write in.
  """
  def setUp(self):
    self._state = (menu.options.no_logging, menu.options.results_file, menu.options.report_json,
                   menu.options.url, menu.options.data, settings.REPORT_JSON,
                   settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR,
                   settings.LOGGED_FINDINGS_HEADER, settings.LAST_LOGGED_PARAMETER)
    self.directory = tempfile.mkdtemp()
    menu.options.no_logging = True
    menu.options.results_file = None
    menu.options.data = None
    menu.options.url = "http://t/a.php?addr=1"
    menu.options.report_json = os.path.join(self.directory, "report.json")
    settings.REPORT_JSON = {}
    settings.LOGGED_FINDINGS_HEADER = False
    settings.LAST_LOGGED_PARAMETER = None
    settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR = "1", ""
    logs.add_finding(os.path.join(self.directory, "logs.txt"), settings.INJECTION_TYPE.RESULTS_BASED_CI,
                     settings.INJECTION_TECHNIQUE.RESULTS_BASED, "GET", "addr", "1;echo TAG;")
    self.finding = settings.REPORT_JSON["findings"][0]

  def tearDown(self):
    (menu.options.no_logging, menu.options.results_file, menu.options.report_json,
     menu.options.url, menu.options.data, settings.REPORT_JSON,
     settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_STOOD_IN_FOR,
     settings.LOGGED_FINDINGS_HEADER, settings.LAST_LOGGED_PARAMETER) = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  def test_the_payload_is_the_one_that_was_sent(self):
    self.assertEqual("1;echo TAG;", self.finding["payload"])

  def test_nothing_is_said_about_a_stand_in(self):
    self.assertNotIn("reproduce_caveats", self.finding)

if __name__ == '__main__':
  unittest.main()

# eof

class ReachingTheTimeLimitEndsTheRunOneWay(unittest.TestCase):
  """
  The alarm said the limit was reached and wrote the report, but a request noticed it first - counted
  from earlier - and ended the run silently, nothing said and nothing written.
  """
  class _Ended(Exception):
    pass

  def setUp(self):
    from src.core.requests import headers
    self.headers = headers
    self._state = (logs.os._exit, logs.write_report, settings.print_data_to_stdout, menu.options.time_limit, settings.TIME_LIMIT_START, logs.time_limit_reached)
    self.said, self.written, self.codes = [], [], []
    settings.print_data_to_stdout = self.said.append
    logs.write_report = self.written.append
    def _exit(code):
      self.codes.append(code)
      raise self._Ended()
    logs.os._exit = _exit

  def tearDown(self):
    (logs.os._exit, logs.write_report, settings.print_data_to_stdout, menu.options.time_limit, settings.TIME_LIMIT_START, logs.time_limit_reached) = self._state

  def test_the_end_is_said_written_and_ends_the_run(self):
    menu.options.time_limit = 5
    with self.assertRaises(self._Ended):
      logs.time_limit_reached()
    self.assertIn("Reached the specified time limit of 5 second(s).", settings.strip_ansi_codes("".join(self.said)))
    self.assertEqual([settings.REPORT_STATUS_TIME_LIMIT], self.written)
    self.assertEqual([0], self.codes)

  def test_a_request_past_the_limit_ends_it_the_same_way(self):
    import time
    from src.thirdparty.six.moves import urllib as _urllib
    menu.options.time_limit, settings.TIME_LIMIT_START = 1, time.time() - 10
    reached = []
    def _reached():
      reached.append(True)
      raise self._Ended()
    logs.time_limit_reached = _reached
    with self.assertRaises(self._Ended):
      self.headers.check_http_traffic(_urllib.request.Request("http://127.0.0.1:9/"))
    self.assertEqual([True], reached)

  def test_the_moment_it_counts_from_is_kept_for_every_target(self):
    self.assertIn("TIME_LIMIT_START", settings.RUN_WIDE_STATE)

class AFileLeftOnTheTargetIsNamedWhenTheRunEndsEarly(unittest.TestCase):
  """
  A file-based or tempfile-based run leaves its output file on the target until it removes it. A run
  ended by Ctrl-C, by a termination signal or by '--time-limit' skipped that removal and said nothing,
  so the file stayed on the target unknown to the user.
  """
  class _Ended(Exception):
    pass

  def setUp(self):
    from src.core.controller import checks
    from src.utils import common
    self.checks, self.common = checks, common
    self._state = (logs.os._exit, logs.write_report, settings.print_data_to_stdout, menu.options.time_limit,
                   checks.save_cmd_history, checks.assessment_phase, logs.print_logs_notification, common.show_http_error_codes,
                   checks.exit, settings.UNVERIFIED_PASS, settings.LOAD_SESSION, dict(settings.PENDING_FILE_CLEANUPS), list(settings.LEFTOVER_FILES))
    self.said, self.removed = [], []
    settings.print_data_to_stdout = self.said.append
    logs.write_report = lambda *a: None
    def _exit(*a):
      raise self._Ended()
    logs.os._exit = _exit
    checks.save_cmd_history = checks.assessment_phase = lambda *a: ""
    logs.print_logs_notification = common.show_http_error_codes = lambda *a: None
    checks.exit = lambda *a: self._Ended()
    settings.UNVERIFIED_PASS, settings.LOAD_SESSION = None, False
    self._web_root, settings.WEB_ROOT = settings.WEB_ROOT, "/var/www/html/"
    settings.PENDING_FILE_CLEANUPS.clear()
    del settings.LEFTOVER_FILES[:]
    settings.PENDING_FILE_CLEANUPS["ABCDEF.txt"] = lambda: self.removed.append("ABCDEF.txt")

  def tearDown(self):
    (logs.os._exit, logs.write_report, settings.print_data_to_stdout, menu.options.time_limit,
     self.checks.save_cmd_history, self.checks.assessment_phase, logs.print_logs_notification, self.common.show_http_error_codes,
     self.checks.exit, settings.UNVERIFIED_PASS, settings.LOAD_SESSION, pending, left) = self._state
    settings.PENDING_FILE_CLEANUPS.clear()
    settings.PENDING_FILE_CLEANUPS.update(pending)
    settings.LEFTOVER_FILES[:] = left
    settings.WEB_ROOT = self._web_root

  def _named(self):
    return "Files left behind on the target: '/var/www/html/ABCDEF.txt'." in settings.strip_ansi_codes("".join(self.said))

  def test_the_time_limit_names_the_file_and_sends_nothing_more(self):
    menu.options.time_limit = 5
    with self.assertRaises(self._Ended):
      logs.time_limit_reached()
    self.assertTrue(self._named())
    self.assertEqual([], self.removed)
    self.assertEqual({}, settings.PENDING_FILE_CLEANUPS)

  def test_a_termination_signal_names_the_file_before_the_process_ends(self):
    import inspect
    from src.core import startup
    source = inspect.getsource(startup)
    handler = source[source.index("def _terminated("):]
    handler = handler[:handler.index("os._exit(")]
    self.assertIn("logs.name_files_left_behind()", handler)

  def test_quitting_with_ctrl_c_removes_the_file(self):
    with self.assertRaises(self._Ended):
      self.checks.user_aborted("f", "http://t/")
    self.assertEqual(["ABCDEF.txt"], self.removed)
    self.assertFalse(self._named())
    self.assertEqual({}, settings.PENDING_FILE_CLEANUPS)

  def test_a_removal_cut_short_is_named_and_not_tried_again(self):
    tries = []
    def _cut_short():
      tries.append(1)
      raise KeyboardInterrupt()
    settings.PENDING_FILE_CLEANUPS["ABCDEF.txt"] = _cut_short
    with self.assertRaises(self._Ended):
      self.checks.user_aborted("f", "http://t/")
    self.assertEqual([1], tries)
    self.assertTrue(self._named())

  def test_the_next_target_names_what_the_last_one_left(self):
    from src.core import main
    source = __import__("inspect").getsource(main.init_injection)
    self.assertIn("logs.name_files_left_behind()", source)
    self.assertNotIn("PENDING_FILE_CLEANUPS = {}", source)
