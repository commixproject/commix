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

import doctest
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from tests.test_output_file import served
from src.utils import logs
from src.utils import settings
from src.utils import session_handler
from src.core.parse import cmdline as menu
from src.core.requests import requests
from src.core.controller import checks
from src.core.controller import execution
from src.core.controller import injector
from src.core.eval import grammar, supported
from src.core.eval.payloads import file_based as eval_file_based
from src.core.eval.payloads import tempfile_based as eval_tempfile_based
from src.core.techniques.boolean_based import bb_payloads
from src.core.techniques.file_based import fb_injector
from src.core.techniques.file_based import fb_payloads
from src.core.techniques.results_based import rb_payloads
from src.core.techniques.tempfile_based import tfb_payloads
from src.core.techniques.time_based import tb_payloads

FILE_BASED = settings.INJECTION_TECHNIQUE.FILE_BASED
SHELLS = [_ for _ in ("/bin/sh", "/bin/dash", "/bin/bash", "/bin/ksh", "/bin/zsh") if os.path.exists(_)]
SEPARATORS = (";", "&", "&&", "||", "|", "\n")
WRITE = settings.FILE_WRITE_OPERATOR
SINGLE = ("id", "id | wc -l", "echo 'a;b'", "echo \"a && b\"", "id 2>&1", "id >&2", "id &>x", "(id; pwd)", "echo a\\;b", "echo $(id; pwd)", "echo `id; pwd`")
SEVERAL = ("id; pwd", "id && pwd", "id || pwd", "id & pwd", "id;", "id\npwd", "id; pwd | wc", "(id; pwd); id", "echo '#'; id")
# Nothing can be put behind these without changing what they mean, or their end cannot be told.
LEFT_ALONE = ("id; pwd # x", "id #x; pwd", "id; echo 'a", "id; echo $(", "id) ; pwd", "id) | (pwd; id", "cat <<E; id\nx\nE")

"""
The settings these read and write, put back after each test, and what is said kept.
"""
class _State(unittest.TestCase):
  NAMES = ("TARGET_OS", "WEB_ROOT", "CMD_SUB_PREFIX", "CMD_SUB_SUFFIX", "PRINT_WITH_ECHO", "TFB_DECIMAL", "VERBOSITY_LEVEL", "USER_APPLIED_CMD",
           "FILE_BASED_GROUPING", "FILE_BASED_GROUPED", "OUTPUT_FILE_MARKER", "OUTPUT_FILE_UNTOUCHED", "LAST_OUTPUT_FILE_CONTENT",
           "LAST_OUTPUT_FILE_VALIDATOR", "LAST_OUTPUT_FILE_CMD", "MAX_OUTPUT_FILE_READS", "OUTPUT_FILE_READ_DELAY", "EVAL_GRAMMAR",
           "RESULTS_BASED_EXACT_OUTPUT", "RESULTS_BASED_NOGLOB", "EXACT_OUTPUT_CHOICE", "TECHNIQUE_NAMED_IN_TRACE", "CUSTOM_INJECTION_MARKER",
           "TIME_RELATED_ATTACK", "URL_RELOAD")

  def setUp(self):
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._options = dict(vars(menu.options))
    settings.TARGET_OS, settings.VERBOSITY_LEVEL, settings.WEB_ROOT = settings.OS.UNIX, 0, "/srv/"
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    settings.PRINT_WITH_ECHO = settings.TFB_DECIMAL = settings.CUSTOM_INJECTION_MARKER = False
    settings.TIME_RELATED_ATTACK = settings.URL_RELOAD = False
    settings.FILE_BASED_GROUPING, settings.FILE_BASED_GROUPED, settings.OUTPUT_FILE_UNTOUCHED = True, False, False
    settings.OUTPUT_FILE_MARKER = settings.LAST_OUTPUT_FILE_CONTENT = settings.LAST_OUTPUT_FILE_VALIDATOR = settings.LAST_OUTPUT_FILE_CMD = None
    settings.MAX_OUTPUT_FILE_READS, settings.OUTPUT_FILE_READ_DELAY = 1, 0
    settings.RESULTS_BASED_EXACT_OUTPUT, settings.RESULTS_BASED_NOGLOB = False, True
    menu.options.eval_sink = None
    menu.options.privileges = False
    self.said = []
    self._patch(settings, "print_data_to_stdout", lambda *a, **k: self.said.append(settings.strip_ansi_codes(str(a[0]))))

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    vars(menu.options).clear()
    vars(menu.options).update(self._options)

  def _patch(self, owner, name, value):
    patch = mock.patch.object(owner, name, value)
    patch.start()
    self.addCleanup(patch.stop)

  def _run(self, shell, script):
    return subprocess.run([shell, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=20).stdout.decode()

"""
Which commands are several, and what is written behind them.
"""
class ACommandOfSeveralPartsIsRedirectedWhole(_State):
  def test_what_is_several(self):
    for cmd in SEVERAL:
      self.assertTrue(checks.has_several_parts(cmd), cmd)
    for cmd in SINGLE + LEFT_ALONE:
      self.assertFalse(checks.has_several_parts(cmd), cmd)

  def test_the_examples_in_the_documentation(self):
    for function in (checks.has_several_parts, checks.passwd_entries):
      runner = doctest.DocTestRunner(verbose=False)
      for test in doctest.DocTestFinder().find(function, function.__name__, globs=vars(checks)):
        runner.run(test, out=lambda text: None)
      self.assertGreater(runner.tries, 0)
      self.assertEqual(0, runner.failures, function.__name__)

  def test_every_other_payload_is_as_it_was(self):
    for separator in SEPARATORS:
      for cmd in SINGLE + LEFT_ALONE:
        self.assertIn(separator + cmd + WRITE + "/srv/o.txt", fb_payloads.cmd_execution(separator, cmd, "o.txt"))

  def test_several_are_put_in_brackets(self):
    for separator in SEPARATORS:
      for cmd in SEVERAL:
        self.assertIn(separator + "(" + cmd + ")" + WRITE + "/srv/o.txt", fb_payloads.cmd_execution(separator, cmd, "o.txt"))

  def test_a_windows_payload_is_as_it_was(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertIn("id & ver" + WRITE, fb_payloads.cmd_execution("&", "id & ver", "o.txt"))
    settings.EVAL_GRAMMAR = grammar("php")
    self.assertIn("id & ver" + WRITE, eval_file_based.cmd_execution(".", "id & ver", "o.txt"))

  def test_the_evaluated_ones_too(self):
    for language in supported():
      settings.EVAL_GRAMMAR = grammar(language)
      self.assertEqual(settings.EVAL_GRAMMAR.run("(id; pwd)" + WRITE + "/srv/o.txt"), eval_file_based.cmd_execution("", "id; pwd", "o.txt"), language)
      self.assertEqual(settings.EVAL_GRAMMAR.run("id" + WRITE + "/srv/o.txt"), eval_file_based.cmd_execution("", "id", "o.txt"), language)

  def _temporary(self, cmd):
    http = settings.HTTPMETHOD.GET
    return [eval_tempfile_based.cmd_execution("", cmd, 3, "/tmp/o.txt", 1, http), eval_tempfile_based.oracle_write("", cmd, "/tmp/o.txt")]

  def test_the_evaluated_ones_in_a_temporary_file_too(self):
    for language in supported():
      settings.EVAL_GRAMMAR = grammar(language)
      for cmd, written in [(cmd, "(" + cmd + ")") for cmd in SEVERAL] + [(cmd, cmd) for cmd in SINGLE + LEFT_ALONE]:
        for payload in self._temporary(cmd):
          self.assertIn(settings.EVAL_GRAMMAR.run(written + WRITE + "/tmp/o.txt"), payload, (language, cmd))
    settings.TARGET_OS = settings.OS.WINDOWS
    settings.EVAL_GRAMMAR = grammar("php")
    for payload in self._temporary("id & ver"):
      self.assertIn(settings.EVAL_GRAMMAR.run("id & ver" + WRITE + "/tmp/o.txt"), payload)

  def test_each_part_is_in_the_file(self):
    folder = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, folder)
    settings.WEB_ROOT = folder + "/"
    expected = {"echo a; echo b": "a\nb\n", "echo a; false": "a\n", "echo a && echo b": "a\nb\n", "false || echo b": "b\n", "echo a;": "a\n",
                "(echo a; echo b)": "a\nb\n", "echo 'a;b'": "a;b\n", "echo a | cat; echo b": "a\nb\n", "for i in 1 2; do echo $i; done": "1\n2\n"}
    for shell in SHELLS:
      for separator in SEPARATORS:
        for cmd, output in expected.items():
          left = "false" if separator == "||" else "true"
          self._run(shell, left + fb_payloads.cmd_execution(separator, cmd, "o.txt") + ("" if separator != "&" else "wait"))
          with open(folder + "/o.txt") as written:
            self.assertEqual(output, written.read(), (shell, separator, cmd))

"""
A command that starts with a bracket is not taken for arithmetic.
"""
class ACommandStartingWithABracketIsRun(_State):
  CMD = "(echo a; echo b)"

  def _payloads(self, cmd):
    http = settings.HTTPMETHOD.GET
    built = [rb_payloads.cmd_execution(";", "TAGTAG", cmd), rb_payloads.cmd_execution_alter_interpreter(";", "TAGTAG", cmd),
             fb_payloads.cmd_execution_alter_interpreter(";", cmd, "o.txt"), bb_payloads.get_length(";", cmd, 3), bb_payloads.get_char(";", cmd, 1, 97),
             tb_payloads.cmd_execution(";", cmd, 3, 1, http), tfb_payloads.cmd_execution(";", cmd, 3, "/tmp/o.txt", 1, http),
             tfb_payloads.cmd_execution("&", cmd, 3, "/tmp/o.txt", 1, http)]
    settings.RESULTS_BASED_EXACT_OUTPUT = True
    built.append(rb_payloads.cmd_execution(";", "TAGTAG", cmd))
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    return built

  def test_the_two_brackets_are_kept_apart(self):
    for payload in self._payloads(self.CMD):
      self.assertIn("$( " + self.CMD, payload)
      self.assertNotIn("$(" + self.CMD, payload)

  def test_nothing_is_added_for_any_other(self):
    for payload in self._payloads("id"):
      self.assertIn("$(id", payload)

  def test_backticks_need_nothing(self):
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = "`"
    self.assertEqual("`", checks.substitution_opening(self.CMD))

  def test_the_shells_print_its_output(self):
    for shell in SHELLS:
      for separator in (";", "&", "&&", "|", "\n"):
        printed = self._run(shell, "true" + rb_payloads.cmd_execution(separator, "TAGTAG", self.CMD))
        self.assertIn("a b", " ".join(printed.replace("TAGTAG", " ").split()), (shell, separator))

"""
The output file holds something commix wrote itself before a command, where the target says nothing about it.
"""
class AnOldOutputIsNotReadAsTheNextOne(_State):
  def setUp(self):
    super(AnOldOutputIsNotReadAsTheNextOne, self).setUp()
    self.file, self.sent, self.headers, self.refused = "", [], {}, lambda payload: False
    self.commands = {"id": "uid", "echo A": "A", "true": ""}
    self._patch(requests, "perform_injection", self._perform)
    self._patch(injector, "fetch_output_response", lambda *a, **k: served(self.file, self.headers))
    self._patch(session_handler, "mark_file_written", lambda *a, **k: None)

  # A target that runs what it knows, and whose shell refuses the rest as a whole.
  def _perform(self, prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
    self.sent.append(payload)
    marker = re.match(r";printf ([A-Z]{6}) >", payload) or re.search(r"write\('([A-Z]{6})'\)", payload)
    if marker:
      self.file = marker.group(1)
    elif not self.refused(payload):
      for cmd, output in self.commands.items():
        if payload.startswith((";" + cmd + WRITE, ";(" + cmd + ")" + WRITE)):
          self.file = output
    return "page", vuln_parameter, payload, prefix, suffix

  def _detected(self, content="DETECT"):
    self.file = content
    injector.remember_output_file(served(content, self.headers))

  def _ask(self, cmd, interpreter=False):
    execute = execution.make_simple_execute_cmd(fb_injector, ";", 0, "TAGTAG", "", "", " ", 0, "GET", "http://t/", "p", interpreter, "log", 0, FILE_BASED, "o.txt")
    return execute(cmd)

  def test_what_detection_left_is_no_output(self):
    self._detected()
    self.assertEqual("", self._ask("print(1)"))
    self.assertEqual(1, len(self.sent))

  def test_the_output_of_the_command_before_is_no_output(self):
    self._detected()
    self.assertEqual("uid", self._ask("id"))
    self.assertEqual("", self._ask("print(1)"))
    self.assertEqual("", self._ask("echo $("))
    self.assertEqual("A", self._ask("echo A"))
    self.assertEqual("A", self._ask("echo A"))

  def test_the_marker_is_written_once_for_each_command_that_replaced_it(self):
    self._detected()
    for cmd in ("id", "print(1)", "echo $(", "echo A"):
      self._ask(cmd)
    self.assertEqual(5, len(self.sent))
    self.assertTrue(self.sent[1].startswith(";printf "))

  def test_nothing_is_added_where_the_target_says_when_it_changed(self):
    self.headers = {"ETag": '"1-a"'}
    self._detected()
    self._ask("id")
    self.headers = {"ETag": '"2-a"'}
    self._ask("echo A")
    self.assertEqual([";id", ";echo A"], [payload.split(WRITE)[0] for payload in self.sent])

  def test_nothing_is_written_ahead_of_the_deletion(self):
    self._detected()
    self._ask("id")
    injector.results_based_injection(";", "TAGTAG", "rm /srv/o.txt", "", "", " ", "GET", "http://t/", "p", "o.txt", False, "log", FILE_BASED)
    self.assertEqual(2, len(self.sent))

  def test_the_interpreter_writes_its_own(self):
    self._detected()
    self._ask("id")
    settings.OUTPUT_FILE_MARKER = None
    injector.mark_output_file(";", "", "", " ", "GET", "http://t/", "p", "o.txt", True)
    self.assertIn(settings.LINUX_PYTHON_INTERPRETER, self.sent[-1])

  def test_a_filter_on_the_brackets_still_gives_the_last_part(self):
    self._detected()
    self.refused, self.commands["true; id"] = lambda payload: payload.startswith(";("), "uid"
    self.assertEqual("uid", self._ask("true; id"))
    self.assertTrue(any("only the last part" in line for line in self.said))
    self.assertFalse(settings.FILE_BASED_GROUPING)
    # Known for the rest of the target, and asked again at the next one.
    del self.sent[:], self.said[:]
    self.assertEqual("uid", self._ask("true; id"))
    self.assertFalse(any(payload.startswith(";(") for payload in self.sent) or self.said)
    self._detected()
    self.assertTrue(settings.FILE_BASED_GROUPING)

  def test_a_command_the_shell_refuses_does_not_turn_the_brackets_off(self):
    self._detected()
    self.assertEqual("", self._ask("id; print(1)"))
    self.assertTrue(settings.FILE_BASED_GROUPING)
    self.assertEqual([], self.said)

  def test_a_command_without_output_is_run_once(self):
    self._detected()
    self.commands["true; true"] = ""
    self.assertEqual("", self._ask("true; true"))
    self.assertEqual(1, len(self.sent))

"""
A file whose text starts with a dash is written as it is.
"""
class ATextStartingWithADashIsWritten(_State):
  def test_the_file_is_the_same(self):
    folder = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, folder)
    for text in ("-n -e start\n", "-", "--\n", "-v x", "- item\n- item\n", "a-b\n", "%s -n\n", "\\055\n"):
      for shell in SHELLS:
        self._run(shell, checks.write_content(checks.escape_file_content(text), folder + "/o"))
        with open(folder + "/o") as written:
          self.assertEqual(text, written.read(), shell)

  def test_any_other_text_is_escaped_as_it_was(self):
    self.assertEqual("a-b\\n", checks.escape_file_content("a-b\n"))

"""
The accounts of a password file, whatever their home directory is.
"""
class EveryAccountIsListed(_State):
  PASSWD = "root:x:0:0:root:/root:/bin/sh\nsvc:x:998:998:::/bin/false\nbob:x:1001:1001:Bob:/home/bob smith:/bin/sh\n"

  def setUp(self):
    super(EveryAccountIsListed, self).setUp()
    self.report = []
    self._patch(logs, "add_line", lambda *a, **k: None)
    self._patch(logs, "report_add_enumeration", lambda kind, entry: self.report.append((kind, entry)))

  def _show(self, text):
    checks.print_users(text, "log", False, ";", "TAG", "", "", "", " ", "GET", "http://t/", "p", False)
    return "\n".join(self.said)

  def _fetched(self):
    folder = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, folder)
    with open(folder + "/passwd", "w") as passwd:
      passwd.write(self.PASSWD)
    return self._run("/bin/sh", settings.SYS_USERS.replace(settings.PASSWD_FILE, folder + "/passwd"))

  def test_all_of_them_on_lines_or_folded(self):
    for text in (self._fetched(), " ".join(self._fetched().split("\n"))):
      del self.said[:], self.report[:]
      shown = self._show(text)
      self.assertIn("Operating system users [3]:", shown)
      self.assertEqual([("users", "root"), ("users", "svc"), ("users", "bob")], self.report)

  def test_their_privileges_too(self):
    menu.options.privileges = True
    self.assertIn("/home/bob smith", self._show(self._fetched()))
    homes = [(entry["name"], entry["uid"], entry["home_directory"], entry["privileged"]) for kind, entry in self.report if kind == "privileges"]
    self.assertEqual([("root", "0", "/root", True), ("svc", "998", "", False), ("bob", "1001", "/home/bob smith", False)], homes)

  def test_one_account_is_named_as_one(self):
    self.assertIn("Operating system user [1]:", self._show("root:0:/root"))

  def test_a_line_that_is_no_account_is_left_out(self):
    self.assertEqual([("root", "0", "/root"), ("a", "1", "/a")], checks.passwd_entries("##::\nroot:0:/root\n+::\na:1:/a"))

  def test_anything_else_is_shown_as_it_is(self):
    shown = self._show("something else")
    self.assertIn("not in the appropriate format", shown)
    self.assertIn("something else", shown)
    self.assertEqual([], self.report)

"""
A check that was not answered says so.
"""
class AnUnansweredPrivilegeCheckSaysSo(_State):
  def setUp(self):
    super(AnUnansweredPrivilegeCheckSaysSo, self).setUp()
    self.report = []
    self._patch(logs, "add_line", lambda *a, **k: self.report.append(a))
    self._patch(logs, "report_set_info", lambda *a: self.report.append(a))

  def test_no_answer(self):
    for target in (settings.OS.UNIX, settings.OS.WINDOWS):
      for answer in ("", None):
        settings.TARGET_OS = target
        del self.said[:]
        checks.print_current_user_privs(answer, "log", False)
        self.assertIn("Failed to fetch the current user's privileges.", "".join(self.said))
    self.assertEqual([], self.report)

  def test_an_answer(self):
    for answer, privileged in (("0", True), ("33", False)):
      del self.report[:]
      checks.print_current_user_privs(answer, "log", False)
      self.assertIn(("current_user_elevated_privileges", privileged), self.report)

if __name__ == "__main__":
  unittest.main()

# eof
