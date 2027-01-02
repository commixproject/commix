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

Injection points a run has to find: values only a substitution runs in, a command whose own error
reads like a language's, an output file named for the right folder, a page in lower case, code whose
error is another language's as well, and a page that wants the value to end in a letter or digit.
"""

import os
import re
import sys
import shlex
import shutil
import tempfile
import importlib
import platform
import threading
import subprocess
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qsl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.argv = ["commix.py"]

from tests._testutils import kept_state
from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.controller import checks
from src.core.controller import controller
from src.core.controller import handler
from src.core.controller import injector
from src.core.requests import parameters

FILE_BASED = settings.INJECTION_TECHNIQUE.FILE_BASED
TEMP_FILE_BASED = settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED
TIME_BASED = settings.INJECTION_TECHNIQUE.TIME_BASED
WRAPPER = settings.WRAPPERS[0]


"""
A page that runs 'command(value)' in a shell and answers with 'shown(output)'. What it writes to
its web root is served back.
"""
class Page(object):
  def __init__(self, command, shown=lambda output: ""):
    self.values = []
    self.root, self.cwd = os.path.realpath(tempfile.mkdtemp()), tempfile.mkdtemp()
    page = self

    class Handler(BaseHTTPRequestHandler):
      protocol_version = "HTTP/1.1"

      def log_message(self, *args):
        pass

      def do_GET(self):
        target, code = urlsplit(self.path), 200
        served = os.path.join(page.root, os.path.basename(target.path))
        if target.path == "/":
          value = dict(parse_qsl(target.query, keep_blank_values=True)).get("x", "1")
          page.values.append(value)
          line, output = command(value), ""
          if line is not None:
            try:
              output = subprocess.run(["/bin/sh", "-c", line], cwd=page.cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=30).stdout.decode("utf-8", "replace")
            except subprocess.TimeoutExpired:
              pass
          body = ("<html><p>A page of its own.</p>" + shown(output) + "</html>").encode("utf-8")
        elif os.path.isfile(served):
          with open(served, "rb") as handle:
            body = handle.read()
        else:
          code, body = 404, b"not found"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.server.daemon_threads = True
    threading.Thread(target=self.server.serve_forever, daemon=True).start()
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/?x=1"

  def close(self):
    self.server.shutdown()
    self.server.server_close()
    shutil.rmtree(self.root, ignore_errors=True)
    shutil.rmtree(self.cwd, ignore_errors=True)


@unittest.skipIf(os.name == "nt", "the pages run a POSIX shell")
class _Run(unittest.TestCase):
  def page(self, command, shown=lambda output: ""):
    page = Page(command, shown)
    self.addCleanup(page.close)
    return page

  def commix(self, pages, *options):
    output_dir = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, output_dir, True)
    target = ["-u", pages.url] if isinstance(pages, Page) else ["-m", os.path.join(output_dir, "targets.txt")]
    if target[0] == "-m":
      with open(target[1], "w") as handle:
        handle.write("".join(page.url + "\n" for page in pages))
    environment = dict((name, value) for name, value in os.environ.items() if "proxy" not in name.lower())
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    command = [sys.executable, os.path.join(ROOT, "commix.py")] + target + ["--batch", "--offline", "--output-dir=" + output_dir]
    answer = subprocess.run(command + list(options), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", answer.stdout.decode("utf-8", "replace"))


# Silenced, so that only the file it writes can show that a payload ran.
NO_DELAY = "sleep(){ :; }; "


class AValueOnlyASubstitutionRunsInIsFound(_Run):
  def test_through_a_file_within_double_quotes_that_cannot_be_closed(self):
    page = self.page(lambda value: NO_DELAY + "echo \"" + value.replace("\"", "") + "\"")
    self.assertIn("Execution output: '7'", self.commix(page, "--technique=f", "--web-root=" + page.root, "--os-cmd=echo 7"))

  def test_through_a_file_within_a_heredoc(self):
    page = self.page(lambda value: NO_DELAY + "cat <<EOF\nhello " + value + "\nEOF\n")
    self.assertIn("Execution output: '7'", self.commix(page, "--technique=f", "--web-root=" + page.root, "--os-cmd=echo 7"))

  @unittest.skipUnless(os.environ.get("COMMIX_SLOW_TESTS"), "set COMMIX_SLOW_TESTS=1 to run this one")
  def test_through_a_delay(self):
    page = self.page(lambda value: "echo \"" + value.replace("\"", "") + "\"")
    self.assertIn("Execution output: '7'", self.commix(page, "--technique=t", "--time-sec=1", "--os-cmd=echo 7"))


class TheSubstitutionBoundary(unittest.TestCase):
  def setUp(self):
    self.addCleanup(kept_state())
    settings.TARGET_OS, settings.CHECKING_PARAMETER, settings.CONFIRMED_BOUNDARY = settings.OS.UNIX, "x", {}
    menu.options.eval_sink = menu.options.prefix = menu.options.suffix = None

  def _boundaries(self, whitespaces=(" ",)):
    return list(handler._boundary_combinations(list(whitespaces), settings.PREFIXES_LVL1, settings.SUFFIXES_LVL1, settings.SEPARATORS_LVL1,
                                               wrappers=checks.substitution_boundaries()))

  def test_comes_behind_every_other_one(self):
    plain = list(handler._boundary_combinations([" ", "\t"], settings.PREFIXES_LVL1, settings.SUFFIXES_LVL1, settings.SEPARATORS_LVL1))
    boundaries = self._boundaries((" ", "\t"))
    self.assertEqual(plain, boundaries[:len(plain)])
    self.assertEqual([(blank,) + WRAPPER + (separator,) for blank in (" ", "\t") for separator in (";", "\n")], boundaries[len(plain):])

  def test_is_written_on_one_line_in_a_header(self):
    settings.USER_AGENT_INJECTION = True
    self.assertEqual([";"], [separator for _, prefix, suffix, separator in self._boundaries() if (prefix, suffix) == WRAPPER])

  def test_is_not_for_every_target(self):
    self.assertEqual(settings.WRAPPERS, checks.substitution_boundaries())
    for scope, name, value in ((settings, "TARGET_OS", settings.OS.WINDOWS), (menu.options, "eval_sink", "php"), (menu.options, "prefix", "'"), (menu.options, "suffix", "#")):
      held = getattr(scope, name)
      setattr(scope, name, value)
      self.assertEqual((), checks.substitution_boundaries(), name)
      setattr(scope, name, held)

  def test_is_left_out_once_another_boundary_is_confirmed(self):
    settings.CONFIRMED_BOUNDARY = {"x": ("'", "'", ";", " ")}
    self.assertEqual((), checks.substitution_boundaries())
    settings.CONFIRMED_BOUNDARY = {"x": WRAPPER + (";", " ")}
    self.assertEqual(settings.WRAPPERS, checks.substitution_boundaries())


class ACommandsOwnErrorDoesNotHideIt(_Run):
  AWK = staticmethod(lambda value: "echo a | awk '{print \"" + value + "\"}'")
  PYTHON = staticmethod(lambda value: None if re.search(r"[ \t]", value) else sys.executable + " -c \"print(" + value + ")\"")

  def test_a_command_is_tested_as_one_where_the_language_was_a_guess(self):
    output = self.commix(self.page(self.AWK, lambda output: output), "--technique=r", "--os-cmd=echo 7")
    self.assertNotIn("identified evaluated language", output)
    self.assertIn("Execution output: '7'", output)

  def test_and_behind_a_filter(self):
    output = self.commix(self.page(self.PYTHON, lambda output: output), "--technique=r", "--os-cmd=echo 7")
    self.assertIn("identified evaluated language: 'Python'", output)
    self.assertEqual(1, output.count("testing for command injection as well"))
    self.assertIn("Execution output: '7'", output)

  @unittest.skipUnless(shutil.which("perl"), "needs perl")
  def test_and_without_the_scripts_the_code_was_tried_with(self):
    command = lambda value: None if re.search(r"\t|IFS", value) else "perl -e 'print 1+" + value + "'"
    output = self.commix(self.page(command, lambda output: output), "--technique=r", "--os-cmd=echo 7")
    self.assertIn("identified Perl version", output)
    self.assertIn("Execution output: '7'", output)

  def test_the_language_the_user_named_is_kept(self):
    for name, command in (("perl", self.AWK), ("python", self.PYTHON)):
      with self.subTest(language=name):
        output = self.commix(self.page(command, lambda output: output), "--technique=r", "--eval=" + name, "--answers=instead=N")
        self.assertNotIn("testing for command injection as well", output)


"""
A page whose value is a string of a Python program, evaluated by a real one.
"""
def evaluated(before, after, on_error):
  program = "import sys\ntry:\n  print(eval(sys.argv[1]))\nexcept BaseException as error:\n  print(" + on_error + ")"
  return lambda value: " ".join(shlex.quote(word) for word in (sys.executable, "-W", "ignore", "-c", program, before + value + after))


class ALanguageIsKnownByItsOwnError(_Run):
  def _named(self, error):
    found = []
    for name in settings.SUPPORTED_EVAL_LANGUAGES:
      warnings = importlib.import_module("src.core.eval.grammars." + name).WARNINGS
      found.append((len([warning for warning in warnings if warning in error]), name))
    most = max(found)[0]
    return [name for score, name in found if score == most] if most else []

  def test_by_the_words_no_other_language_uses(self):
    for name, error in (("php", "Parse error: syntax error, unexpected '\"' in /x.php(3) : eval()'d code on line 1"),
                        ("perl", "syntax error at (eval 1) line 1, near \"1'\""),
                        ("ruby", "(eval):1: syntax error, unexpected end-of-input"),
                        ("ruby", "(eval at /x.rb:3):1: syntax error, unexpected end-of-input"),
                        ("python", "unterminated string literal (detected at line 1) (<string>, line 1)"),
                        ("python", "invalid syntax (<string>, line 1)")):
      with self.subTest(error=error):
        self.assertEqual([name], self._named(error))

  def test_and_not_by_what_other_programs_say_too(self):
    for error in ("ERROR:  syntax error at or near \"'\"", "awk: syntax error at source line 1", "near \"'\": syntax error",
                  "jq: error: syntax error, unexpected INVALID_CHARACTER"):
      with self.subTest(error=error):
        self.assertEqual([], self._named(error))

  def test_and_its_injection_is_found(self):
    output = self.commix(self.page(evaluated("", "", "error"), lambda output: output), "--technique=r", "--os-cmd=echo 7")
    self.assertIn("identified evaluated language: 'Python'", output)
    self.assertIn("Execution output: '7'", output)

  def test_and_its_version_is_shown_without_the_value(self):
    output = self.commix(self.page(evaluated("'", "'", "error"), lambda output: output), "--technique=r", "--os-cmd=echo 7")
    self.assertIn("identified Python version: '" + platform.python_version(), output)


class AnAnswerIsKeptForTheTargetsThatFollow(_Run):
  def test_to_test_for_code_injection(self):
    code = evaluated("'", "'", "error")
    output = self.commix([self.page(code, lambda output: output) for _ in range(3)], "--technique=r", "--os-cmd=echo 7")
    self.assertEqual(3, output.count("Execution output: '7'"), output)
    self.assertEqual(1, output.count("Do you want to test it for code injection"))

  def test_and_not_to(self):
    code = evaluated("'", "'", "error")
    output = self.commix([self.page(code, lambda output: output) for _ in range(2)], "--technique=r", "--os-cmd=echo 7", "--answers=test it for code injection=N")
    self.assertNotIn("Execution output", output)
    self.assertEqual(1, output.count("Do you want to test it for code injection"))

  def test_and_a_command_is_still_tested_as_one(self):
    pages = [self.page(evaluated("'", "'", "error"), lambda output: output), self.page(lambda value: "echo " + value, lambda output: output)]
    output = self.commix(pages, "--technique=r", "--os-cmd=echo 7")
    self.assertEqual(2, output.count("Execution output: '7'"), output)
    self.assertIn("results-based classic command injection technique", output)

  def test_to_test_for_command_injection_instead(self):
    shell = lambda value: "echo " + value
    output = self.commix([self.page(shell, lambda output: output) for _ in range(2)], "--technique=r", "--os-cmd=echo 7", "--eval=python", "--answers=instead=Y")
    self.assertEqual(2, output.count("Execution output: '7'"), output)
    self.assertEqual(1, output.count("Do you want to test for that instead"))


class AValueThatEndsInALetterOrDigit(_Run):
  def test_has_its_output_read(self):
    page = self.page(lambda value: "echo " + value if re.search(r"[A-Za-z0-9]$", value) else None, lambda output: output)
    self.assertIn("Execution output: 'a b'", self.commix(page, "--technique=r", "--os-cmd=echo a b"))


class TheOutputFileIsDeletedOnWindows(unittest.TestCase):
  def setUp(self):
    self.addCleanup(kept_state())
    settings.TARGET_OS, settings.WEB_ROOT = settings.OS.WINDOWS, "C:\\www\\"

  def _payloads(self, command):
    from src.core.eval.payloads import file_based
    from src.core.techniques.file_based import fb_payloads
    settings.set_eval_grammar("php")
    return [builder.cmd_execution("&", command, "ABCDEF.txt") for builder in (fb_payloads, file_based)]

  def test_by_a_command_that_does_not_write_to_it(self):
    for payload in self._payloads(settings.WIN_DEL + "C:\\www\\ABCDEF.txt"):
      self.assertIn("Remove-Item", payload)
      self.assertNotIn(settings.FILE_WRITE_OPERATOR, payload)

  def test_while_any_other_command_does(self):
    for command in ("dir", settings.WIN_DEL + "C:\\www\\other.txt"):
      for payload in self._payloads(command):
        self.assertRegex(payload, r">\s*\S*ABCDEF\.txt")


class ANumberIsNotReadAsADecimal(unittest.TestCase):
  def setUp(self):
    self.addCleanup(kept_state())
    settings.EVAL_BASED_STATE, settings.TESTABLE_VALUE, settings.REPLACE_VALUE = True, "1", False

  def test_where_a_dot_follows_it(self):
    self.assertTrue(parameters.prefixes(".print(1)", "")[0].startswith("1 ."))

  def test_and_nothing_is_added_elsewhere(self):
    self.assertTrue(parameters.prefixes("print(1)", "")[0].startswith("1print"))
    self.assertTrue(parameters.prefixes("print(1)", "'.")[0].startswith("1'."))
    settings.TESTABLE_VALUE = "abc"
    self.assertTrue(parameters.prefixes(".print(1)", "")[0].startswith("abc."))
    settings.EVAL_BASED_STATE, settings.TESTABLE_VALUE = False, "1"
    self.assertTrue(parameters.prefixes(".x", "")[0].startswith("1."))


class APrintOfPhpKeepsToItself(unittest.TestCase):
  def test_where_it_is_a_part_of_an_expression(self):
    from src.core.eval.grammars import php
    self.assertRegex(php.print_statement("", ["id"]), r"^\(print\(.*\)\)$")
    self.assertRegex(php.print_statement(";", ["id"]), r"^print\(.*\);$")


class TheOutputFileIsWrittenWhereItShouldBe(_Run):
  def test_the_web_root_is_kept_after_the_temporary_directory_is_tried(self):
    page = self.page(lambda value: None if re.search(r"[ $]", value) else NO_DELAY + "echo \"" + value + "\"")
    self.assertIn("Execution output: '7'", self.commix(page, "--technique=f", "--web-root=" + page.root, "--os-cmd=echo 7"))

  def test_every_payload_names_a_folder(self):
    page = self.page(lambda value: None)
    self.commix(page, "--technique=f", "--web-root=" + page.root)
    self.assertTrue([value for value in page.values if ">" + page.root + "/" in value])
    self.assertEqual([], [value for value in page.values if re.search(r">\s*[A-Z]{6}\.txt", value)])

  def test_a_windows_path_holds_no_folder_of_another_system(self):
    page = self.page(lambda value: None)
    self.commix(page, "--technique=f", "--web-root=C:\\inetpub\\wwwroot", "--tamper=space2htab")
    written = [path for value in page.values for path in re.findall(r"Set-Content\s+(\S+)", value)]
    self.assertTrue(any(path.startswith("%temp%\\") for path in written) and any(path.startswith("C:\\inetpub\\wwwroot\\") for path in written))
    self.assertEqual([], [path for path in written if "/" in path])


class TheFolderOfTheOutputFile(unittest.TestCase):
  def setUp(self):
    self.addCleanup(kept_state())
    settings.TARGET_OS, settings.CUSTOM_FILENAME, settings.FILENAME_DIR = settings.OS.UNIX, "", ""

  def _name(self, technique, folder):
    return injector.select_output_filename(technique, folder, "ABCDEF", prompt=False)

  def test_follows_the_technique_and_the_system(self):
    name = "ABCDEF" + settings.OUTPUT_FILE_EXT
    self.assertEqual(name, self._name(FILE_BASED, "/tmp/"))
    self.assertEqual("/tmp/" + name, self._name(TEMP_FILE_BASED, "/tmp/"))
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertEqual("%temp%\\" + name, self._name(TEMP_FILE_BASED, "%temp%\\"))
    self.assertEqual(name, self._name(FILE_BASED, "%temp%\\"))

  def test_one_the_user_typed_is_kept(self):
    settings.CUSTOM_FILENAME = "out/a.txt"
    self.assertEqual("out/a.txt", self._name(FILE_BASED, "/tmp/"))
    self.assertEqual("/tmp/out/a.txt", self._name(TEMP_FILE_BASED, "/tmp/"))
    self.assertEqual("out/a.txt", self._name(FILE_BASED, "/tmp/"))


class ABlankIsSweptOnce(unittest.TestCase):
  def setUp(self):
    self.addCleanup(kept_state())
    settings.CHECKING_PARAMETER, settings.MULTI_ENCODED_PAYLOAD, settings.SWEPT_WHITESPACES = "x", [], set()

  def _left(self, whitespaces, technique=TIME_BASED):
    settings.WHITESPACES = whitespaces
    return checks.whitespaces_left(technique)

  def test_with_everything_else_the_same(self):
    self.assertEqual(["${IFS}"], self._left(["${IFS}"]))
    settings.MULTI_ENCODED_PAYLOAD = ["space2ifs", "space2htab"]
    self.assertEqual(["\t"], self._left(["${IFS}", "\t"]))
    self.assertEqual(["${IFS}", "\t"], self._left(["${IFS}", "\t"]))

  def test_and_again_where_anything_else_changed(self):
    for name, value in (("REPLACE_VALUE", True), ("PRINT_WITH_ECHO", True), ("CMD_SUB_PREFIX", "`"), ("TARGET_OS", settings.OS.WINDOWS), ("WEB_ROOT", "/srv/"),
                        ("TESTABLE_VALUE", "abc"), ("INJECTION_PLACE", "Cookie"), ("CHECKING_PARAMETER", "y"), ("SEPARATORS", ["|"]), ("MULTI_ENCODED_PAYLOAD", ["dashlesstest"])):
      settings.SWEPT_WHITESPACES = set()
      self._left(["${IFS}"])
      held = getattr(settings, name)
      self.assertNotEqual(held, value, name)
      setattr(settings, name, value)
      self.assertEqual(["${IFS}", "\t"], self._left(["${IFS}", "\t"]), name)
      setattr(settings, name, held)
    settings.SWEPT_WHITESPACES = set()
    self._left(["${IFS}"])
    self.assertEqual(["${IFS}", "\t"], self._left(["${IFS}", "\t"], FILE_BASED))

  def test_and_again_for_the_next_parameter(self):
    self._left(["${IFS}"])
    controller.reset_parameter_state()
    self.assertEqual(set(), settings.SWEPT_WHITESPACES)


class APageInLowerCaseIsRead(_Run):
  def test_the_marker_is_recognised(self):
    page = self.page(lambda value: "echo " + value, lambda output: output.lower())
    self.assertIn("Execution output: 'a7'", self.commix(page, "--technique=r", "--os-cmd=echo A7"))


if __name__ == "__main__":
  unittest.main()
