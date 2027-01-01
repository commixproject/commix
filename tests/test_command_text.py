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
import importlib
import os
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import unquote

from tests.test_command_parts import SHELLS, _State
from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.controller import checks
from src.core.controller import handler
from src.core import eval as grammars
from src.core.techniques.boolean_based import bb_payloads
from src.core.techniques.file_based import fb_payloads
from src.core.techniques.oob import oob_payloads
from src.core.techniques.results_based import rb_payloads
from src.core.techniques.tempfile_based import tfb_payloads
from src.core.techniques.time_based import tb_payloads
from src.utils import common

class _Shell(_State):
  # What the interactive shell runs for one typed line.
  def _typed(self, line):
    ran, typed = [], iter([line, "quit"])
    self._patch(common, "safe_input", lambda prompt: next(typed))
    self._patch(checks, "alert", lambda: None)
    self._patch(checks, "tab_autocompleter", lambda: None)
    self._patch(settings, "DETECTION_PHASE", False)
    self._patch(settings, "EXPLOITATION_PHASE", True)
    self._patch(settings, "command_execution_output", lambda shell: None)
    with self.assertRaises(SystemExit):
      handler.pseudo_terminal_shell_generic("http://t/", "log", "", False, lambda cmd: ran.append(cmd) or "out", cleanup=lambda: sys.exit(0), force_enter=True)
    return ran

# Commands a shell reads a second time between backticks, with what each of them prints.
READ_TWICE = (("echo `echo in`", "in"), ("printf '%s' 'a\\\\b'", "a\\\\b"), ("printf '%s' \\$HOME", "$HOME"), ("printf '%s' 'a`b`c'", "a`b`c"),
              ("printf '%s' a/b | sed 's/\\//\\\\/g'", "a\\b"), ("printf '%s' \"\\`x\\` \\\"q\\\" \\\\\"", "`x` \"q\" \\"), ("printf 'a\\nb'", "a\nb"),
              ("echo $(echo `echo in`)", "in"), ("(echo a; echo b)", "a\nb"))
CHAINED = (";", "&&", "\n")

"""
A command between backticks is the one that was given.
"""
class ACommandBetweenBackticksIsTheOneGiven(_State):
  def setUp(self):
    super(ACommandBetweenBackticksIsTheOneGiven, self).setUp()
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION

  # Loaded ahead of the table it registers itself in being replaced, or the others would find it unregistered.
  def _loaded(self, name):
    script = importlib.import_module(checks.tamper_module_path(name))
    self._patch(settings, "TAMPER_SCRIPTS", dict((other, other == name) for other in settings.TAMPER_SCRIPTS))
    return script

  def test_it_prints_the_same_on_every_shell(self):
    for shell in SHELLS:
      for cmd, output in READ_TWICE:
        word = checks.substituted_cmd(cmd) + settings.CMD_SUB_SUFFIX
        self.assertEqual("[" + output + "]", self._run(shell, "x=" + word + ";printf '[%s]' \"$x\""), (shell, cmd))
        # Inside double quotes as well, 'ksh' alone reads an escaped quote another way.
        if shell != "/bin/ksh" or "\\\"" not in cmd:
          self.assertEqual("[" + output + "]", self._run(shell, "printf '[%s]' \"" + word + "\""), (shell, cmd))

  def test_the_yes_and_no_questions_measure_and_read_it(self):
    for separator in CHAINED:
      for cmd, output in READ_TWICE:
        for asked, answer in ((len(output), "yes"), (len(output) + 1, "no")):
          said = self._run("/bin/sh", "(echo x" + bb_payloads.get_length(separator, cmd, asked) + ") >/dev/null && echo yes || echo no")
          self.assertEqual(answer, said.strip(), (separator, cmd, asked))
        for asked, answer in ((ord(output[-1]), "yes"), (ord(output[-1]) + 1, "no")):
          said = self._run("/bin/sh", "(echo x" + bb_payloads.get_char(separator, cmd, len(output), asked, "-eq") + ") >/dev/null && echo yes || echo no")
          self.assertEqual(answer, said.strip(), (separator, cmd, asked))

  def test_the_printed_output_is_it(self):
    for cmd, output in READ_TWICE:
      self.assertIn("TAG" + " ".join(output.split("\n")) + "TAG", self._run("/bin/sh", "echo x" + rb_payloads.cmd_execution(";", "TAG", cmd)).replace("TAGTAG", "TAG"), cmd)

  def test_every_payload_holds_it_so(self):
    cmd = "echo 'a\\b' `id`"
    written = "echo 'a\\\\b' \\`id\\`"
    built = [tb_payloads.cmd_execution(";", cmd, 5, 1, "GET"), tb_payloads.get_length(";", cmd, 5, 1, "GET"), tb_payloads.get_char(";", cmd, 1, 97, 1, "GET"),
             rb_payloads.cmd_execution_alter_interpreter(";", "TAG", cmd), fb_payloads.cmd_execution_alter_interpreter(";", cmd, "o.txt"),
             oob_payloads.exfil_command("openssl", "h.test", cmd, separator="|")]
    built += [tfb_payloads.cmd_execution(separator, cmd, 5, "/tmp/o.txt", 1, "GET") for separator in (";", "&", "&&")]
    for payload in built:
      self.assertIn(written, payload)
      self.assertNotIn(cmd, payload)

  def test_a_command_without_either_is_written_as_it_is(self):
    self.assertEqual("`id | wc -l", checks.substituted_cmd("id | wc -l"))

  def test_a_tamper_script_still_finds_it(self):
    settings.USER_APPLIED_CMD = cmd = "printf '%s' 'a\\\\b'"
    payload = "x=" + checks.substituted_cmd(cmd) + "`"
    self.assertTrue(checks.command_in(payload))
    self._loaded("cmd2var")
    self._patch(settings, "WHITESPACES", [" "])
    rewritten = checks.tamper_rewrite_user_command(payload, "cmd2var")
    self.assertNotIn("printf", rewritten)
    self.assertEqual("a\\\\b", self._run("/bin/bash", rewritten + ";printf '%s' \"$x\""))

  def test_a_tamper_script_that_replaces_it_does_too(self):
    settings.USER_APPLIED_CMD = cmd = "printf '%s' 'a\\\\b'"
    script = self._loaded("randomcase")
    self._patch(settings, "WHITESPACES", [" "])
    self._patch(settings, "EXPLOITATION_PHASE", True)
    self._patch(script, "_mixed_case", str.upper)
    rewritten = script.tamper("x=" + checks.substituted_cmd(cmd) + "`")
    self.assertNotIn("printf '", rewritten)
    self.assertEqual("a\\\\b", self._run("/bin/bash", rewritten + ";/usr/bin/printf '%s' \"$x\""))

  def test_one_outside_backticks_is_left_alone(self):
    settings.USER_APPLIED_CMD = cmd = "echo 'a\\b'"
    self.assertEqual(cmd, checks.applied_cmd(";" + cmd + ">/srv/o.txt"))

"""
The other substitution hands the command over as it is.
"""
class ACommandBetweenParenthesesIsLeftAlone(_State):
  def test_it_is_written_as_given(self):
    for cmd, output in READ_TWICE:
      self.assertEqual(checks.substitution_opening(cmd) + cmd, checks.substituted_cmd(cmd))
      self.assertEqual(output, self._run("/bin/sh", "printf '%s' \"" + checks.substituted_cmd(cmd) + ")\""))

"""
Text with an encoded byte in it is written as text, whether the target URL-decodes the value or not.
"""
class AnEncodedByteInAFileIsText(_State):
  TEXTS = ("a%20b", "x%2Fy z", "%41%42", "%%41 100%", "50% off", "%d items %s", "a%0Ab%zz", "<a href=\"/x%3Fy\">`id` $x</a>\n")

  def test_the_file_is_the_same(self):
    folder = tempfile.mkdtemp()
    self.addCleanup(shutil.rmtree, folder)
    menu.options.skip_urlencode = False
    for text in self.TEXTS:
      script = checks.write_content(checks.escape_file_content(text), folder + "/o")
      for shell in SHELLS:
        for sent in (script, unquote(checks.encode_payload(script))):
          self._run(shell, sent)
          with open(folder + "/o") as written:
            self.assertEqual(text, written.read(), (shell, sent))

  def test_any_other_text_is_escaped_as_it_was(self):
    self.assertEqual("50%% off", checks.escape_file_content("50% off"))

"""
A comment at the end of a command takes nothing of the payload with it.
"""
class ACommentIsNotSent(_Shell):
  DROPPED = (("echo a # b", "echo a"), ("echo a;#b", "echo a;"), ("echo 'a # b' # c 'd", "echo 'a # b'"), ("echo \"a # b\" #c", "echo \"a # b\""),
             ("(echo a) # b", "(echo a)"), ("echo a\\  # b", "echo a\\  "), ("echo $(echo a) # b)", "echo $(echo a)"))
  KEPT = ("echo a", "echo a#b", "echo 'a # b'", "echo \"a # b\"", "echo a\\ # b", "echo a \\# b", "# a", "echo $(echo a # b\n)", "echo \"$(echo \"a # b\")\"",
          "x='a b';echo ${x/ #/}", "echo $'a\\' # b'", "cat <<E\na # x\nE", "echo a # b\necho c", "echo `echo a # b`", "echo $#")

  def test_only_a_comment_is_dropped(self):
    for cmd, left in self.DROPPED:
      self.assertEqual(left, checks.uncommented_cmd(cmd))
    for cmd in self.KEPT:
      self.assertEqual(cmd, checks.uncommented_cmd(cmd))

  def test_the_shell_prints_the_same(self):
    for cmd in [cmd for cmd, _ in self.DROPPED] + list(self.KEPT):
      self.assertEqual(self._run("/bin/bash", cmd), self._run("/bin/bash", checks.uncommented_cmd(cmd)), cmd)

  def test_the_examples_in_the_documentation(self):
    runner = doctest.DocTestRunner(verbose=False)
    for test in doctest.DocTestFinder().find(checks.uncommented_cmd, "uncommented_cmd", globs=vars(checks)):
      runner.run(test, out=lambda text: None)
    self.assertEqual((0, 2), (runner.failures, runner.tries))

  def test_a_windows_command_is_left_alone(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertEqual("echo a # b", checks.uncommented_cmd("echo a # b"))

  def test_the_command_that_was_asked_for_runs_without_it(self):
    ran = []
    menu.options.os_cmd = "id # who"
    self._patch(checks, "print_single_os_cmd", lambda cmd, shell, filename: ran.append((cmd, shell)))
    checks.run_single_os_cmd(lambda cmd: ran.append(cmd) or "out", "log")
    self.assertEqual(["id", ("id # who", "out")], ran)

  def test_nor_does_one_typed_in_the_shell(self):
    self.assertEqual(["id"], self._typed("id # who"))

"""
A command typed in the shell is run as it was typed.
"""
class ATypedCommandKeepsItsBackslashes(_Shell):
  def test_none_is_taken_off(self):
    for cmd in ("echo \\$HOME", "echo \\\"q\\\"", "echo it\\'s", "echo \"\\$HOME \\`x\\` \\\"q\\\"\"", "awk 'BEGIN{print \"x\\\"y\"}'"):
      self.assertEqual([cmd], self._typed(cmd))

"""
Where a gap is written with a substitute, a space inside quotes is text and stays a space.
"""
class ASpaceInsideQuotesStaysOne(_State):
  COMMANDS = (("printf \"%s\" \"a b  c\"", "a b  c"), ("printf '%s' 'a b  c'", "a b  c"), ("printf \"%s\" \"a \\\"b  c\\\" d\"", "a \"b  c\" d"),
              ("printf '%s' \"it's  a\"", "it's  a"), ("printf '%s' a\\ \\ b", "a  b"), ("printf '%s' '\"' 'a  b' '\"'", "\"a  b\""),
              ("printf \"%s\" \"$(printf '%s' 'a  b')\"", "a  b"))
  LANGUAGES = ("php", "ruby", "python", "perl", "lua", "javascript")

  def _rewritten(self, payload, blank="\t"):
    self._patch(settings, "PAYLOAD_EDGES", ("", ""))
    return checks.tamper_outside_quoted_text(payload, lambda part: checks.tamper_blanks(part, blank))

  def _in(self, language, with_script=False):
    self._patch(settings, "EVAL_GRAMMAR", grammars.grammar(language))
    self._patch(menu.options, "eval_sink", language)
    self._patch(settings, "TAMPER_SCRIPTS", {"space2htab": with_script})
    return settings.EVAL_GRAMMAR

  def test_in_a_command_of_the_shell(self):
    self._patch(menu.options, "eval_sink", None)
    self._patch(settings, "EVAL_BASED_STATE", False)
    for blank in ("\t", "${IFS}"):
      for cmd, output in self.COMMANDS:
        written = self._rewritten(cmd, blank)
        self.assertNotIn("printf ", written.split("$(")[0])
        for shell in SHELLS:
          # zsh does not split what '${IFS}' leaves.
          if blank == "\t" or not shell.endswith("zsh"):
            self.assertEqual(output, self._run(shell, written), (shell, cmd, blank))

  def test_a_gap_inside_a_quoted_substitution_is_rewritten(self):
    self._patch(menu.options, "eval_sink", None)
    self._patch(settings, "EVAL_BASED_STATE", False)
    self.assertEqual("x=\"a b $(echo\tc\t'd e') `echo\tf`\"", self._rewritten("x=\"a b $(echo c 'd e') `echo f`\""))

  # How a language that has a spelling of its own for the space writes one inside a double-quoted string.
  ESCAPED = {"python": "\\x20", "perl": "\\x20", "lua": "\\032", "javascript": "\\x20"}

  def test_in_a_string_of_the_language(self):
    for language in self.LANGUAGES:
      grammar = self._in(language)
      for cmd, _ in self.COMMANDS:
        payload = grammar.run(cmd)
        self.assertEqual(payload, self._rewritten(payload).replace(self.ESCAPED.get(language, " "), " "), language)

  def test_a_string_read_with_its_escapes_carries_no_space(self):
    for language, escaped in self.ESCAPED.items():
      self._in(language)
      self.assertEqual("f(\"a" + escaped + "b\")\t.\t'c d'", self._rewritten("f(\"a b\") . 'c d'"), language)

  def test_the_language_reads_the_escape_back_as_the_space(self):
    for language, written in (("python", "import sys; sys.stdout.write(%s)"), ("perl", "print %s"), ("lua", "io.write(%s)"), ("node", "process.stdout.write(%s)")):
      program = shutil.which("python3" if language == "python" else language)
      if not program:
        continue
      self._in("javascript" if language == "node" else language)
      for text in ("a b  c", " a ", "1 23 4"):
        payload = self._rewritten("\"" + text + "\"")
        self.assertNotIn(" ", payload)
        ran = subprocess.run([program, "-c" if language == "python" else "-e", written % payload], stdout=subprocess.PIPE)
        self.assertEqual(text, ran.stdout.decode(), language)

  # Single quotes have no escape for the space here, so the string is joined out of the pieces around it.
  def test_a_string_of_powershell_is_joined(self):
    grammar = self._in("powershell")
    space = "'+[char]32+'"
    for given, written in (("f('a b')", "f(('a" + space + "b'))"), ("'it''s a' 'b'", "('it''s" + space + "a')\t'b'"), ("' '", "('" + space + "')"), ("\"a b\" 'c'", "\"a b\"\t'c'")):
      self.assertEqual(written, self._rewritten(given))
    for cmd, _ in self.COMMANDS:
      payload = self._rewritten(grammar.run(cmd))
      self.assertNotIn(" ", payload)
      self.assertEqual(grammar.run(cmd).count(" "), payload.count("[char]32") + payload.count("\t"), cmd)

  def test_powershell_reads_the_pieces_back_as_the_string(self):
    program = shutil.which("pwsh")
    if not program:
      self.skipTest("no PowerShell here")
    self._in("powershell")
    for text in ("a b  c", " a ", "it's a"):
      ran = subprocess.run([program, "-NoProfile", "-Command", "[Console]::Write(" + self._rewritten("'" + text.replace("'", "''") + "'") + ")"], stdout=subprocess.PIPE)
      self.assertEqual(text, ran.stdout.decode())

  def test_a_gap_of_the_language_is_still_rewritten(self):
    for language in self.LANGUAGES:
      self._in(language)
      blank = self.ESCAPED.get(language, " ")
      self.assertEqual("1\tand\t'a b'\tor\t\"c" + blank + "\\\"" + blank + "d\"\t!", self._rewritten("1 and 'a b' or \"c \\\" d\" !"))

  def test_python_runs_the_command_that_was_given(self):
    grammar = self._in("python")
    for cmd, output in self.COMMANDS:
      self.assertEqual(output, str(eval(self._rewritten(grammar.run(cmd)))))

  def test_between_backticks_only_the_gaps_of_the_command_are(self):
    for language in ("php", "ruby"):
      grammar = self._in(language, with_script=True)
      for cmd, output in self.COMMANDS:
        payload = self._rewritten(grammar.run(cmd))
        self.assertTrue(payload.startswith("`printf\t") and payload.endswith("`"), payload)
        for shell in SHELLS:
          self.assertEqual(output, self._run(shell, grammar.backtick_command(payload[1:-1])), (shell, cmd))

  def test_what_a_script_wrote_between_them_is_not_escaped(self):
    self._in("php", with_script=True)
    self.assertEqual("`echo\t$x\t'a b'`", self._rewritten("`echo $x 'a b'`"))

  def test_the_file_is_the_same(self):
    path = os.path.join(tempfile.mkdtemp(), "file")
    self.addCleanup(shutil.rmtree, os.path.dirname(path))
    content = "a b  c\n\"x y\" `z` $H 5%20 'q  r'\n"
    cmd = settings.FILE_WRITE + "\"" + checks.escape_file_content(content) + "\"" + settings.FILE_WRITE_OPERATOR + path
    for language in self.LANGUAGES:
      grammar = self._in(language)
      payload = grammar.run(cmd)
      self.assertEqual(payload, self._rewritten(payload).replace(self.ESCAPED.get(language, " "), " "), language)
    for language in ("php", "ruby"):
      grammar = self._in(language, with_script=True)
      self._run("/bin/sh", grammar.backtick_command(self._rewritten(grammar.run(cmd))[1:-1]))
      with open(path) as written:
        self.assertEqual(content, written.read())
      os.remove(path)

# eof
