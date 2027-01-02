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
import shutil
import subprocess
import tempfile
import inspect
import importlib
import unittest

from tests._testutils import SEPARATORS, stage, tamper_modules, separators_in, kept_state
from src.utils import settings

# The scripts that cannot write their rewrite without an operator of their own, and why.
SMUGGLES_BY_DESIGN = {
                  # 'rev' reads from a pipe, and a filter stripping '|' has stripped '&' before it.
                  "rev": ("&", "&&"),
                  "randomcase": ("&", "&&"),
}

"""
A payload that measures its own output, as an extraction one does - the sweep's plain command gives
a script that only rewrites a measurement nothing to rewrite, and it passes by never acting.
"""
def _measuring_payload(separator, target_os):
  stage(separator, target_os=target_os)
  from src.core.techniques.time_based import tb_payloads
  return tb_payloads.get_length(separator, "id", 1, 5, "GET") or stage(separator, target_os=target_os)

def setUpModule():
  global _RESTORE
  _RESTORE = kept_state()

def tearDownModule():
  _RESTORE()

# Every test starts from the same settings, whichever ran before it.
class _FromTheSameState(unittest.TestCase):
  def run(self, result=None):
    _RESTORE()
    return super(_FromTheSameState, self).run(result)

class TamperSeparators(_FromTheSameState):
  # 'xforwardedfor' rewrites the request's headers, not the payload, so it takes no payload at all.
  NOT_A_PAYLOAD_REWRITE = ("xforwardedfor",)

  def test_the_sweep_reaches_every_script(self):
    """
    A script this cannot call raises, is skipped, and takes its separators with it - so the sweep
    below would pass by never asking. Counting what was found would not show that.
    """
    self.assertGreater(len(tamper_modules()), 40)
    raised = []
    for name, module in tamper_modules().items():
      if not hasattr(module, "tamper") or name in self.NOT_A_PAYLOAD_REWRITE:
        continue
      for separator in SEPARATORS:
        for target_os in (settings.OS.UNIX, settings.OS.WINDOWS):
          try:
            module.tamper(stage(separator, target_os=target_os))
          except Exception as error:
            raised.append(name + ": " + type(error).__name__)
    self.assertEqual([], sorted(set(raised)))

  """
  A payload must carry only the separator it is proving, anywhere in the string.
  """
  def test_no_script_smuggles_an_unproved_separator(self):
    offenders = []
    for separator in SEPARATORS:
      for name, module in tamper_modules().items():
        if not hasattr(module, "tamper"):
          continue
        for target_os in (settings.OS.UNIX, settings.OS.WINDOWS):
          # A script the loader would refuse cannot smuggle anything, so it is not asked to: this
          # mirrors 'tamper_scripts()', which drops one whose dependencies() answers with a reason.
          settings.TARGET_OS = target_os
          if hasattr(module, "dependencies") and module.dependencies():
            continue
          # Two shapes, because a script that rewrites one leaves the other untouched: a plain
          # command, and one that measures its own output the way an extraction payload does.
          for payload in (stage(separator, target_os=target_os),
                          _measuring_payload(separator, target_os)):
            try:
              tampered = module.tamper(payload)
            except Exception:
              continue
            before, after = separators_in(payload), separators_in(tampered)
            added = [_ for _ in after if after[_] > before[_] and _ != separator]
            if added and separator not in SMUGGLES_BY_DESIGN.get(name, ()):
              offenders.append(name + " adds " + ",".join(added) + " under " + repr(separator))
    self.assertEqual([], offenders)

  def test_the_pinned_locale_is_still_an_assignment_after_a_rewrite(self):
    """
    Broken up between its letters the name is quoted, and a quoted name is a command name - so the locale a measuring payload pins would go unpinned.
    """
    offenders = []
    for separator in (";", settings.END_LINE.LF):
      for name, module in tamper_modules().items():
        if not hasattr(module, "tamper"):
          continue
        settings.TARGET_OS = settings.OS.UNIX
        if hasattr(module, "dependencies") and module.dependencies():
          continue
        payload = _measuring_payload(separator, settings.OS.UNIX)
        self.assertIn(settings.BYTE_LOCALE_EXPORTED, payload, "nothing to pin under " + repr(separator))
        try:
          tampered = module.tamper(payload)
        except Exception:
          continue
        if settings.BYTE_LOCALE not in tampered or "export" not in tampered:
          offenders.append(name + " under " + repr(separator))
    self.assertEqual([], offenders)

  def test_the_exported_pin_survives_a_rewrite_too(self):
    """
    Through backticks the counting is a command of its own, so the pin is exported - and 'export' is a builtin no glob of the same length can stand in for.
    """
    from src.core.techniques.time_based import tb_payloads
    offenders = []
    try:
      for separator in ("&", "&&"):
        for name, module in tamper_modules().items():
          if not hasattr(module, "tamper"):
            continue
          stage(separator)
          settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
          settings.TARGET_OS = settings.OS.UNIX
          if hasattr(module, "dependencies") and module.dependencies():
            continue
          payload = tb_payloads.get_length(separator, "id", 4, 5, "GET")
          self.assertIn(settings.BYTE_LOCALE_EXPORTED, payload, "nothing to pin under " + repr(separator))
          try:
            tampered = module.tamper(payload)
          except Exception:
            continue
          if settings.BYTE_LOCALE not in tampered or "export" not in tampered:
            offenders.append(name + " under " + repr(separator))
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.assertEqual([], offenders)

  def test_fold_alone_carries_no_operator_at_all(self):
    from src.tamper.obfuscation.generic import randomcase
    for separator in SEPARATORS:
      payload = stage(separator, rev=False)
      tampered = randomcase.tamper(payload)
      before, after = separators_in(payload), separators_in(tampered)
      self.assertEqual(before, after, "randomcase changed the separator count under " + repr(separator))

class EvalTamperSeparators(_FromTheSameState):
  """
  A script that rewrites evaluated code is inert against a shell payload, so the sweep above never
  reaches one - which is how an '&&' sat in the PHP rewrite unnoticed. Each is run here against a
  payload shaped the way its own language's grammar writes them.

  No evaluated language chains on a shell operator (test_grammars pins that), so any '&', '&&',
  '|' or '||' a rewrite introduces is one the payload is not proving. A ';' is not counted: it
  terminates a statement in several of these grammars, and one of them appends a bare one.
  """
  SHAPES = {
                  "php": 'system("echo MARKER");',
                  "python": '__import__("os").system("echo MARKER")',
                  "ruby": 'system("echo MARKER")',
                  "javascript": 'require("child_process").execSync("echo MARKER")',
                  "lua": 'os.execute("echo MARKER")',
  }

  def _eval_scripts(self):
    return dict((name, module) for name, module in tamper_modules().items()
                if "/eval/" in (module.__file__ or "").replace(os.sep, "/"))

  def test_the_sweep_reaches_the_evaluated_language_scripts(self):
    acted = set()
    for language, shape in self.SHAPES.items():
      settings.EVAL_GRAMMAR = importlib.import_module("src.core.eval.grammars." + language)
      stage(";")
      settings.RAW_PAYLOAD = shape
      for name, module in self._eval_scripts().items():
        if module.tamper(shape) != shape:
          acted.add(name)
    # Short of this the assertion below passes by never rewriting anything at all.
    self.assertGreater(len(acted), 8)

  def test_no_evaluated_rewrite_introduces_a_shell_operator(self):
    offenders = []
    for language, shape in self.SHAPES.items():
      settings.EVAL_GRAMMAR = importlib.import_module("src.core.eval.grammars." + language)
      stage(";")
      settings.RAW_PAYLOAD = shape
      before = separators_in(shape)
      for name, module in self._eval_scripts().items():
        tampered = module.tamper(shape)
        after = separators_in(tampered)
        added = [_ for _ in ("&", "&&", "|", "||") if after[_] > before[_]]
        if added:
          offenders.append(language + "/" + name + " adds " + ",".join(added))
    self.assertEqual([], offenders)

class TamperOperatingSystem(_FromTheSameState):
  """
  A script declared for one shell must answer for the other, since the operating system can settle
  after it was accepted - a target that sends no banner is not fingerprinted until a payload lands.
  """
  def test_every_os_specific_script_guards_at_runtime(self):
    unguarded = []
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for directory, _, filenames in os.walk(os.path.join(root, "src", "tamper")):
      if "posix" not in directory and "windows" not in directory:
        continue
      for filename in filenames:
        if not filename.endswith(".py") or filename == "__init__.py":
          continue
        with open(os.path.join(directory, filename)) as script:
          source = script.read()
        start = source.find("def tamper(payload)")
        if start == -1:
          continue
        guarded = "TARGET_OS" in source[start:]
        # A script that settles something before any payload is built keeps the guard in 'declare()'
        # and calls it from 'tamper()', so the check is still made every time one is rewritten.
        if not guarded and "declare()" in source[start:]:
          declared = source.find("def declare():")
          guarded = declared != -1 and "TARGET_OS" in source[declared:start]
        if not guarded:
          unguarded.append(filename)
    self.assertEqual([], unguarded)

class TamperCommandIntegrity(_FromTheSameState):
  """
  What the user asked to run is what has to run: a rewrite may hide the command, never change it.
  """
  def test_arguments_keep_their_own_case(self):
    from src.tamper.obfuscation.generic import randomcase
    # 'awk -F' is what the operating system users are read with, and '-f' is a different flag.
    for command in ("echo Hello", "awk -F ':' '{print $1}' /etc/passwd", "ping -n 1 127.0.0.1"):
      arguments = command.partition(settings.SINGLE_WHITESPACE)[2]
      for separator in SEPARATORS:
        for rev in (False, True):
          payload = stage(separator, command=command, rev=rev)
          self.assertIn(arguments, randomcase.tamper(payload),
                        "randomcase altered the arguments of '" + command + "' under " + repr(separator))

  def test_reversal_keeps_every_word_of_the_command(self):
    from src.core.controller import checks
    # The words come back in reverse order too, so a command and its arguments read as they were.
    for separator in (";", settings.END_LINE.LF):
      program = checks.awk_reverse_program(separator)
      self.assertNotIn("|", program)
      if separator == settings.END_LINE.LF:
        self.assertNotIn(";", program, "the newline-separated program still carries a ';'")

  def test_only_the_name_is_varied(self):
    from src.tamper.obfuscation.generic import randomcase
    for target_os in (settings.OS.UNIX, settings.OS.WINDOWS):
      payload = stage(";", command="echo Hello", target_os=target_os)
      self.assertIn("Hello", randomcase.tamper(payload))

class TamperFormSelection(_FromTheSameState):
  """
  Where a rewrite needs an operator, the one it is given is the separator under test.
  """
  def test_rev_reads_back_through_the_proved_operator(self):
    from src.tamper.obfuscation.posix import rev
    expected = {";": "awk", settings.END_LINE.LF: "awk", "|": "|rev", "&": "|rev", "&&": "|rev"}
    for separator, marker in expected.items():
      payload = stage(separator, rev=True)
      self.assertIn(marker, rev.tamper(payload),
                    "rev did not use '" + marker + "' under " + repr(separator))

  def test_no_separator_leaves_the_command_untouched(self):
    from src.tamper.obfuscation.posix import rev
    for separator in list(SEPARATORS) + ["|"]:
      payload = stage(separator, rev=True)
      self.assertNotEqual(payload, rev.tamper(payload),
                          "rev handed back the payload unchanged under " + repr(separator))

if __name__ == "__main__":
  unittest.main()

class Printf2Echo(_FromTheSameState):
  """
  The script stands in for the reading an ordinal is taken with, so it has to go on matching the
  shape that reading is written in - it once went on being selected, and accepted, long after the
  payloads had stopped carrying the text it looked for, rewriting nothing at all.
  """
  TARGETS = (("boolean_based.bb_payloads", lambda m, s: m.get_char(s, "id", 2, 126)),
             ("tempfile_based.tfb_payloads", lambda m, s: m.get_char(s, "/tmp/f", 2, 126, 5, "GET")))

  def _payloads(self, separator):
    stage(separator)
    for name, build in self.TARGETS:
      module = importlib.import_module("src.core.techniques." + name)
      settings.EXPLOITATION_PHASE = True
      payload = build(module, separator)
      if payload:
        yield name, payload

  def _script(self):
    from src.tamper.obfuscation.posix import printf2echo
    return printf2echo

  def test_it_rewrites_the_reading_it_is_named_for(self):
    """
    Put to the script directly: no builder writes this reading under a pipe any more, where every technique reads a byte with 'od' already.
    """
    from src.core.controller import checks
    for separator in ("|", "||"):
      stage(separator)
      settings.EXPLOITATION_PHASE = True
      payload = separator + "[ 126 -gt " + checks.byte_ordinal("${" + settings.RANDOM_VAR_GENERATOR + "}") + " ]"
      self.assertIn("printf '%d'", payload)
      tampered = self._script().tamper(payload)
      self.assertNotEqual(payload, tampered, "under " + repr(separator))
      self.assertNotIn("printf '%d'", tampered)
      self.assertIn("od -An -tuC", tampered)

  def test_it_finds_the_reading_however_the_run_spells_a_gap(self):
    """
    The substitute is written in before any script runs, so a reading looked for with spaces in it
    is not the reading there is to find - and a script that looks for one rewrites nothing while
    going on being reported as applied.
    """
    from src.core.controller import checks
    kept = list(settings.WHITESPACES)
    try:
      for blank in ("\t", "${IFS}", "$IFS$9"):
        stage("|", whitespace=blank)
        settings.EXPLOITATION_PHASE = True
        plain = "|[ 126 -gt " + checks.byte_ordinal("${" + settings.RANDOM_VAR_GENERATOR + "}") + " ]"
        written = checks.tamper_outside_quoted_text(plain, lambda part: checks.tamper_blanks(part, blank))
        tampered = self._script().tamper(written)
        self.assertNotEqual(written, tampered, "rewrote nothing under " + repr(blank))
        self.assertNotIn("printf '%d'", tampered, "under " + repr(blank))
    finally:
      settings.WHITESPACES = kept

  def test_the_byte_reading_goes_out_without_the_name_the_target_refuses(self):
    """
    What this script is named for is a byte's ordinal, which is read with 'printf' - so with the
    printer traded away the comparison names the character instead, on every boundary, and the pool
    the search runs over is held to the characters that can be named.
    """
    from src.core.controller import checks
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    kept = settings.PRINT_WITH_ECHO
    try:
      for separator in (";", "&&", settings.END_LINE.LF):
        stage(separator)
        settings.EXPLOITATION_PHASE = True
        self._script().declare()
        for built in (bb_payloads.get_char(separator, "id", 2, 100),
                      tb_payloads.get_char(separator, "id", 2, 100, 5, "GET")):
          if built:
            self.assertNotIn("printf", built, "under " + repr(separator))
        pool = checks.generate_char_pool(2)
        self.assertEqual([], [one for one in pool if checks.byte_literal(one) is None])
        # Left out only where the byte is asked for as one of a set, which is what a pipe gets:
        # alone between brackets a '^' negates the set rather than standing in it.
        self.assertEqual(separator not in ("|", "||"), ord("^") in pool, "under " + repr(separator))
        self.assertFalse(checks.char_pool_expands())
    finally:
      settings.PRINT_WITH_ECHO = kept

  def test_it_is_not_written_where_a_pipe_is_not_what_is_proving(self):
    for separator in (";", "&", "&&", settings.END_LINE.LF):
      for name, payload in self._payloads(separator):
        self.assertEqual(payload, self._script().tamper(payload),
                         name + " rewritten under " + repr(separator))

  def test_the_reading_it_leaves_behind_is_unsigned(self):
    """
    'od -tuC' answers 195 where the reading it replaces answers -61 on a shell signing its bytes,
    so the arithmetic bringing that answer back into range goes out with the reading it corrected.
    """
    for separator in ("|", "||"):
      for name, payload in self._payloads(separator):
        tampered = self._script().tamper(payload)
        if tampered == payload:
          continue
        self.assertNotIn("% " + str(settings.HIGHEST_BYTE + 1), tampered)

# eof

class DeclaredBeforeTheFirstPayload(_FromTheSameState):
  """
  A script that changes how a payload is put together, rather than how it reads, has to say so
  before any payload is built. Said when it first rewrites one, the choice arrives a payload late:
  the builders read it as they build, so the first payload of every boundary is put together the
  old way - and that is the payload a target is first judged on.
  """
  SETTLES = ("space2htab", "space2plus", "space2vtab", "space2ifs", "space2ifsraw",
             "multiplespaces", "backticks")

  def _module(self, name):
    modules = tamper_modules()
    self.assertIn(name, modules, "no tamper script named " + name)
    return modules[name]

  def test_every_construction_script_declares(self):
    for name in self.SETTLES:
      self.assertTrue(hasattr(self._module(name), "declare"),
                      name + " settles its choice only when it first rewrites a payload")

  def test_declaring_is_what_rewriting_would_have_done(self):
    """
    The rewrite still calls it, so a choice that has to follow a target settled later still does.
    """
    for name in self.SETTLES:
      module = self._module(name)
      source = inspect.getsource(module.tamper)
      self.assertIn("declare()", source, name + " no longer calls its own declaration")

  def test_the_choice_lands_before_a_payload_is_built(self):
    from src.tamper.whitespace.generic import space2htab
    settings.TARGET_OS = settings.OS.UNIX
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    space2htab.declare()
    self.assertNotEqual([settings.SINGLE_WHITESPACE], settings.WHITESPACES,
                        "declaring left the whitespace as it was")
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]

  def test_settling_the_scripts_is_what_declares_them(self):
    """
    The hook itself: a script selected for this run has its choice settled while the scripts are
    being settled, with no payload rewritten in between.
    """
    from src.core.controller import checks
    from src.core.parse import cmdline as menu
    was = (menu.options.tamper, list(settings.WHITESPACES), list(settings.MULTI_ENCODED_PAYLOAD))
    try:
      settings.TARGET_OS = settings.OS.UNIX
      settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
      settings.MULTI_ENCODED_PAYLOAD = []
      menu.options.tamper = "space2htab"
      checks.tamper_scripts(stored_tamper_scripts=True)
      self.assertNotEqual([settings.SINGLE_WHITESPACE], settings.WHITESPACES,
                          "settling the scripts did not settle what they choose")
    finally:
      menu.options.tamper, settings.WHITESPACES, settings.MULTI_ENCODED_PAYLOAD = (
        was[0], was[1], was[2])

  def test_the_substitution_lands_before_a_payload_is_built(self):
    from src.tamper.quoting.posix import backticks
    was = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    try:
      settings.TARGET_OS = settings.OS.UNIX
      from src.core.parse import cmdline as menu
      menu.options.interpreter = None
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
      backticks.declare()
      self.assertEqual(settings.BACKTICK_SUBSTITUTION, settings.CMD_SUB_PREFIX)
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = was

# eof

class BackticksStayExpressible(_FromTheSameState):
  """
  A backtick cannot hold another backtick, so a payload written with them has to carry none nested.
  Where the substitution would have to nest, the builders keep a form that does not - and the parts
  that are written as '$( )' outright stay that way, which is what keeps them correct rather than an
  oversight: converted, 'printf %s "$(cmd)" | ...' would be a backtick inside a backtick.
  """

  def _payloads(self):
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    for separator in SEPARATORS:
      stage(separator)
      settings.EXPLOITATION_PHASE = True
      settings.TIME_RELATED_ATTACK = True
      yield "tb.get_char", separator, tb_payloads.get_char(separator, "id", 2, 126, 5, "GET")
      yield "tb.get_length", separator, tb_payloads.get_length(separator, "id", 1, 5, "GET")
      yield "tfb.get_char", separator, tfb_payloads.get_char(separator, "/tmp/f", 2, 126, 5, "GET")
      settings.TIME_RELATED_ATTACK = False
      yield "bb.get_char", separator, bb_payloads.get_char(separator, "id", 2, 126)

  @unittest.skipUnless(os.path.exists("/bin/sh"), "needs a POSIX shell")
  def test_a_payload_answers_the_same_whichever_substitution_is_written(self):
    """
    Counting backticks cannot tell nesting from adjacency - '`a``b`' and '`a`b``' read alike - so
    the payload is asked instead. A backtick holding another answers nothing rather than erroring,
    which is exactly the failure a textual check would miss.
    """
    import subprocess
    from src.core.techniques.boolean_based import bb_payloads
    from src.tamper.quoting.posix import backticks
    from src.core.parse import cmdline as menu
    was = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    environment = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/bin:/usr/bin")}

    def answered(payload):
      # The pipe forms read the output down the pipe, so the payload stands on its own.
      body = payload.lstrip(settings.PIPE_SEPARATOR)
      done = subprocess.run(["/bin/sh", "-c", "/bin/echo up" + settings.PIPE_SEPARATOR + body],
                            env=environment, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
      return done.returncode

    try:
      menu.options.interpreter = None
      settings.TARGET_OS = settings.OS.UNIX
      for candidate, expected in ((126, 0), (196, 1)):
        stage(settings.PIPE_SEPARATOR)
        settings.EXPLOITATION_PHASE = True
        settings.BOOLEAN_PRINTED_STATE = False
        settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
        nesting = bb_payloads.get_char(settings.PIPE_SEPARATOR, "printf 'x\\303y'", 2, candidate)
        backticks.declare()
        quoted = bb_payloads.get_char(settings.PIPE_SEPARATOR, "printf 'x\\303y'", 2, candidate)
        self.assertEqual(expected, answered(nesting), "the '$( )' form answered wrongly")
        self.assertEqual(answered(nesting), answered(quoted),
                         "the two substitutions disagree at " + str(candidate))
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = was

  def test_the_choice_is_withdrawn_where_it_stops_applying(self):
    """
    The comment in the script anticipated this: a target settled as Windows after the script was
    accepted would otherwise keep writing a backtick 'cmd.exe' has no meaning for.
    """
    from src.tamper.quoting.posix import backticks
    from src.core.parse import cmdline as menu
    was = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS)
    try:
      menu.options.interpreter = None
      settings.TARGET_OS = settings.OS.UNIX
      backticks.declare()
      self.assertEqual(settings.BACKTICK_SUBSTITUTION, settings.CMD_SUB_PREFIX)
      settings.TARGET_OS = settings.OS.WINDOWS
      backticks.declare()
      self.assertEqual(settings.NESTING_SUBSTITUTION,
                       (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX),
                       "the backtick was left standing for a target that has none")
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS = was

# eof

class NashornParsesWhatItIsSent(_FromTheSameState):
  """
  The engine behind '--tamper=nashornexec' stops at the ECMAScript version before arrow functions,
  so anything the grammar writes that postdates it has to be rewritten on the way out. A construct
  the engine cannot parse is worse than one it cannot run: the parse fails before the payload is
  evaluated at all, so every boundary comes back as the same error page and a technique reading one
  answer against another is told nothing by it.
  """
  def setUp(self):
    self.grammar = settings.EVAL_GRAMMAR
    settings.EVAL_GRAMMAR = importlib.import_module("src.core.eval.grammars.javascript")

  def tearDown(self):
    settings.EVAL_GRAMMAR = self.grammar

  def _tamper(self, payload):
    from src.tamper.eval.javascript import nashornexec
    return nashornexec.tamper(payload)

  def test_the_grammar_is_left_with_no_arrow_function(self):
    # Asked of the grammar rather than of a spelling written out here, so a payload that starts
    # carrying an arrow somewhere else is caught by this too.
    grammar = settings.EVAL_GRAMMAR
    written = [grammar.halt(grammar.length(grammar.run("id")) + "==2"),
               grammar.print_statement(";", ["id"]),
               grammar.delay(5, "1==1"),
               grammar.sequence(grammar.run("id"), grammar.read_file("/etc/passwd"))]
    for payload in written:
      self.assertNotIn("=>", self._tamper(payload), "an arrow reaches the engine in " + payload[:60])

  def test_the_rewrite_still_throws_where_the_condition_does_not_hold(self):
    grammar = settings.EVAL_GRAMMAR
    tampered = self._tamper(grammar.halt("1==2"))
    self.assertIn("function(){throw new Error()}", tampered)

  def test_every_module_member_the_grammar_calls_is_one_the_shim_answers(self):
    # Read off what the grammar writes, so a member it starts calling is caught here rather than on the target.
    import re
    from src.tamper.eval.javascript import nashornexec
    grammar = settings.EVAL_GRAMMAR
    written = [grammar.run("id"), grammar.read_file("/etc/passwd"), grammar.delay(5, "1==1")]
    written += [grammar.execution_prefix(function) for function in grammar.EXECUTION_FUNCTIONS_LVL3]
    called = set(re.findall(r'require\("(\w+)"\)\.(\w+)', "".join(written)))
    self.assertTrue(called)
    for module, member in sorted(called):
      answered = nashornexec._SHIM.split('m=="' + module + '")return{', 1)
      self.assertEqual(2, len(answered), "no stand-in for the module '" + module + "'")
      answered = answered[1].split('if(m==', 1)[0]
      self.assertRegex(answered, r'(?:^|[{,])' + member + ':', "'" + module + "." + member + "' is called but not answered")

  def test_spawnsync_answers_with_what_the_grammar_reads_off_it(self):
    # Read as '.stdout' in Node, so an answer handing back the output itself is read as nothing.
    from src.tamper.eval.javascript import nashornexec
    self.assertIn(".stdout.toString()", settings.EVAL_GRAMMAR.run("id"))
    self.assertIn("spawnSync:function(c){return{stdout:", nashornexec._SHIM)

class TheOperatorHandsOnTheCommandItWasGiven(_FromTheSameState):
  """
  Where a tamper script is in effect, the PHP and Ruby grammars run a command through the backtick
  operator, because every script rewriting such a payload is written around it. The operator reads
  its own string before the shell is handed anything, and what it reads it spends: 'printf \\141'
  reached the shell as 'printf a', a backtick of the command's own closed the operator early, and a
  '$' opened a variable that was never set. Each is written for that reading, and the scripts that
  take the command back out of the operator read it off again.
  """
  COMMAND = "printf '\\141\\045' $HOME `id`"

  def setUp(self):
    self.grammar = settings.EVAL_GRAMMAR
    self.scripts = dict(settings.TAMPER_SCRIPTS)
    settings.TAMPER_SCRIPTS["phpconcat"] = True

  def tearDown(self):
    settings.EVAL_GRAMMAR = self.grammar
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(self.scripts)

  def _grammar(self, language):
    settings.EVAL_GRAMMAR = importlib.import_module("src.core.eval.grammars." + language)
    return settings.EVAL_GRAMMAR

  def test_what_the_operator_reads_is_written_for_it(self):
    for language, interpolation in (("php", "$"), ("ruby", "#")):
      grammar = self._grammar(language)
      written = grammar.run(self.COMMAND)
      self.assertTrue(written.startswith("`") and written.endswith("`"), language)
      inside = written[1:-1]
      self.assertNotIn("\\141", inside.replace("\\\\141", ""), language + " left an escape unwritten")
      self.assertNotIn("`", inside.replace("\\`", ""), language + " left a backtick unwritten")
      self.assertEqual(self.COMMAND, grammar.backtick_command(inside),
                       language + " does not read back what it wrote")
      self.assertNotIn(interpolation, inside.replace("\\" + interpolation, ""),
                       language + " left its own interpolation unwritten")

  def test_a_script_taking_the_command_out_gets_it_as_it_was_written(self):
    grammar = self._grammar("php")
    payload = grammar.print_statement("", [self.COMMAND])
    for name, module in (("phpconcat", "src.tamper.eval.php.phpconcat"),
                         ("phphexname", "src.tamper.eval.php.phphexname")):
      tampered = importlib.import_module(module).tamper(payload)
      # The call carries the command as a single-quoted literal, where only the quote and the
      # backslash are spoken for - so what the operator was written for is off it again.
      self.assertIn("printf \\'\\\\141\\\\045\\' $HOME `id`", tampered,
                    name + " did not hand on the command as it was written")

class AReplacementStringCarriesWhatItWasGiven(_FromTheSameState):
  """
  A sink evaluated by preg_replace()'s "e" modifier fills in the backreferences its replacement is
  read as naming before it evaluates anything, and a pattern that captured nothing fills them in
  with nothing: a command written "printf '\\141\\142\\143'" reached the sink as "printf '123'",
  each backslash and the digit behind it spent on a group that was never there. What arrives has to
  be what was written, so the payload is written the way that reading puts it back.
  """
  # What is left of a replacement string once the backreferences in it have been filled in, with
  # nothing captured to fill them with - which is what the sink evaluates.
  READ_AS = r"\\\\|\\\$|\\\d{1,2}|\$\{?\d{1,2}\}?"

  def _as_the_sink_reads_it(self, replacement):
    def filled(match):
      return {"\\\\": "\\", "\\$": "$"}.get(match.group(0), "")
    return re.sub(self.READ_AS, filled, replacement)

  def _tamper(self, payload):
    from src.tamper.eval.php import phpregreplace
    return phpregreplace.tamper(payload)

  def test_a_payload_arrives_as_it_was_written(self):
    written = ["printf '\\141\\142\\143'",
               "shell_exec('printf \\'a\\\\b\\'')",
               "print(`echo $((5+7))`)",
               "`cat /tmp/x.txt`"]
    for payload in written:
      self.assertEqual(payload, self._as_the_sink_reads_it(self._tamper(payload)),
                       "did not arrive as written: " + payload)

  def test_a_dollar_sign_that_stands_before_a_digit_arrives_as_one(self):
    self.assertEqual("echo $1", self._as_the_sink_reads_it(self._tamper("echo $1")))
    self.assertEqual("echo ${12}", self._as_the_sink_reads_it(self._tamper("echo ${12}")))

  def test_a_payload_with_nothing_to_carry_is_left_as_it_is(self):
    for payload in ("print(`echo ABCDEF`)", "id", "echo $((1+2))"):
      self.assertEqual(payload, self._tamper(payload))

class DashlessByteReading(_FromTheSameState):
  """
  The reading 'dashlesstest' writes in place of 'tail -c'/'head -c'/'od' hands back the byte those
  three would have, a line break among them: a command's output carries one of those per line, and a
  reading that loses them answers with a wrong ordinal on every one of them.
  """
  # Two lines with an empty one between them, so a line break is asked for twice over - once where
  # another follows it, which is where a reading that takes the byte alone has nothing left to read.
  OUTPUT = "a\n\nb"

  def _shell(self, expression):
    done = subprocess.run(["/bin/sh", "-c", "printf %s " + expression], capture_output=True, text=True)
    return done.stdout.strip()

  @unittest.skipUnless(os.path.exists("/bin/sh"), "no POSIX shell to read the payload back with")
  def test_every_byte_reads_as_the_one_the_pipe_would_have_handed_back(self):
    stage("|")
    from src.core.techniques.time_based import tb_payloads
    from src.tamper.obfuscation.posix import dashlesstest
    word = "$(printf 'a\\n\\nb')"
    for at in range(1, len(self.OUTPUT) + 1):
      piped = tb_payloads._ordinal_expr(word, at)
      self.assertIn("od -A n -t u1", piped)
      expected = self._shell(piped)
      written = self._shell(dashlesstest.tamper(piped))
      self.assertEqual(str(ord(self.OUTPUT[at - 1])), written.strip(),
                       "byte " + str(at) + " of " + repr(self.OUTPUT) + " read as " + repr(written))
      self.assertEqual(expected.strip(), written.strip(), "byte " + str(at))

class DashlessReadingsOfAnAwkwardOutput(_FromTheSameState):
  """
  What the script measures and indexes is a command's own output, which a run is free to find
  anything in. An output that is one of 'expr's own words is read as that word rather than as the
  text being measured - refused by one build of it, answered with a wrong number by another - and a
  byte of a character written in two is a step of its own only where the byte locale is asked for.
  """
  # Each of 'expr's shapes: an operator, a parenthesis, and the words only some builds know.
  AWKWARD = ("|", "(", "match", "length", "index", "alpha\n\nbeta", "x")

  def _shell(self, script):
    done = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True)
    return done.stdout.strip()

  def _printed(self, text):
    return "printf '" + "".join("\\%03o" % byte for byte in text.encode("utf-8")) + "'"

  @unittest.skipUnless(os.path.exists("/bin/sh"), "no POSIX shell to read the payload back with")
  def test_the_count_and_the_bytes_come_back_whatever_the_output_says(self):
    stage("|")
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    from src.tamper.obfuscation.posix import dashlesstest
    for text in self.AWKWARD:
      word = "$(" + self._printed(text) + ")"
      counted = self._shell("printf %s " + dashlesstest.tamper(bb_payloads._piped_length(word)))
      self.assertEqual(str(len(text.encode("utf-8"))), counted, "length of " + repr(text))
      for at in range(1, len(text.encode("utf-8")) + 1):
        read = self._shell("printf %s " + dashlesstest.tamper(tb_payloads._ordinal_expr(word, at)))
        self.assertEqual(str(text.encode("utf-8")[at - 1]), read, "byte " + str(at) + " of " + repr(text))

  def test_both_readings_ask_for_the_locale_that_makes_a_character_a_byte(self):
    stage("|")
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    from src.tamper.obfuscation.posix import dashlesstest
    word = "$(id)"
    for written in (dashlesstest.tamper(bb_payloads._piped_length(word)),
                    dashlesstest.tamper(tb_payloads._ordinal_expr(word, 2))):
      self.assertIn(settings.BYTE_LOCALE + " expr", written)
      self.assertNotIn("-", written)

class AWhitespaceSubstituteDoesNotDisarmAScript(_FromTheSameState):
  """
  The substitute is written in before any script runs - the request puts it there, and by then every
  space outside a quoted literal is gone - so a script that looks for a space finds none of what it
  was built to find, and goes on being reported as applied while rewriting nothing at all.

  Asked of every script that rewrites anything here: what it does to a payload written with a space
  it must still do to that same payload written the way the run spells a gap. The whitespace scripts
  themselves are left out, having no space of their own left to find once another one has run.
  """
  BLANKS = ("\t", "${IFS}", "$IFS$9")

  def setUp(self):
    # Every one of these is left as it was found: a substitute whitespace or a printer carried into
    # the next test is a payload built the way nothing else here expects.
    self._state = (list(settings.WHITESPACES), settings.PRINT_WITH_ECHO,
                   list(settings.MULTI_ENCODED_PAYLOAD), settings.EXPLOITATION_PHASE)

  def tearDown(self):
    settings.WHITESPACES, settings.PRINT_WITH_ECHO, settings.MULTI_ENCODED_PAYLOAD, settings.EXPLOITATION_PHASE = self._state

  def _substituted(self, payload, blank):
    from src.core.controller import checks
    rewrite = (checks.tamper_outside_single_quotes if blank in settings.DECODED_WHITESPACES
               else checks.tamper_outside_quoted_text)
    return rewrite(payload, lambda part: checks.tamper_blanks(part, blank))

  def _built(self, separator):
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    if separator == "|":
      return bb_payloads.get_char("|", "id", 2, 100)
    return tb_payloads.get_length(separator, "id", 5, 5, "GET")

  def test_a_script_reads_the_payload_whichever_way_round_the_two_rewrites_went(self):
    """
    The substitute is written last, so what a script is handed carries spaces - and a script that
    only knew how to read a substitute would find nothing in it. Asked both ways round, since a
    script is also handed what another script wrote, and that may carry either.
    """
    stale = []
    for name, module in sorted(tamper_modules().items()):
      if not hasattr(module, "tamper") or os.sep + "whitespace" + os.sep in module.__file__:
        continue
      for separator in (";", "|"):
        for blank in self.BLANKS:
          stage(separator, whitespace=blank)
          settings.MULTI_ENCODED_PAYLOAD = [name]
          settings.EXPLOITATION_PHASE = True
          try:
            payload = self._built(separator)
            if not payload or module.tamper(payload) == payload:
              continue
          except Exception:
            continue
          # The same payload once the gap has been written in, which is what another script may hand on.
          swapped = self._substituted(self._built(separator), blank)
          try:
            if module.tamper(swapped) == swapped:
              stale.append(name + " under " + repr(blank) + " (" + repr(separator) + ")")
          except Exception as exc:
            stale.append(name + " raised " + type(exc).__name__ + " under " + repr(blank))
    self.assertEqual([], stale, "reads one spelling of a gap and not the other: " + ", ".join(stale))

  def test_what_a_script_rewrites_with_a_space_it_rewrites_with_a_substitute(self):
    disarmed = []
    for name, module in sorted(tamper_modules().items()):
      if not hasattr(module, "tamper") or os.sep + "whitespace" + os.sep in module.__file__:
        continue
      for separator in (";", "|"):
        stage(separator)
        settings.MULTI_ENCODED_PAYLOAD = [name]
        settings.EXPLOITATION_PHASE = True
        try:
          payload = self._built(separator)
          if not payload or module.tamper(payload) == payload:
            continue
        except Exception:
          continue
        for blank in self.BLANKS:
          stage(separator, whitespace=blank)
          settings.MULTI_ENCODED_PAYLOAD = [name]
          settings.EXPLOITATION_PHASE = True
          # Built again under this staging: a script reads the command the run was asked for out of
          # the payload, and a payload built under one staging does not hold the other's command.
          swapped = self._substituted(self._built(separator), blank)
          try:
            if module.tamper(swapped) == swapped:
              disarmed.append(name + " under " + repr(blank) + " (" + repr(separator) + ")")
          except Exception as exc:
            disarmed.append(name + " raised " + type(exc).__name__ + " under " + repr(blank))
    self.assertEqual([], disarmed, "rewrites nothing once the gap is a substitute: " + ", ".join(disarmed))

  def test_the_dashless_script_leaves_no_dash_whatever_the_gap_is_written_with(self):
    from src.tamper.obfuscation.posix import dashlesstest
    for blank in (settings.SINGLE_WHITESPACE,) + self.BLANKS:
      for separator in (";", "|"):
        for printer in (False, True):
          stage(separator, whitespace=blank)
          settings.MULTI_ENCODED_PAYLOAD = [settings.DASHLESS_TAMPER]
          settings.EXPLOITATION_PHASE = True
          settings.PRINT_WITH_ECHO = printer
          payload = self._built(separator)
          if not payload:
            continue
          given = payload if blank == settings.SINGLE_WHITESPACE else self._substituted(payload, blank)
          written = dashlesstest.tamper(given)
          self.assertNotIn("-", written,
                           "a '-' left under " + repr(blank) + " " + repr(separator) +
                           (" with echo" if printer else " with printf"))

class TheDashlessScriptReadsBeforeWhatRewritesWhatItReads(_FromTheSameState):
  """
  What it matches is the shape a payload builder wrote - a comparison, a count, a byte taken down a
  pipe. A script that breaks those up, a quote or a backslash or a letter at a time, leaves nothing
  to recognise, and this one then rewrites none of it while still being reported as applied. It is
  ordered ahead of them for that reason, so the only '-' a pairing can leave is one the other script
  writes itself and has no other spelling for.
  """
  # 'ping' has no other way of being told how many packets to send, 'awk' counts down with one, and
  # a defaulted expansion is written with one.
  WRITES_ITS_OWN = ("sleep2ping", "rev", "cmd2wildcard")

  def setUp(self):
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), settings.EXPLOITATION_PHASE)

  def tearDown(self):
    settings.MULTI_ENCODED_PAYLOAD, settings.EXPLOITATION_PHASE = self._state

  def test_a_pairing_leaves_a_dash_only_where_the_other_script_wrote_one(self):
    from src.core.techniques.time_based import tb_payloads
    modules = {name: module for name, module in tamper_modules().items()
               if hasattr(module, "tamper") and name != "xforwardedfor"
               and os.sep + "windows" + os.sep not in module.__file__
               and os.sep + "eval" + os.sep not in module.__file__}
    priority = {name: getattr(module, "__priority__", settings.PRIORITY.NORMAL)
                for name, module in modules.items()}
    left = []
    for separator in (";", "|"):
      for other in sorted(modules):
        if other == settings.DASHLESS_TAMPER or other in self.WRITES_ITS_OWN:
          continue
        pair = sorted((settings.DASHLESS_TAMPER, other), key=lambda name: -priority[name])
        stage(separator)
        settings.MULTI_ENCODED_PAYLOAD = list(pair)
        settings.EXPLOITATION_PHASE = True
        for name in pair:
          if hasattr(modules[name], "declare"):
            try: modules[name].declare()
            except Exception: pass
        payload = tb_payloads.get_length(separator, "id", 5, 5, "GET")
        if not payload:
          continue
        try:
          for name in pair:
            payload = modules[name].tamper(payload)
        except Exception:
          continue
        if "-" in payload:
          left.append(other + " on " + repr(separator))
    self.assertEqual([], left, "a '-' left in the payload beside: " + ", ".join(left))

class ASlashIsSaidWhateverThePathHolds(_FromTheSameState):
  """
  Read out of 'PATH', the slash was one only where the first 'u' of it followed the root: with '/bin' or '/opt'
  ahead of '/usr' the expansion was a longer path, and the command named a file that does not exist.
  """
  def _shells(self):
    return [shell for shell in ("sh", "bash", "dash", "ksh", "busybox") if shutil.which(shell)]

  def _rewritten(self, payload):
    stage(";")
    return tamper_modules()["slash2env"].tamper(payload)

  def test_the_command_reads_the_file_it_names(self):
    folder = os.path.realpath(tempfile.mkdtemp())
    try:
      with open(os.path.join(folder, "marker"), "w") as handle:
        handle.write("FOUND")
      payload = self._rewritten("cat " + folder + "/marker")
      self.assertNotIn("/", payload)
      for shell in self._shells():
        for path in ("/usr/bin:/bin", "/bin:/usr/bin", "/opt/x:/usr/bin:/bin", "/sbin:/bin:/usr/bin"):
          for directory in ("/", "/usr", "/usr/bin", folder):
            with self.subTest(shell=shell, path=path, directory=directory):
              command = [shutil.which(shell)] + (["sh"] if shell == "busybox" else []) + ["-c", payload]
              self.assertEqual(b"FOUND", subprocess.run(command, env={"PATH": path}, cwd=directory, stdout=subprocess.PIPE,
                                                       stderr=subprocess.PIPE, timeout=20).stdout)
    finally:
      shutil.rmtree(folder)

  def test_a_slash_the_shell_would_not_expand_is_left_as_it_is(self):
    self.assertEqual("echo '/a' " + settings.SLASH_EXPANSION + "b", self._rewritten("echo '/a' /b"))

  def test_the_characters_it_is_written_with(self):
    """
    What a filter has to let through for this script to be of use, so that a change of them is a decision.
    """
    self.assertEqual(set("${}%*[]:._"), set(re.sub(r"\w", "", settings.SLASH_EXPANSION)) | set("_"))

  def test_a_payload_already_written_that_way_is_recognised(self):
    from src.core.controller import checks
    from unittest import mock
    for text in ("${PATH%%u*}", settings.SLASH_EXPANSION):
      with self.subTest(text=text), mock.patch.object(checks, "_enable_tamper_script") as enable:
        settings.TARGET_OS = settings.OS.UNIX
        checks.other_symbols("cat " + text + "etc" + text + "passwd")
        enable.assert_called_once_with("slash2env")

  def test_a_letter_script_leaves_it_as_it_was_written(self):
    for name in ("uninitializedvariable", "doublequotes", "backslashes", "dollaratsigns", "dollarstars", "singlequotes"):
      with self.subTest(name=name):
        stage(";")
        module = tamper_modules()[name]
        self.assertEqual(module.tamper("cat ${PATH%%u*}etc").count("PATH%%u*"),
                         module.tamper("cat " + settings.SLASH_EXPANSION + "etc").count(settings.SLASH_EXPANSION[2:-1]))

class AScriptDoesNotReachBackPastTheOnesBeforeIt(_FromTheSameState):
  """
  The scripts run in order, each handed what the one before it wrote. One that cannot find the
  command in what it was handed - because the script before it hid the command, which is what that
  one was loaded to do - has nothing of its own to do, and going back to the payload the run started
  with would throw that work away and send a payload carrying only half of what was asked for.
  """
  def setUp(self):
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), settings.EXPLOITATION_PHASE,
                   settings.RAW_PAYLOAD, settings.USER_APPLIED_CMD)

  def tearDown(self):
    (settings.MULTI_ENCODED_PAYLOAD, settings.EXPLOITATION_PHASE,
     settings.RAW_PAYLOAD, settings.USER_APPLIED_CMD) = self._state

  def test_a_hidden_command_is_still_hidden_after_the_next_script(self):
    from src.core.techniques.time_based import tb_payloads
    modules = tamper_modules()
    stage(";", command="id")
    settings.TAMPER_SCRIPTS.update((name, True) for name in modules)
    settings.MULTI_ENCODED_PAYLOAD = ["cmd2wildcard", "randomcase"]
    settings.EXPLOITATION_PHASE = True
    payload = tb_payloads.get_length(";", "id", 5, 5, "GET")
    settings.RAW_PAYLOAD = payload
    hidden = modules["cmd2wildcard"].tamper(payload)
    # What that script writes in place of the command, which is the thing that must survive.
    self.assertIn(":-", hidden, "the script under test rewrote nothing to begin with")
    self.assertIn(":-", modules["randomcase"].tamper(hidden),
                  "the rewrite before it was thrown away")

class ListedDescriptions(_FromTheSameState):
  """
  Whatever '--list-tampers' prints for a script has to be the whole sentence the script opens with,
  however many lines it was written over - a description listed cut off mid-sentence reads as a
  truncated answer from commix rather than as a description that happens to be long.
  """
  def _about(self, module):
    # Asked of the reader the listing itself uses, not of a second copy of it here - a test with its
    # own idea of where the description ends would pass while the listing printed something else.
    from src.core.controller import checks
    with open(module.__file__.replace(".pyc", ".py"), encoding="utf-8") as handle:
      return checks.tamper_description(handle.read())

  def test_every_script_says_what_it_does_in_the_line_that_is_printed(self):
    unfinished = []
    for name, module in sorted(tamper_modules().items()):
      about = self._about(module)
      if not about:
        unfinished.append(name + " (no 'About:' at all)")
      elif not about.endswith("."):
        unfinished.append(name + " (cut off: ..." + about[-40:] + ")")
    self.assertEqual([], unfinished,
                     "listed description is not a whole sentence: " + ", ".join(unfinished))

class IfsIsNotASeparatorInEvaluatedCode(_FromTheSameState):
  """
  '${IFS}' splits words only for a shell; written into the code a code injection evaluates, it is a
  syntax error or an empty variable - so the script is refused while code injection is in play, and
  the substitute it already set goes with it.
  """
  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self._state = (menu.options.tamper, menu.options.eval_sink, list(settings.WHITESPACES), list(settings.MULTI_ENCODED_PAYLOAD),
                   settings.TARGET_OS, settings.EVAL_BASED_STATE, dict(settings.TAMPER_SCRIPTS))
    settings.TARGET_OS, settings.EVAL_BASED_STATE = settings.OS.UNIX, None

  def tearDown(self):
    (self.menu.options.tamper, self.menu.options.eval_sink, settings.WHITESPACES, settings.MULTI_ENCODED_PAYLOAD,
     settings.TARGET_OS, settings.EVAL_BASED_STATE, tampers) = self._state
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(tampers)

  def test_the_script_is_refused_under_eval_and_takes_its_substitute_back(self):
    from src.tamper.whitespace.posix import space2ifs
    self.menu.options.eval_sink = "php"
    settings.WHITESPACES = ["${IFS}"]
    self.assertIn("--eval", space2ifs.dependencies())
    self.assertEqual([settings.SINGLE_WHITESPACE], settings.WHITESPACES)

  def test_a_named_script_settles_nothing_in_an_eval_run(self):
    import io, contextlib
    from src.core.controller import checks
    self.menu.options.eval_sink, self.menu.options.tamper = "php", "space2ifs"
    settings.WHITESPACES, settings.MULTI_ENCODED_PAYLOAD = [settings.SINGLE_WHITESPACE], []
    with contextlib.redirect_stdout(io.StringIO()):
      checks.tamper_scripts(stored_tamper_scripts=True)
    self.assertEqual([settings.SINGLE_WHITESPACE], settings.WHITESPACES)
    self.assertNotIn("space2ifs", settings.MULTI_ENCODED_PAYLOAD)

  def test_a_command_injection_run_still_takes_it(self):
    from src.tamper.whitespace.posix import space2ifs
    self.menu.options.eval_sink = None
    self.assertFalse(space2ifs.dependencies())


class IfsIsNotWrittenIntoAnInterpretersProgram(_FromTheSameState):
  """
  With '--interpreter' the spaces inside the interpreter's own program were rewritten as '${IFS}' too:
  detection passed and every read failed. The script is refused before the first request, the way the
  backtick script is, and the substitute it set goes with it.
  """
  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self._state = (menu.options.tamper, menu.options.eval_sink, menu.options.interpreter, list(settings.WHITESPACES),
                   list(settings.MULTI_ENCODED_PAYLOAD), settings.TARGET_OS, settings.EVAL_BASED_STATE, dict(settings.TAMPER_SCRIPTS))
    settings.TARGET_OS, settings.EVAL_BASED_STATE = settings.OS.UNIX, None
    menu.options.eval_sink = None

  def tearDown(self):
    (self.menu.options.tamper, self.menu.options.eval_sink, self.menu.options.interpreter, settings.WHITESPACES,
     settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.EVAL_BASED_STATE, tampers) = self._state
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(tampers)

  def test_the_script_is_refused_with_an_interpreter_and_takes_its_substitute_back(self):
    from src.tamper.whitespace.posix import space2ifs
    self.menu.options.interpreter = "python"
    settings.WHITESPACES = ["${IFS}"]
    self.assertIn("--interpreter", space2ifs.dependencies())
    self.assertEqual([settings.SINGLE_WHITESPACE], settings.WHITESPACES)

  def test_a_named_script_settles_nothing_with_an_interpreter(self):
    import io, contextlib
    from src.core.controller import checks
    self.menu.options.interpreter, self.menu.options.tamper = "python", "space2ifs"
    settings.WHITESPACES, settings.MULTI_ENCODED_PAYLOAD = [settings.SINGLE_WHITESPACE], []
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
      checks.tamper_scripts(stored_tamper_scripts=True)
    self.assertEqual([settings.SINGLE_WHITESPACE], settings.WHITESPACES)
    self.assertNotIn("space2ifs", settings.MULTI_ENCODED_PAYLOAD)

  def test_each_is_still_taken_on_its_own(self):
    from src.tamper.whitespace.posix import space2ifs
    self.menu.options.interpreter = None
    self.assertFalse(space2ifs.dependencies())


class ADelayWrittenWithTimeoutEndsAsSleepDid(_FromTheSameState):
  """
  A delay of none became a bare 'timeout', a usage error that stopped the chain before the delay was
  ever reached; and 'timeout' ends every wait it cuts short with 124, which skipped what a '&&' chained
  after it. A delay of none is a command that succeeds at once, and the others are negated to 0.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.TIME_RELATED_ATTACK, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    settings.TARGET_OS, settings.TIME_RELATED_ATTACK = settings.OS.UNIX, True

  def tearDown(self):
    settings.TARGET_OS, settings.TIME_RELATED_ATTACK, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = self._state

  def _tamper(self, payload):
    from src.tamper.timing.generic import sleep2timeout
    return sleep2timeout.tamper(payload)

  def test_a_delay_of_none_is_never_a_bare_timeout(self):
    self.assertEqual("&true&&[ 1 ]&&! timeout 5 ping localhost&&:", self._tamper("&sleep 0&&[ 1 ]&&sleep 5&&:"))

  def test_the_last_command_of_a_pipeline_is_not_negated(self):
    self.assertEqual("|[ 6 -ne 6 ]||true|timeout 5 ping localhost", self._tamper("|[ 6 -ne 6 ]||sleep 0|sleep 5"))

  def test_a_scaled_delay_is_negated_too(self):
    self.assertEqual(";! timeout $((5*(6==${#X}))).01 ping localhost;", self._tamper(";sleep $((5*(6==${#X})));"))

  def test_a_scaled_delay_comparing_a_command_substitution_is_rewritten(self):
    self.assertEqual("&! timeout $((5*(6==$(printf 6)))).01 ping localhost&", self._tamper("&sleep $((5*(6==$(printf 6))))&"))

  def test_no_builder_leaves_a_sleep_behind(self):
    from src.core.techniques.time_based import tb_payloads as tb
    from src.core.techniques.tempfile_based import tfb_payloads as tfb
    builders = (lambda s: tb.decision(s, "QZTAGX", 6, 5, "GET"), lambda s: tb.condition_check(s, "[ 1 -eq 1 ]", 5, "GET"),
                lambda s: tb.cmd_execution(s, "id", 6, 5, "GET"), lambda s: tb.get_length(s, "id", 6, 5, "GET"),
                lambda s: tb.get_char(s, "id", 1, 97, 5, "GET"), lambda s: tfb.decision(s, 1, "QZTAGX", "/tmp/o.txt", 5, "GET"),
                lambda s: tfb.condition_check(s, "[ 1 -eq 1 ]", 5, "GET"), lambda s: tfb.cmd_execution(s, "id", 3, "/tmp/o.txt", 5, "GET"),
                lambda s: tfb.get_char(s, "/tmp/o.txt", 1, 97, 5, "GET"))
    left = []
    for prefix, suffix in (("$(", ")"), (settings.BACKTICK_SUBSTITUTION, settings.BACKTICK_SUBSTITUTION)):
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = prefix, suffix
      for number, build in enumerate(builders):
        for separator in (";", "&", "&&", "|", "||", "\n"):
          if re.search(r"(?<![.\w])sleep(?!\w)", self._tamper(build(separator))):
            left.append((prefix, number, separator))
    self.assertEqual([], left)

  def test_the_negation_keeps_a_gap_the_shell_reads_under_ifs(self):
    from src.core.controller import checks
    written = checks.tamper_outside_quoted_text(self._tamper(";sleep 10;"), lambda part: checks.tamper_blanks(part, "${IFS}"))
    self.assertEqual(";!\ttimeout${IFS}10${IFS}ping${IFS}localhost;", written)

  @unittest.skipUnless(os.path.exists("/bin/sh") and shutil.which("timeout") and shutil.which("ping"), "needs sh, timeout and ping")
  def test_a_chain_after_the_delay_still_runs(self):
    import time, tempfile
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    work = tempfile.mkdtemp(prefix="commix-timeout-")
    self.addCleanup(shutil.rmtree, work, True)
    target = os.path.join(work, "o.txt")
    def run(payload):
      started = time.time()
      subprocess.run(["/bin/sh", "-c", "echo 127.0.0.1" + self._tamper(payload)], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
      return time.time() - started
    self.assertGreaterEqual(run(tb_payloads.decision("&&", "QZTAGX", 6, 1, "GET")), 0.9)
    self.assertLess(run(tb_payloads.decision("&&", "QZTAGX", 7, 1, "GET")), 0.6)
    self.assertGreaterEqual(run(tfb_payloads.cmd_execution("&&", "printf abc", 3, target, 1, "GET")), 0.9)
    with open(target) as handle:
      self.assertEqual(["97", "98", "99"], handle.read().split())


class AScriptThatCannotBeImportedEndsTheRun(_FromTheSameState):
  """
  A script announced as loaded and then left out, because it failed to import, tests the target
  without it while the run says otherwise.
  """
  def setUp(self):
    from src.core.parse import cmdline as menu
    self._menu = menu
    self._state = (menu.options.tamper, list(settings.MULTI_ENCODED_PAYLOAD), list(settings.AUTO_TAMPER))
    self._printed = []
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: self._printed.append(str(text))
    self._import = importlib.import_module

  def tearDown(self):
    importlib.import_module = self._import
    settings.print_data_to_stdout = self._print
    self._menu.options.tamper, settings.MULTI_ENCODED_PAYLOAD[:], settings.AUTO_TAMPER[:] = self._state

  def test_an_import_error_is_said_and_ends_the_run(self):
    from src.core.controller import checks
    def broken(name, *args, **kwargs):
      if name.startswith("src.tamper."):
        raise ImportError("No module named 'missing'")
      return self._import(name, *args, **kwargs)
    importlib.import_module = broken
    self._menu.options.tamper = "space2ifs"
    del settings.AUTO_TAMPER[:]
    self.assertRaises(SystemExit, checks.tamper_scripts, False)
    self.assertIn("'space2ifs'", "".join(self._printed))

class TheTamperOrderIsAskedOnlyOfWhatTheUserNamed(_FromTheSameState):
  """
  The retry passes adopt their scripts one at a time, each behind the last, and the order that
  leaves is the run's own to settle - asking about it put a question to the user about scripts they
  never named, three times a parameter. Their own '--tamper' order is asked about once per run.
  """
  def setUp(self):
    import copy
    from src.core.controller import checks
    from src.core.parse import cmdline as menu
    self.checks, self.menu = checks, menu
    self._settings = {}
    for name, value in vars(settings).items():
      if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)):
        self._settings[name] = copy.deepcopy(value)
    self._options = (menu.options.tamper, menu.options.eval_sink, menu.options.interpreter, menu.options.batch)
    self._read_input, self._print = checks.common.read_input, settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: None
    settings.TARGET_OS, settings.EVAL_BASED_STATE, settings.LOAD_SESSION = settings.OS.UNIX, None, False
    settings.AUTO_TAMPER, settings.MULTI_ENCODED_PAYLOAD, settings.TAMPER_ORDER_CHOICE = [], [], None
    menu.options.eval_sink = menu.options.interpreter = menu.options.tamper = None
    menu.options.batch = False
    self.asked = []
    self.answer = "Y"
    def read_input(message, default=None, check_batch=True):
      self.asked.append(message)
      return self.answer
    checks.common.read_input = read_input

  def tearDown(self):
    self.checks.common.read_input, settings.print_data_to_stdout = self._read_input, self._print
    (self.menu.options.tamper, self.menu.options.eval_sink, self.menu.options.interpreter, self.menu.options.batch) = self._options
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def test_the_retry_passes_adopting_their_scripts_ask_nothing(self):
    for name in ("space2ifs", "space2htab", "dashlesstest", "printf2echo", "backticks"):
      settings.AUTO_TAMPER.append(name)
      self.checks.tamper_scripts(False)
    self.assertEqual([], self.asked)
    self.assertEqual(["backticks", "dashlesstest", "printf2echo", "space2ifs", "space2htab"], settings.MULTI_ENCODED_PAYLOAD)

  def test_a_mixed_order_of_the_users_own_is_asked_about_once_and_kept_when_refused(self):
    self.menu.options.tamper, self.answer = "space2htab,backticks", "n"
    for _ in range(3):
      self.checks.tamper_scripts(False)
    self.assertEqual(1, len(self.asked))
    self.assertEqual(["space2htab", "backticks"], settings.MULTI_ENCODED_PAYLOAD)

  def test_a_mixed_order_of_the_users_own_is_resolved_when_accepted(self):
    self.menu.options.tamper = "space2htab,backticks"
    for _ in range(3):
      self.checks.tamper_scripts(False)
    self.assertEqual(1, len(self.asked))
    self.assertEqual(["backticks", "space2htab"], settings.MULTI_ENCODED_PAYLOAD)


class ACommandWithNoLettersIsReadBackByPhpAsItWas(_FromTheSameState):
  """
  The letters of a backtick-run command were written as octal escapes and then escaped again for the
  operator, so PHP read each escape as a backslash and three digits and the shell ran digits: no
  payload of the script ever reached the target as a command.
  """
  def setUp(self):
    self.grammar = settings.EVAL_GRAMMAR
    settings.EVAL_GRAMMAR = importlib.import_module("src.core.eval.grammars.php")

  def tearDown(self):
    settings.EVAL_GRAMMAR = self.grammar

  # What PHP hands the shell from a backtick string: the escapes of a double-quoted string decoded.
  def _read_by_php(self, text):
    return re.sub(r"\\([0-7]{1,3}|.)", lambda _: chr(int(_.group(1), 8)) if _.group(1)[0] in "01234567" else _.group(1), text)

  def test_the_shell_gets_the_command_and_the_request_no_letter(self):
    from src.tamper.eval.php import phpnoletters
    for command in ("echo ABC", "printf %s\\40 X$((1+2))", "cat /etc/passwd"):
      with self.subTest(command=command):
        tampered = phpnoletters.tamper("___.`" + settings.EVAL_GRAMMAR.backticked(command) + "`")
        self.assertIsNone(re.search(r"[A-Za-z]", tampered), tampered)
        inside = re.search(r"`((?:[^`\\]|\\.)*)`", tampered).group(1)
        self.assertEqual(command, self._read_by_php(inside))

  def test_a_boolean_question_keeps_no_letter(self):
    from src.tamper.eval.php import phpnoletters
    # The shape the boolean read asks a length with, its 'chr(10)' a call like the ones around it.
    tampered = phpnoletters.tamper("___${exec(((strlen(rtrim(`echo ABC`, chr(10)))==3)?\"\":exit()))}")
    self.assertIsNone(re.search(r"[A-Za-z]", tampered), tampered)

  def test_an_escaped_backtick_of_the_command_does_not_end_it(self):
    from src.tamper.eval.php import phpnoletters
    tampered = phpnoletters.tamper("___.[exec(`echo \\` X)`)]")
    self.assertIsNone(re.search(r"[A-Za-z]", tampered), tampered)
    # The call closes after the command, not at the ')' the command prints.
    self.assertTrue(tampered.endswith("`)][1]]"), tampered)


class ThePrintIsEndedOnlyWhereAStatementCanBe(_FromTheSameState):
  """
  The rebuilt print ended with ';' everywhere, which is a statement's end - inside an expression that
  end came before the expression was finished, and PHP refused the whole payload.
  """
  def setUp(self):
    self.grammar = settings.EVAL_GRAMMAR
    settings.EVAL_GRAMMAR = importlib.import_module("src.core.eval.grammars.php")

  def tearDown(self):
    settings.EVAL_GRAMMAR = self.grammar

  def _tampered(self, before, after):
    from src.tamper.eval.php import phpnoletters
    from src.core.eval.payloads import classic
    return phpnoletters.tamper(before + classic.cmd_execution("", "TAGX", "echo HI") + after)

  def test_an_expression_is_not_ended_by_a_semicolon(self):
    for before, after in (("{${", "}}"), ("'.", ".'"), (".", "."), ("\".", "\"."), ("", ".")):
      with self.subTest(before=before, after=after):
        tampered = self._tampered(before, after)
        self.assertFalse(tampered.endswith(";" + after), tampered)
        self.assertNotIn(";" + after, tampered)

  def test_a_bare_statement_is_still_ended_by_a_semicolon(self):
    from src.tamper.eval.php import phpnoletters
    tampered = phpnoletters.tamper(settings.EVAL_GRAMMAR.print_statement("", ["echo ABC"]))
    self.assertTrue(tampered.endswith(";") or tampered.endswith("));"), tampered)
    self.assertNotIn(")\n;", tampered)

  def test_a_statement_with_a_separator_keeps_its_semicolon(self):
    from src.tamper.eval.php import phpnoletters
    from src.core.eval.payloads import classic
    tampered = phpnoletters.tamper(classic.cmd_execution(";", "TAGX", "echo HI"))
    self.assertTrue(tampered.endswith("][1];;"), tampered)

class TheCommandComesOutAsTheShellWouldRunIt(_FromTheSameState):
  """
  A script may hide the command and never change what it does. Each payload is run by a real shell,
  beside the command itself, over the shell syntax a user's command may hold.
  """
  TAG = "TMPTAG"
  COMMANDS = ("echo $HOME", 'echo "it is $HOME"', "x=tea; echo $x ${x}s", "echo one two | awk '{print $2}'",
              "A=1 sh -c 'echo $A'", "if [ -d /etc ]; then echo yes; else echo no; fi", "echo end >/dev/null 2>&1; echo $?",
              "echo b;echo c", "(echo a; echo b)", "echo $((6*7)); y=3; echo $((y*2))",
              'for f in one two; do echo "$f-x"; done | sort -r', "printf '%s|' \"it's\" fine",
              'grep -c "root" /etc/passwd 2>/dev/null', "cat < /etc/shells | head -1")
  SCRIPTS = ("singlequotes", "doublequotes", "backslashes", "dollaratsigns", "dollarstars", "uninitializedvariable",
             "cmd2var", "cmd2wildcard", "rev", "ansiquote", "ansiquoteoctal", "printfoctal", "space2brace")

  def setUp(self):
    self._printed, settings.print_data_to_stdout = settings.print_data_to_stdout, lambda text: None

  def tearDown(self):
    settings.print_data_to_stdout = self._printed

  def _answer(self, shell, command, rewrite, name=None):
    from src.core.techniques.results_based import rb_payloads
    stage(";", command=command, rev=name == "rev")
    settings.TAMPER_SCRIPTS.update((_, _ == name) for _ in settings.TAMPER_SCRIPTS)
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    payload = rb_payloads.cmd_execution(";", self.TAG, command)
    settings.RAW_PAYLOAD = payload
    written = rewrite(payload)
    out = subprocess.run([shell, "-c", "echo x" + written], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                         stdin=subprocess.DEVNULL, timeout=10).stdout.decode()
    found = re.search(self.TAG * 2 + "(.*?)" + self.TAG * 2, out, re.S)
    return payload, written, found and " ".join(found.group(1).split())

  def _expected(self, shell, command):
    return " ".join(subprocess.run([shell, "-c", command], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode().split())

  @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
  def test_every_script_leaves_what_the_command_prints(self):
    modules = tamper_modules()
    for name in self.SCRIPTS:
      for command in self.COMMANDS:
        with self.subTest(script=name, command=command):
          self.assertEqual(self._expected("/bin/bash", command), self._answer("/bin/bash", command, modules[name].tamper, name)[2])

  # A payload left as it was passes the test above and hides nothing.
  def test_a_plain_command_is_still_hidden(self):
    modules = tamper_modules()
    for name in self.SCRIPTS:
      with self.subTest(script=name):
        payload, written, _ = self._answer("/bin/sh", "cat /etc/shells", modules[name].tamper, name)
        self.assertNotEqual(payload, written)
        self.assertNotIn("cat /etc/shells", written)

  def test_a_word_beside_a_variable_is_still_hidden(self):
    modules = tamper_modules()
    for name in ("singlequotes", "doublequotes", "backslashes", "dollaratsigns", "dollarstars", "uninitializedvariable"):
      with self.subTest(script=name):
        written = self._answer("/bin/sh", "x=1; printf $x", modules[name].tamper, name)[1]
        self.assertIn("$x", written)
        self.assertNotIn("printf $x", written)

  # Two single quotes inside double ones are characters, and what stands between them is code.
  def test_a_substitution_between_two_apostrophes_is_still_hidden(self):
    from src.tamper.quoting.posix import ansiquote
    written = self._answer("/bin/sh", "echo \"it's $(whoami) isn't\"", ansiquote.tamper, "ansiquote")[1]
    self.assertNotIn("whoami", written)
    self.assertIn("it's ", written)

  def test_an_expanded_blank_is_a_gap_wherever_it_stands(self):
    from src.core.controller import checks
    for shell in [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/ksh") if os.path.exists(_)]:
      for blank in ("${IFS}", "$IFS$9"):
        rewrite = lambda payload: checks.tamper_outside_quoted_text(payload, lambda part: checks.tamper_blanks(part, blank))
        for command in self.COMMANDS:
          with self.subTest(shell=shell, blank=blank, command=command):
            _, written, answer = self._answer(shell, command, rewrite)
            self.assertEqual(self._expected(shell, command), answer)
            self.assertIn(blank, written)

  SHAPES = ("echo a > /dev/null; echo b", "cat < /etc/shells | head -1", "echo a; (echo b; echo c)", "(echo b; echo a) | sort",
            "ls /nonexistent-x 2>&1 | wc -l", "< /etc/shells head -1", "echo a >&2; echo b", "echo $( (echo a) )", "cat << EOF\nhi\nEOF",
            "true && y=5 && echo $y", "cat <  /etc/shells |  head -1", "echo $((3 > 2)) $((1 < 2 && 5)) $((2 * (1 + 2)))",
            "env A=1 sh -c 'echo $A'", "{ echo b; echo a; } | sort", "f () { echo in; }; f", "(echo a) > /dev/null; echo b",
            "for i in 2 1; do echo $i; done | sort", "while read x; do echo $x; done < /etc/shells", "case a in (a) echo hit ;; esac",
            "echo a | (cat; echo b)", "true & (echo c)", "printf '%s ' \"a\" y=3 'b'", "echo a 2> /dev/null > /dev/null; echo b")

  def test_every_shape_of_a_command_is_read_with_the_gap_that_stands_there(self):
    from src.core.controller import checks
    for shell in [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/ksh") if os.path.exists(_)]:
      for blank in ("${IFS}", "$IFS$9"):
        for command in self.SHAPES:
          with self.subTest(shell=shell, blank=blank, command=command):
            written = checks.tamper_outside_quoted_text(command, lambda part: checks.tamper_blanks(part, blank))
            self.assertNotIn(" ", re.sub("'[^']*'", "", written))
            self.assertEqual(self._expected(shell, command), self._expected(shell, written), written)

  @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
  def test_a_substitution_read_as_a_file_keeps_its_gap(self):
    from src.core.controller import checks
    for command in ("cat < <(echo a)", "echo a &> /dev/null; echo b"):
      written = checks.tamper_blanks(command, "${IFS}")
      self.assertEqual(self._expected("/bin/bash", command), self._expected("/bin/bash", written), written)

  # A target that takes the space away often takes the tab as well: one goes in only where a gap has to.
  def test_a_tab_is_written_only_where_nothing_else_does(self):
    from src.core.controller import checks
    for command in ("echo a > /dev/null; echo b", "cat < /etc/shells | head -1", "echo a; (echo b; echo c)", "(echo b; echo a) | sort",
                    "echo $((6*7)); y=3; echo $((y*2))", "env A=1 sh -c 'echo $A'", "echo a >&2; echo b", "echo $((2 * (1 + 2)))",
                    "true && y=5 && echo $y", "(echo a) > /dev/null; echo b", "tar cf /tmp/x of=y /etc"):
      with self.subTest(command=command):
        self.assertNotIn("\t", checks.tamper_blanks(command, "${IFS}"))
    self.assertEqual("ls${IFS}/x\t2>&1|${IFS}wc${IFS}-l", checks.tamper_blanks("ls /x 2>&1 | wc -l", "${IFS}"))

  # What rewrites the command finds it there with a gap left out.
  def test_a_command_written_with_a_gap_left_out_is_still_found(self):
    from src.core.controller import checks
    settings.WHITESPACES = ["${IFS}"]
    for command in ("echo a; y=3; echo $y", "cat < /etc/shells |  head -1", "(echo a) | sort"):
      settings.USER_APPLIED_CMD = command
      written = checks.tamper_blanks(command, "${IFS}")
      self.assertEqual(written, checks.command_in("$(" + written + ")").group(0))
    settings.USER_APPLIED_CMD = "echo a b"
    self.assertIsNone(checks.command_in("$(echo${IFS}ab)"))

  def test_a_command_it_cannot_carry_is_named(self):
    from src.tamper.obfuscation.posix import cmd2var, rev
    said = []
    kept, settings.print_once = settings.print_once, said.append
    try:
      self._answer("/bin/sh", "x=1; echo $x", rev.tamper, "rev")
      self._answer("/bin/sh", "x=1; echo $x", cmd2var.tamper, "cmd2var")
    finally:
      settings.print_once = kept
    self.assertTrue(any("rev.py" in _ and "x=1; echo $x" in _ for _ in said), said)
    self.assertTrue(any("cmd2var.py" in _ and "x=1; echo $x" in _ for _ in said), said)

  # A shell that keeps to the standard looks up no wildcard in the name of a redirected file.
  def test_the_file_of_a_redirection_is_left_as_written(self):
    from src.tamper.obfuscation.posix import cmd2wildcard
    written = self._answer("/bin/sh", "cat /etc/shells >/dev/null 2> /dev/null", cmd2wildcard.tamper, "cmd2wildcard")[1]
    self.assertIn(">/dev/null 2> /dev/null", written)
    self.assertNotIn("/etc/shells", written)

class TheBooleanPayloadsNameTheirCommand(_FromTheSameState):
  """
  The scripts that rewrite the command look for the one a payload was built around. A payload that
  does not say which one that is goes out with the command in the open.
  """
  def test_the_command_is_hidden_in_a_length_and_in_a_byte(self):
    from src.core.techniques.boolean_based import bb_payloads
    modules = tamper_modules()
    for name in ("cmd2var", "cmd2wildcard", "rev"):
      for build in (lambda: bb_payloads.get_length(";", "cat /etc/shells", 5), lambda: bb_payloads.get_char(";", "cat /etc/shells", 1, 65)):
        with self.subTest(script=name):
          stage(";", command="")
          settings.TAMPER_SCRIPTS.update((_, _ == name) for _ in settings.TAMPER_SCRIPTS)
          payload = build()
          settings.RAW_PAYLOAD = payload
          self.assertIn("cat /etc/shells", payload)
          self.assertNotIn("cat /etc/shells", modules[name].tamper(payload))
