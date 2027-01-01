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
import sys
import glob
import importlib
import re

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.argv = ["commix.py"]

from src.utils import settings

"""
What the settings and the options were, to be put back once the tests that change them are done.
"""
def kept_state():
  from src.core.parse import cmdline as menu
  def copied(value):
    try:
      return copy.deepcopy(value)
    except TypeError:
      return value
  kept = [(scope, dict((name, copied(value)) for name, value in vars(scope).items() if scope is menu.options or name.lstrip("_").isupper())) for scope in (settings, menu.options)]
  def restore():
    for scope, values in kept:
      vars(scope).update((name, copied(value)) for name, value in values.items())
  return restore

# Every separator a payload can be built on, and the ones awk reads between its own statements.
SEPARATORS = (";", "&", "&&", settings.END_LINE.LF)

"""
Put the globals a tamper script reads into a known state, as a run reaches the exploitation phase
with a command of the user's own and one separator already proved.
"""
def stage(separator, command="echo Hello", target_os=None, rev=False, whitespace=None):
  settings.TARGET_OS = target_os or settings.OS.UNIX
  settings.WHITESPACES = [whitespace or settings.SINGLE_WHITESPACE]
  settings.EXPLOITATION_PHASE = True
  settings.TIME_RELATED_ATTACK = True
  settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = "$(", ")"
  settings.USER_APPLIED_CMD = command
  settings.CHECKING_PARAMETER = "P"
  settings.CONFIRMED_BOUNDARY = {"P": ("", "", separator, settings.WHITESPACES[0])}
  settings.TAMPER_SCRIPTS["rev"] = rev
  payload = "AAA" + separator + command + separator
  settings.RAW_PAYLOAD = payload
  return payload

"""
Every tamper script, by the name it is asked for, paired with its imported module.
"""
def tamper_modules():
  modules = {}
  root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
  for script in sorted(glob.glob(os.path.join(root, "src", "tamper", "**", "*.py"), recursive=True)):
    name = os.path.basename(script)[:-len(".py")]
    if name == "__init__":
      continue
    relative = os.path.relpath(script, root)[:-len(".py")].replace(os.sep, ".")
    try:
      modules[name] = importlib.import_module(relative)
    except Exception:
      continue
  return modules

"""
The separators a string carries, counted so that '&&' is not read as two '&'.
"""
def separators_in(text):
  counts, rest = {}, text
  for separator in ("&&", "||"):
    counts[separator] = rest.count(separator)
    rest = rest.replace(separator, "")
  for separator in (";", "&", "|"):
    counts[separator] = rest.count(separator)
  return counts

"""
The command-separator families a payload carries where the target's shell reads them as separators.
Read by a lexer rather than by counting characters: quoted text, arithmetic, redirections and comments
carry none, while a child shell's script and a cmd.exe child's command are read as the shell they run in.
"""
CHILD_SHELL = re.compile(r"(?:^|[\s;&|(])(?:sh|bash|dash|ksh|zsh)\s+-c\s*$")

FAMILIES = {";": "semicolon", "&": "ampersand", "&&": "ampersand", "|": "pipe", "||": "pipe",
            "\n": "newline", "\r\n": "newline"}

# A POSIX shell: separators in unquoted text and in every command substitution, at any depth.
def posix_families(text):
  found = set()
  _posix_scan(text, 0, found, None)
  return found

"""
Scan from 'i' until the closing token of the context ('end'): None for the whole text, ')' for '$( )',
'`' for backticks. Returns the index just past the closing token.
"""
def _posix_scan(text, i, found, end):
  depth = 0
  word_start = True
  while i < len(text):
    c = text[i]
    two = text[i:i + 2]
    if c == "\\":
      i += 2
      word_start = False
      continue
    if end == "`" and c == "`":
      return i + 1
    if end == ")" and c == ")" and depth == 0:
      return i + 1
    if c == "'":
      close = text.find("'", i + 1)
      close = len(text) if close < 0 else close
      # A script handed to a child shell with '-c' is read as that shell reads it.
      if CHILD_SHELL.search(text[:i]):
        _posix_scan(text[i + 1:close], 0, found, None)
      i = close + 1
      word_start = False
      continue
    if c == "\"":
      i = _posix_double_quoted(text, i + 1, found)
      word_start = False
      continue
    if text.startswith("$((", i):
      i = _posix_arithmetic(text, i + 3, found)
      word_start = False
      continue
    if two == "$(":
      i = _posix_scan(text, i + 2, found, ")")
      word_start = False
      continue
    if c == "`":
      i = _posix_scan(text, i + 1, found, "`")
      word_start = False
      continue
    if c == "#" and word_start:
      # A comment runs to the end of the line, and what it holds is never run.
      close = text.find("\n", i)
      if close < 0:
        return len(text)
      i = close
      continue
    if c == "(":
      depth += 1
    elif c == ")":
      depth -= 1
    if two in ("&&", "||"):
      found.add(FAMILIES[two])
      i += 2
      word_start = True
      continue
    if c == "&":
      # '>&', '<&' and '&>' redirect a descriptor, they do not chain anything.
      if (i > 0 and text[i - 1] in "<>") or text[i + 1:i + 2] == ">":
        i += 1
        continue
      found.add(FAMILIES[c])
      i += 1
      word_start = True
      continue
    if c == "|":
      # '>|' is a redirection that overwrites a file.
      if i > 0 and text[i - 1] == ">":
        i += 1
        continue
      found.add(FAMILIES[c])
      i += 1
      word_start = True
      continue
    if c in (";", "\n"):
      found.add(FAMILIES[c])
      i += 1
      word_start = True
      continue
    word_start = c in " \t\r("
    i += 1
  return i

# Inside double quotes only command substitutions are read as commands.
def _posix_double_quoted(text, i, found):
  while i < len(text):
    c = text[i]
    if c == "\\":
      i += 2
      continue
    if c == "\"":
      return i + 1
    if text.startswith("$((", i):
      i = _posix_arithmetic(text, i + 3, found)
      continue
    if text[i:i + 2] == "$(":
      i = _posix_scan(text, i + 2, found, ")")
      continue
    if c == "`":
      i = _posix_scan(text, i + 1, found, "`")
      continue
    i += 1
  return i

# Arithmetic reads '&', '|', '&&' and '||' as operators; only its command substitutions run commands.
def _posix_arithmetic(text, i, found):
  depth = 0
  while i < len(text):
    if text.startswith("$((", i):
      i = _posix_arithmetic(text, i + 3, found)
      continue
    if text[i:i + 2] == "$(":
      i = _posix_scan(text, i + 2, found, ")")
      continue
    if text[i] == "(":
      depth += 1
    elif text[i] == ")":
      if depth == 0 and text[i:i + 2] == "))":
        return i + 2
      depth -= 1
    i += 1
  return i

"""
cmd.exe: '&', '|' and a newline outside quotes, and the same inside a command a child cmd.exe is
handed - 'cmd /c "..."', 'for /f ... in ('...')' and Python's 'os.system()'/'os.popen()'. ';' is
never a separator to cmd.exe, and a quoted program of another interpreter is its own syntax.
"""
def windows_families(text):
  found = set()
  _windows_scan(text, found)
  return found

def _windows_scan(text, found):
  i, quoted, quote_start = 0, False, 0
  lowered = text.lower()
  while i < len(text):
    c = text[i]
    if quoted:
      if c == "\"":
        quoted = False
        inner = text[quote_start:i]
        before = lowered[:quote_start - 1].rstrip()
        if before.endswith("/c") or before.endswith("/k"):
          _windows_scan(inner, found)
        else:
          _windows_child_commands(inner, found)
      i += 1
      continue
    if c == "^":
      i += 2
      continue
    if c == "\"":
      quoted, quote_start = True, i + 1
      i += 1
      continue
    if lowered.startswith(" in ('", i):
      close = text.find("')", i + 6)
      close = len(text) if close < 0 else close
      _windows_scan(text[i + 6:close].replace("^", ""), found)
      i = close + 2
      continue
    two = text[i:i + 2]
    if two in ("&&", "||"):
      found.add(FAMILIES[two])
      i += 2
      continue
    if c == "&":
      if (i > 0 and text[i - 1] in "<>") or text[i + 1:i + 2] == ">":
        i += 1
        continue
      found.add(FAMILIES[c])
    elif c == "|":
      found.add(FAMILIES[c])
    elif c == "\n":
      found.add(FAMILIES[c])
    i += 1

# A command an interpreter hands to cmd.exe from inside its own program.
def _windows_child_commands(program, found):
  for call in (".system('", ".popen('"):
    start = program.find(call)
    while start >= 0:
      begin = start + len(call)
      close = program.find("')", begin)
      close = len(program) if close < 0 else close
      _windows_scan(program[begin:close], found)
      start = program.find(call, close)
