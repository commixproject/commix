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

import re

NAME = "ruby"

# The same name as it is written out to the user, where the switch's own spelling would read wrong.
LABEL = "Ruby"

"""
A constant whose value says at once that code was evaluated, and which build evaluated it.

RUBY_DESCRIPTION carries the same shape as Python's 'sys.version' - the version, a revision in
parentheses, the platform in brackets - so the one regex below reads either.
"""
PROBE = "RUBY_DESCRIPTION"

# The probe on its own, and coerced to a string where the bare constant is not rendered as one.
PROBE_FUNCTIONS = ["" + PROBE + "",
  PROBE + ".to_s",
  PROBE + ".inspect"
]

# The same probes broken into the string being evaluated, one boundary per row - each row pairing a
# prefix with the suffix that closes it, the way the boundaries below are paired.
PROBE_PAYLOADS = [
  [x for x in PROBE_FUNCTIONS],
  ["+" + x for x in PROBE_FUNCTIONS],
  ["'+" + x + "+'" for x in PROBE_FUNCTIONS],
  ["\"+" + x + "+\"" for x in PROBE_FUNCTIONS],
  ["')+" + x + "+('" for x in PROBE_FUNCTIONS]
]

PROBE_PAYLOADS = [x for payload in PROBE_PAYLOADS for x in payload]

# What the probe's own value looks like coming back, and the complaints that say a payload reached
# an evaluated string even where nothing was rendered.
PROBE_REGEX = r"(\d+\.\d+\.\d+[^\s\]]*)\s*\([^)]*\)\s*\[[^\]]+\]"
WARNINGS = ["(eval):", "(eval at ", "SyntaxError", "NameError", "NoMethodError", "in `eval'"]

"""
The language's own methods that run a command, widest first as the level rises.

Each is written as a bare name a payload can wrap in a call - the backtick operator '`cmd`' runs a
command too, and is reached through 'run()' below rather than named here, since it is not a call this
prefix scheme can wrap.
"""
EXECUTION_FUNCTIONS_LVL1 = ["system", "exec"]
EXECUTION_FUNCTIONS_LVL2 = EXECUTION_FUNCTIONS_LVL1 + ["Kernel.system", "IO.popen"]
EXECUTION_FUNCTIONS_LVL3 = EXECUTION_FUNCTIONS_LVL2 + ["Open3.capture2", "Open3.capture3", "instance_eval"]

# Breaking out of the evaluated string, and closing it again behind the payload.
SEPARATORS_LVL1 = [""]
SEPARATORS_LVL2 = SEPARATORS_LVL1 + ["\n"]
SEPARATORS_LVL3 = SEPARATORS_LVL2 + ["\r\n"]

# The whole value as the expression, concatenation onto a value that is already one, and
# concatenation out of a quoted string the value sits inside.
PREFIXES_LVL1 = ["", "+", "'+", "\"+"]
# Closing a call the value sits inside, and a further argument to one.
PREFIXES_LVL2 = PREFIXES_LVL1 + ["')+", "\")+", "',", "\","]
# Ending the statement outright, where the sink runs statements rather than an expression.
PREFIXES_LVL3 = PREFIXES_LVL2 + ["';", "\";", ";", ")", "']", "\"]", "'}", "\"}"]

SUFFIXES_LVL1 = ["", "+'", "+\""]
# Closing the call again, and commenting out whatever the application appends behind it.
SUFFIXES_LVL2 = SUFFIXES_LVL1 + ["+('", "+(\"", "#"]
SUFFIXES_LVL3 = SUFFIXES_LVL2 + ["'#", "\"#", ")#", "]#", "}#", ",'", ",\""]

# How one of the functions above is reached, as a prefix a payload is wrapped in.
def execution_prefix(function):
  return function + "("

"""
Wrap the shell commands a payload runs in what this language renders them with.

There is no statement here that writes to the response the way another language's print does: what
the application renders is the value of the expression it evaluated, so the commands' output is
concatenated and handed back as that value.
"""
def print_statement(separator, commands, chain=None):
  if separator == "":
    return "+".join(run(command) for command in commands)
  return run((chain or separator).join(commands))

"""
The expressions every payload is built out of, spelled the way this language spells them.

What a technique asks of a sink is the same whichever language is evaluating: run this, tell me how
long the answer is, tell me its Nth byte, wait this long if the answer is yes. Only the spelling
differs - so the techniques ask through the names below, and a language is added by writing them
again rather than by touching a payload.
"""

# Run a command and yield its output, through the backtick operator - which reads a command the
# same way a double-quoted string reads its own text, so nothing here needs a separate literal form.
# A string literal holding the given text. A single-quoted Ruby string interpolates nothing and
# recognises no escape but these two, so a '#{' or a backtick in the command stays what it is.
def _literal(text):
  return "'" + text.replace("\\", "\\\\").replace("'", "\\'") + "'"

"""
What the backtick operator reads out of the command it holds, and what each of those is written as
so the shell is handed the character instead.

As in the PHP grammar beside it, with this language's own interpolation in the place of the other's
variable: '#{...}' is read here, and a '#' is only the start of one before a brace - escaped all the
same, since the escape hands back the character either way and nothing has to work out which '#'
this is.
"""
BACKTICK_READS = ("\\", "`", "#")

# The command inside the operator, as the one holding it has to be written.
def backticked(cmd):
  for character in BACKTICK_READS:
    cmd = cmd.replace(character, "\\" + character)
  return cmd

# The command as it was written, out of the operator above.
def backtick_command(text):
  return re.sub(r"\\([\\`#])", r"\1", text)

# The operator and everything it holds, an escaped backtick of the command's own staying inside it.
BACKTICK_SPAN = r"`((?:[^`\\]|\\.)*)`"

def run(cmd):
  # As in the PHP grammar beside it, and for the same reason: a script rewriting this payload is
  # written around the operator below, so where one is in effect the command goes in that way -
  # written for what the interpreter reads out of it on the way through.
  from src.utils import settings
  if any(settings.TAMPER_SCRIPTS.values()):
    return "`" + backticked(cmd) + "`"
  return "IO.popen(" + _literal(cmd) + ").read"

# Read a file and yield its contents.
def read_file(path):
  return run("cat " + path)

"""
Drop the newlines an output ends with, so a length agrees with what a shell's own substitution
would report.

Whitespace of every kind taken off instead, an output ending in a space or a tab was reported
shorter than it is and came back without the part of it that said so: a command printing 'AB  '
was answered with 'AB', while the techniques reading their answer off a substitution handed back
all four characters. A substitution drops newlines and stops at the first byte that is not one -
a carriage return, among them - so that is what comes off here.
"""
def trim(expr):
  # Read as bytes before the pattern is put to it. What this language's own reader hands back is
  # tagged with the encoding the process was started in, US-ASCII on a target that names none, and a
  # pattern over a string carrying a byte that encoding cannot read raises rather than matching: an
  # output of three Greek letters took the whole payload down with it and came back as nothing at
  # all, where the same output read one byte at a time came back whole. Every byte sequence is a
  # valid one in ASCII-8BIT, which is what the length and the ordinals beside this already count.
  return "(" + expr + ").force_encoding(\"ASCII-8BIT\").sub(/\\n+\\z/, \"\")"

"""
How many bytes an expression is.

Counted off the bytes rather than off what this language calls its characters: a command printing
three Greek letters is six bytes and was reported as three, so the search asked about half of them
and the other half came back as nothing at all. Every other grammar here counts bytes, and the
ordinals the techniques read are byte ordinals, so the two have to agree on what a position is.
"""
def length(expr):
  return "(" + expr + ").bytesize"

"""
The ordinal of an expression's Nth byte, counting from zero.

Indexed rather than sliced: a single index answers 'nil' past the end, where a slice would answer an
empty string instead - itself a valid one-character result at the boundary, and not distinguishable
from "out of range" the way 'nil' is.
"""
def ordinal(expr, index):
  return "((" + expr + ").getbyte(" + str(index) + ") || 0)"

# An expression's value read as a number, for a command whose output is one - 'nil.to_i' and
# '"".to_i' both answer 0, so nothing further has to guard against either.
def to_number(expr):
  return "(" + expr + ").to_i"

# Wait for as long as the condition is true, and no time at all when it is false. A ternary rather
# than multiplying the delay by the condition, the way another language's grammar does it here -
# 'true' and 'false' are not numbers in this one, and cannot be multiplied by anything.
def delay(timesec, condition):
  return "sleep((" + condition + ") ? " + str(timesec) + " : 0)"

"""
Stop the page where the condition does not hold, so what comes back says which it was.
"""
def halt(condition):
  # Empty string rather than a number: the value is spliced into whatever the target was building,
  # and only a string leaves that expression intact for the page to render as it normally would.
  return "((" + condition + ") ? \"\" : exit)"

"""
Evaluate one expression and then another, within a single expression.

An array of the two, read back at its second element: both are evaluated, left to right, and the
value is the second one's. Concatenation is what the PHP grammar writes here, but this language
adds no Integer onto a String, and the second expression is as often a 'sleep' answering with one
as it is a string.
"""
def sequence(first, second):
  return "[" + first + "," + second + "][1]"

# The shell's comparison operators, as this language spells them.
COMPARISON = {"-le": "<=", "-ge": ">=", "-lt": "<", "-gt": ">", "-eq": "==", "-ne": "!="}

# What ends a statement, where the boundary being tested can carry one.
TERMINATOR = ";"

# eof
