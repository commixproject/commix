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

import random
import string
from src.utils import settings
from src.core.controller import checks

"""
About: Adds (randomly generated) uninitialized bash variables between the characters of each command
       in a given payload.
Notes: This tamper script works against target(s) with a POSIX shell.
Reference: https://www.secjuice.com/web-application-firewall-waf-evasion/
"""

__tamper__ = "uninitializedvariable"
__priority__ = settings.PRIORITY.LOW

# Why this script cannot be applied to the target at hand, or nothing where it can.
def dependencies():
  return checks.tamper_dep_eval_incompatible(__tamper__) or checks.tamper_dep_unix_only(__tamper__)

# The variable is named once for the whole run, so every payload carries the same one.
obf_char = "${" + ''.join(random.choice(string.ascii_uppercase) for _ in range(2)) + "}"

if not settings.TAMPER_SCRIPTS[__tamper__]:
  settings.TAMPER_SCRIPTS[__tamper__] = True


# Put an unset variable between the characters, which the shell expands to nothing.
def tamper(payload):
  # A target settled as Windows after this script was accepted: 'cmd.exe' expands no variable written this way.
  if settings.TARGET_OS == settings.OS.WINDOWS:
    return payload
  return checks.interleave_char_tamper(payload, obf_char)

# eof
