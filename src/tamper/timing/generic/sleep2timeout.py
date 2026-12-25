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

import re
from src.utils import settings
from src.core.controller import checks

"""
About: Replaces 'sleep' with 'timeout' command in a given payload.
  * Regarding Unix-like target(s), it replaces the 'sleep XX' command with 'timeout XX ping localhost'.
  * Regarding windows target(s), it replaces the 'powershell.exe -InputFormat none Start-Sleep -s XX' command with 'timeout XX'.
Notes: This tamper script works against all targets.
"""

__tamper__ = "sleep2timeout"
__priority__ = settings.PRIORITY.NORMAL

# Why this script cannot be applied to the target at hand, or nothing where it can.
def dependencies():
  return checks.tamper_dep_time_related_only(__tamper__)

if not settings.TAMPER_SCRIPTS[__tamper__]:
  settings.TAMPER_SCRIPTS[__tamper__] = True

# Wait with 'timeout' or 'ping' where the payload waited with 'sleep'.
def tamper(payload):
  # The rewrite itself, keeping the delay the payload asked for.
  def sleep_to_timeout_ping(payload):
    whitespace = checks.current_whitespace()
    # Matched however the gap is spelled where this reads it, and written with the run's own.
    gap = checks.tamper_blank_pattern()
    if settings.TARGET_OS != settings.OS.WINDOWS:
      # Ended the way 'sleep' ends, with 0: 'timeout' answers 124 for the wait it cut short, which stops a '&&' after it. A pipe's last command cannot be negated, and nothing reads its status.
      def waited(text, start, delay):
        before = text[:start].rstrip()
        negation = "" if before.endswith("|") and not before.endswith("||") else "!" + settings.SINGLE_WHITESPACE
        return negation + "timeout" + whitespace + delay + whitespace + "ping" + whitespace + "localhost"
      # A scaled delay is read to the parenthesis that closes it, since what it compares can hold a command substitution of its own.
      def scaled(payload):
        written, at = "", 0
        for match in re.finditer(r"sleep" + gap + r"(?=\$\(\(\d+\*\()", payload):
          if match.start() < at:
            continue
          depth, end = 0, match.end() + 1
          while end < len(payload):
            depth += {"(": 1, ")": -1}.get(payload[end], 0)
            end += 1
            if depth == 0:
              break
          if depth:
            continue
          written += payload[at:match.start()] + waited(payload, match.start(), payload[match.end():end] + ".01")
          at = end
        return written + payload[at:]
      payload = scaled(payload)
      # A delay of none has nothing to wait for, and a bare 'timeout' is a usage error that stops the chain: it is a command that succeeds at once.
      payload = re.sub(r"sleep" + gap + r"([1-9]\d+|[0-9])(?![\d.])", lambda x: "true" if x.group(1) == "0" else waited(x.string, x.start(), x.group(1)), payload)
    else:
      payload = re.sub(r"powershell\.exe" + gap + r"-InputFormat" + gap + r"none" + gap + r"Start-Sleep" + gap + r"-s",
                       "timeout", payload)
    return payload
  if not settings.TIME_RELATED_ATTACK:
    return payload
  return sleep_to_timeout_ping(payload)

# eof
