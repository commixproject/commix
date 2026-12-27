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

import concurrent.futures
import gzip
import html
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.core.requests import requests
from src.core.techniques.boolean_based import bb_payloads
from src.core.techniques.time_based import tb_payloads
from src.thirdparty.six.moves import urllib as _urllib
from src.utils import settings

SHELLS = [_ for _ in (shutil.which(name) for name in ("dash", "bash", "ksh", "zsh")) if _]
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILLER = b"<html><body>page " + b"text " * 30


class _Page(object):
  """
  A page of the tests' own. 'answer' is given the value, its request and what a shell makes of the value,
  and hands back a status, the headers and the body.
  """
  def __init__(self, folder, answer, command="echo ", change=None, in_header=None):
    self.values, self.requests = [], []
    owner = self

    class Handler(BaseHTTPRequestHandler):
      protocol_version = "HTTP/1.1"

      def log_message(self, *args):
        pass

      def do_GET(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8") if length else ""
        value = _urllib.parse.parse_qs(_urllib.parse.urlparse(self.path).query, keep_blank_values=True).get("x", ["1"])[0]
        if in_header:
          value = self.headers.get(in_header, "")
        elif body.startswith("x="):
          value = _urllib.parse.parse_qs(body, keep_blank_values=True)["x"][0]
        elif body:
          found = re.search(r'<i x="([^"]*)"', body)
          value = html.unescape(found.group(1)) if found else "1"
        owner.requests.append((self.path, dict((k.lower(), v) for k, v in self.headers.items()), body))
        owner.values.append(value)

        def ran():
          asked = change(value) if change else value
          asked = command + asked if "%s" not in command else command % asked
          done = subprocess.run([SHELLS[0], "-c", asked], cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
          owner.status = done.returncode
          return done.stdout
        status, fields, page = answer(value, self, ran)
        self.send_response(status)
        for name, field in fields:
          self.send_header(name, field)
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

      do_POST = do_GET

    self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.server.daemon_threads = True
    threading.Thread(target=self.server.serve_forever, daemon=True).start()
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/page"

  def close(self):
    self.server.shutdown()
    self.server.server_close()


@unittest.skipUnless(SHELLS, "needs a POSIX shell")
class _Runs(unittest.TestCase):
  def setUp(self):
    self.folder = os.path.realpath(tempfile.mkdtemp(prefix="commix-page-"))
    self.addCleanup(shutil.rmtree, self.folder, True)

  def page(self, answer, **options):
    page = _Page(self.folder, answer, **options)
    self.addCleanup(page.close)
    return page

  def run_on(self, page, *options):
    target = ["--url=" + page.url + "?x=1"] if not [_ for _ in options if _.startswith(("--url", "-m"))] else []
    done = subprocess.run([sys.executable, "commix.py"] + target + ["--batch", "--offline", "--disable-coloring", "--time-sec=1",
                          "--output-dir=" + os.path.join(self.folder, "out")] + list(options), cwd=ROOT, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    return done.returncode, settings.strip_ansi_codes(done.stdout.decode("utf-8", "replace")).replace("\r", "\n")


# The page with what the command printed, answered with this status - for any value but the parameter's own, or for that too.
def _printed(status, always=False):
  return lambda value, request, ran: (status if always or value != "1" else 200, [("Content-Type", "text/html; charset=utf-8")], FILLER + ran() + b"</body></html>")


class AnErrorStatusIsReadAsThePage(_Runs):
  def test_where_only_a_payload_is_answered_with_it(self):
    for status in (400, 403, 404, 500):
      with self.subTest(status=status):
        page = self.page(_printed(status))
        _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502 a_b", "--ignore-session")
        self.assertIn("Execution output: '502 a_b'", said)
        # More where the status is one a protection answers with, which is what is tried first.
        self.assertLess(len(page.requests), 150 if status == 403 else 20)

  def test_in_the_encoding_and_the_compression_it_came_with(self):
    def greek(value, request, ran):
      return 500 if value != "1" else 200, [("Content-Type", "text/html; charset=iso-8859-7")], FILLER + ran().decode("utf-8", "replace").encode("iso-8859-7", "replace")

    def packed(value, request, ran):
      return 500 if value != "1" else 200, [("Content-Type", "text/html; charset=utf-8"), ("Content-Encoding", "gzip")], gzip.compress(FILLER + ran())
    word = b"\xce\xba\xce\xb1\xce\xbb\xce\xb7".decode("utf-8")
    for answer in (greek, packed):
      for more in ((), ("--ignore-code=500",)):
        with self.subTest(answer=answer.__name__, more=more):
          _, said = self.run_on(self.page(answer), "--technique=r", "--os-cmd=echo " + word, "--ignore-session", *more)
          self.assertIn("Execution output: '" + word + "'", said)

  def test_a_page_told_apart_by_its_status_and_its_text(self):
    def answer(value, request, ran):
      ran()
      fine = page.status == 0
      return 200 if fine else 500, [("Content-Type", "text/html")], FILLER + (b"fine" if fine else b"server error")
    page = self.page(answer)
    _, said = self.run_on(page, "--technique=b", "--os-cmd=echo ab")
    self.assertIn("Execution output: 'ab'", said)

  def test_a_login_or_a_redirect_is_not_one(self):
    for status, more in ((401, []), (302, [("Location", "/page")])):
      with self.subTest(status=status):
        page = self.page(lambda value, request, ran: (status if value != "1" else 200, more, FILLER + (ran() if value != "1" else b"")))
        _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502", "--ignore-session")
        self.assertNotIn("Execution output", said)

  def test_a_clean_page_that_fails_now_and_then_is_not_a_finding(self):
    turn = itertools.count()
    page = self.page(lambda value, request, ran: (500, [], b"try later " + str(next(turn)).encode()) if next(turn) % 5 == 0 else (200, [], FILLER))
    code, said = self.run_on(page, "--technique=b", "--os-cmd=echo 502")
    self.assertNotIn("Technique:", said)
    self.assertEqual(settings.EXIT_NOTHING_FOUND, code)


class WhichErrorAnswersAreAPage(unittest.TestCase):
  class _Error(object):
    def __init__(self, code, page_text="page"):
      self.code, self.page_text = code, page_text

    def info(self):
      return {}

    def getcode(self):
      return self.code

    def close(self):
      pass

  def setUp(self):
    names = ("ORDINARY_ERROR_CODE", "ORDINARY_ERROR_PAGE", "ORIGINAL_PAGE", "ORIGINAL_CODE", "print_data_to_stdout")
    state = [getattr(settings, name) for name in names]
    warned, ignored = set(settings.WARNED_HTTP_ERROR_CODES), list(settings.IGNORE_CODE)
    settings.print_data_to_stdout = lambda text: None
    settings.ORDINARY_ERROR_CODE = None

    def restore():
      for name, value in zip(names, state):
        setattr(settings, name, value)
      settings.WARNED_HTTP_ERROR_CODES.clear()
      settings.WARNED_HTTP_ERROR_CODES.update(warned)
      settings.IGNORE_CODE[:] = ignored
    self.addCleanup(restore)

  def test_a_login_a_redirect_and_a_page_that_never_came_are_none(self):
    self.assertEqual([400, 403, 404, 429, 500, 599], [_ for _ in (301, 302, 400, 401, 403, 404, 429, 500, 599) if requests.error_page(self._Error(_))])
    self.assertIsNone(requests.error_page(self._Error(500, None)))
    self.assertIsNone(requests.error_page(OSError("no answer")))

  def test_a_wrong_address_or_a_slower_pace_is_not_the_ordinary_answer(self):
    for code, taken in ((401, None), (404, None), (429, None), (500, 500)):
      settings.ORDINARY_ERROR_CODE = None
      requests.ordinary_error_page(self._Error(code))
      self.assertEqual(taken, settings.ORDINARY_ERROR_CODE)

  def test_a_status_the_user_ignores_is_not_either(self):
    settings.IGNORE_CODE[:] = [500]
    self.assertIsNone(requests.ordinary_error_page(self._Error(500)))
    self.assertIsNone(settings.ORDINARY_ERROR_CODE)


class ATargetThatAlwaysAnswersWithAnErrorStatus(_Runs):
  def test_it_is_tested_after_a_warning(self):
    for status in (400, 403, 405, 500):
      with self.subTest(status=status):
        page = self.page(_printed(status, always=True))
        _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502", "--ignore-session")
        self.assertIn("Execution output: '502'", said)
        self.assertEqual(1, said.count("which could interfere with the results of the tests."))
        self.assertLess(len(page.requests), 20)

  def test_one_that_only_reacts_to_backticks_is_found(self):
    def answer(value, request, ran):
      ran()
      return 500, [], FILLER + (b"fine" if page.status == 0 else b"sorry, nothing")
    page = self.page(answer, change=lambda value: value.replace("(", "").replace(")", ""))
    _, said = self.run_on(page, "--technique=b", "--os-cmd=echo a_b")
    self.assertIn("Execution output: 'a_b'", said)

  def test_what_an_ordinary_request_is_refused_with_too_shows_no_filter(self):
    page = self.page(_printed(403, always=True), command="echo '%s'")
    _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502")
    self.assertIn("Execution output: '502'", said)
    self.assertNotIn("Bypassed", said)
    self.assertNotIn("space2ifs", said)

  def test_the_body_goes_as_it_was_where_chunks_did_not_help(self):
    page = self.page(_printed(403, always=True))
    _, said = self.run_on(page, "--url=" + page.url, "--data=x=1", "--technique=r", "--os-cmd=echo 502")
    self.assertIn("Execution output: '502'", said)
    self.assertNotIn("transfer-encoding", page.requests[-1][1])

  def test_a_header_whose_own_value_breaks_the_line(self):
    page = self.page(_printed(500, always=True), in_header="User-Agent")
    _, said = self.run_on(page, "--url=" + page.url, "--level=3", "--technique=r", "--os-cmd=echo 502", "--user-agent=Agent/5.0 (X11)")
    self.assertIn("Execution output: '502'", said)

  def test_one_that_only_refuses_the_name_of_the_tool_is_still_answered(self):
    def answer(value, request, ran):
      if "commix" in request.headers.get("User-Agent", "").lower():
        return 403, [], b"blocked"
      return 200, [], FILLER + ran()
    _, said = self.run_on(self.page(answer), "--technique=r", "--os-cmd=echo 502")
    self.assertIn("Execution output: '502'", said)

  def test_a_wrong_address_and_a_login_still_end_the_run(self):
    for status, words in ((404, "Page not found (404)."), (401, "Not authorized (401).")):
      with self.subTest(status=status):
        page = self.page(_printed(status, always=True))
        _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502", "--ignore-session")
        self.assertIn(words, said)
        self.assertLess(len(page.requests), 5)

  def _clean(self, status, *more):
    page = self.page(lambda value, request, ran: (status, [], FILLER))
    code, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502", "--ignore-session", *more)
    self.assertEqual(settings.EXIT_NOTHING_FOUND, code)
    return len(page.requests), said.count("so the tests are not repeated")

  def test_one_that_answers_everything_alike_is_not_tested_around_a_filter(self):
    (ordinary, unsaid), (short, once), (asked, silent) = self._clean(200), self._clean(500), self._clean(500, "--ignore-code=500")
    self.assertEqual((0, 1, 0), (unsaid, once, silent))
    self.assertLess(short, ordinary // 2)
    self.assertLessEqual(abs(asked - ordinary), 2)

  def test_one_that_a_payload_changes_is(self):
    page = self.page(_printed(500, always=True), change=lambda value: value.replace(" ", ""))
    _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502")
    self.assertIn("Execution output: '502'", said)
    self.assertNotIn("so the tests are not repeated", said)


class TheOutputOnThePage(_Runs):
  def _output(self, page, command, *more):
    _, said = self.run_on(page, "--os-cmd=" + command, "--ignore-session", *(more or ("--technique=r",)))
    found = re.search(r"Execution output: '(.*)'", said)
    return found and found.group(1)

  def test_its_spaces_where_a_backslash_is_dropped_or_doubled(self):
    cases = (("echo `echo %s`", None), ("echo ", lambda value: value.replace("\\", "")), ("echo ", lambda value: re.sub(r"(['\"\\])", r"\\\1", value)))
    for command, change in cases:
      with self.subTest(command=command, change=change and change("a\\")):
        page = self.page(_printed(200), command=command, change=change)
        self.assertEqual("502 a_b", self._output(page, "echo 502 a_b"))

  def test_the_printer_is_left_alone_where_nothing_is_wrong(self):
    page = self.page(_printed(200))
    _, said = self.run_on(page, "--technique=r", "--os-cmd=echo 502 a_b")
    self.assertNotIn("printf2echo", said)
    self.assertEqual(8, len(page.requests))

  def test_out_of_a_json_answer(self):
    def answer(value, request, ran):
      return 200, [("Content-Type", "application/json")], json.dumps({"ok": 1, "out": [ran().decode("utf-8")]}).replace("/", "\\/").encode()
    page = self.page(answer)
    word = b"\xce\xba\xce\xb1".decode("utf-8")
    for command, output in (("echo /usr/bin", "/usr/bin"), ("echo " + word, word), ("echo '\"q\"'", '"q"')):
      with self.subTest(command=command):
        self.assertEqual(output, self._output(page, command))

  def test_a_blind_reading_without_quotes_or_percent_signs(self):
    for taken in ("\"'", "%"):
      with self.subTest(taken=taken):
        def answer(value, request, ran):
          ran()
          return 200, [], FILLER + (b"fine" if page.status == 0 else b"nothing found")
        page = self.page(answer, change=lambda value: re.sub("[" + taken + "]", "", value))
        self.assertEqual("ab_12", self._output(page, "echo ab_12", "--technique=b"))

  def test_a_timed_reading_where_the_page_escapes_html(self):
    def answer(value, request, ran):
      ran()
      return 200, [], FILLER
    # Side by side, each run being mostly the delays it waits for.
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
      found = list(pool.map(lambda command: self._output(self.page(answer, change=html.escape), command, "--technique=t"), ("echo 7", "true")))
    self.assertEqual(["7", None], found)

  def test_an_attribute_of_a_self_closing_xml_element(self):
    page = self.page(_printed(200))
    _, said = self.run_on(page, "--url=" + page.url, '--data=<r><i x="1"/><j/></r>', "--technique=r", "--os-cmd=echo 502")
    self.assertIn("Execution output: '502'", said)
    self.assertTrue([_ for _ in page.requests if "echo" in _[2] and re.search(r'^<r><i x="[^"]*"/><j/></r>$', _[2])])


class WhatAnErrorPageSaysAboutTheHost(_Runs):
  """
  A page that refuses every request, next to one that answers: it was taken for a protection of the whole host.
  """
  def _site(self, refused):
    def answer(value, request, ran):
      if request.path == "/":
        return 200, [("Content-Type", "text/html")], b'<html><body><a href="/refused?x=1">a</a> <a href="/page?x=1">b</a></body></html>'
      return (refused, [], b"no") if request.path.startswith("/refused") else (200, [], FILLER + ran())
    return self.page(answer)

  def _agents(self, page):
    return set(fields.get("user-agent", "").split("/")[0] for path, fields, _ in page.requests if path.startswith("/page"))

  def test_one_met_while_crawling(self):
    page = self._site(403)
    _, said = self.run_on(page, "--url=" + page.url.replace("/page", "/"), "--crawl=1", "--technique=r", "--os-cmd=echo 502")
    self.assertIn("Execution output: '502'", said)
    self.assertEqual({"commix"}, self._agents(page))

  def test_one_that_is_a_target_between_two_others(self):
    page = self._site(503)
    listed = os.path.join(self.folder, "targets.txt")
    with open(listed, "w") as targets:
      targets.write("".join(page.url.replace("/page", name) + "?x=1\n" for name in ("/page", "/refused", "/page2")))
    _, said = self.run_on(None, "-m", listed, "--technique=r", "--os-cmd=echo 502")
    self.assertEqual(2, said.count("Execution output: '502'"))
    self.assertNotIn("Previous session heuristics detected", said)
    # Once for the first target, and again for the one behind the page that refused everything.
    self.assertEqual(2, said.count("Checking whether some kind of WAF/IPS is protecting the target."))
    self.assertEqual({"commix"}, self._agents(page))


class TheCodeInjectionProbes(_Runs):
  def test_each_is_sent_once(self):
    page = self.page(lambda value, request, ran: (200, [], FILLER))
    self.run_on(page, "--technique=r", "--os-cmd=echo 502")
    probes = [_ for _ in page.values if "phpversion" in _ or "phpinfo" in _]
    self.assertTrue(probes)
    self.assertEqual(sorted(set(probes)), sorted(probes))


class TheAnswerToOneTargetsFilter(_Runs):
  def test_it_is_not_carried_to_the_next_target(self):
    # The first refuses the request that asks whether there is a protection, the second is only without "${".
    def protected(value, request, ran):
      return (403, [], b"blocked") if "&" in request.path else _printed(200)(value, request, ran)

    def plain(value, request, ran):
      return 200, [], FILLER + (b"" if "${" in value else ran())
    first, second = self.page(protected), self.page(plain)
    listed = os.path.join(self.folder, "targets.txt")
    with open(listed, "w") as targets:
      targets.write(first.url + "?x=1\n" + second.url + "?x=1\n")
    _, said = self.run_on(None, "-m", listed, "--technique=r", "--os-cmd=echo 502")
    self.assertIn("space2ifs", said)
    self.assertEqual(2, said.count("Execution output: '502'"))
    self.assertFalse([_ for _ in second.values if "${IFS}" in _])
    self.assertLess(len(second.requests), 20)


@unittest.skipUnless(SHELLS, "needs a POSIX shell")
class ALengthAskedAboutWithoutAComparison(unittest.TestCase):
  """
  The division that stands in for '<=', in every shell here and behind every separator.
  """
  def setUp(self):
    for name in ("COMPARED_BY_DIVISION", "ORDINAL_THROUGH_OD", "TARGET_OS", "USER_APPLIED_CMD"):
      self.addCleanup(setattr, settings, name, getattr(settings, name))
    settings.COMPARED_BY_DIVISION, settings.TARGET_OS = True, settings.OS.UNIX

  def _waits(self, shell, payload):
    done = subprocess.run([shell, "-c", "sleep() { echo S$1 >&2; }; true " + payload], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return b"S1" in done.stderr

  def test_it_answers_as_the_comparison_does(self):
    for separator in (";", "\n", "&", "&&", "|", "||"):
      for shell in SHELLS:
        with self.subTest(shell=shell, separator=separator):
          asked = [tb_payloads.get_length(separator, "echo abc", length, 1, "GET") for length in (1, 3, 4, settings.UNREACHABLE_OUTPUT_LENGTH)]
          self.assertEqual([True, True, False, False], [self._waits(shell, _) for _ in asked])
          self.assertNotIn("<", "".join(asked))
          for settings.ORDINAL_THROUGH_OD in (False, True):
            asked = [tb_payloads.get_char(separator, "echo abc", 2, byte, 1, "GET") for byte in (0, 1, 97, 98, 99, 255)]
            self.assertEqual([True] * 4 + [False] * 2, [self._waits(shell, _) for _ in asked])
            self.assertNotIn("<", "".join(asked))


@unittest.skipUnless(SHELLS, "needs a POSIX shell")
class AByteReadThroughOd(unittest.TestCase):
  """
  The reading that takes no quote and no '%', in every shell here and behind every separator.
  """
  COMMANDS = (("printf 'a\\n* \\377\\t~'", b"a\n* \xff\t~"), ("echo a; echo b", b"a\nb"))

  def setUp(self):
    state = (settings.ORDINAL_THROUGH_OD, settings.TARGET_OS, settings.USER_APPLIED_CMD, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX)
    settings.ORDINAL_THROUGH_OD, settings.TARGET_OS = True, settings.OS.UNIX

    def restore():
      (settings.ORDINAL_THROUGH_OD, settings.TARGET_OS, settings.USER_APPLIED_CMD, settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX) = state
    self.addCleanup(restore)

  def _ran(self, shell, script):
    return subprocess.run([shell, "-c", script], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

  def _each(self):
    for settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX in (("$(", ")"), (settings.BACKTICK_SUBSTITUTION, settings.BACKTICK_SUBSTITUTION)):
      for shell in SHELLS:
        for command, output in self.COMMANDS:
          for position, byte in enumerate(bytearray(output), 1):
            for ordinal, equal, reaches in ((byte, True, True), (byte - 1, False, True), (byte + 1, False, False)):
              yield shell, command, position, ordinal, equal, reaches

  def test_told_by_the_page(self):
    for separator in [_ for _ in (";", "\n", "&", "&&", "|", "||") if bb_payloads._supported(_)]:
      for shell, command, position, ordinal, equal, reaches in self._each():
        with self.subTest(shell=shell, separator=separator, command=command, position=position, ordinal=ordinal):
          held = [self._ran(shell, "true " + bb_payloads.get_char(separator, command, position, ordinal, operator)).returncode == 0 for operator in ("-eq", "-le", "-ne")]
          self.assertEqual([equal, reaches, not equal], held)

  def test_told_by_a_delay(self):
    for separator in (";", "\n", "&", "&&", "|", "||"):
      for shell, command, position, ordinal, equal, reaches in self._each():
        with self.subTest(shell=shell, separator=separator, command=command, position=position, ordinal=ordinal):
          said = [self._ran(shell, "sleep() { echo S$1 >&2; }; true " + tb_payloads.get_char(separator, command, position, ordinal, 1, "GET", operator)).stderr for operator in ("-eq", "-le")]
          self.assertEqual([equal, reaches], [b"S1" in _ for _ in said])


if __name__ == "__main__":
  unittest.main()

# eof
