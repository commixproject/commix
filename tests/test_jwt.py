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

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import unittest.mock as mock
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from src.utils import settings
from src.core.controller import checks, controller
from src.core.parse import cmdline as menu
from src.core.requests import cookies, parameters
from tests.test_checks import _SettingsSnapshot

def _part(data):
  return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

TOKEN = _part({"alg": "HS256", "kid": "k1"}) + "." + _part({"u": 1}) + ".c2ln"

# A target reading a token off the query, a form, a cookie or the 'Authorization' header, without looking at its signature.
class _Target(BaseHTTPRequestHandler):
  def log_message(self, *args):
    pass

  def do_GET(self):
    body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
    given = dict(parse_qsl(urlsplit(self.path).query) + parse_qsl(body))
    given.update(dict(_.strip().split("=", 1) for _ in (self.headers.get("Cookie") or "").split(";") if "=" in _))
    token = given.get("tok") or (self.headers.get("Authorization") or "").replace("Bearer ", "")
    self.server.seen.append((self.command, token))
    signed = token.count(".") == 2 and (token.endswith(".c2ln") or not self.server.strict)
    page = b"welcome" if signed else self.server.refusal
    self.send_response(200 if signed else self.server.status)
    self.send_header("Content-Length", str(len(page)))
    self.end_headers()
    self.wfile.write(page)
  do_POST = do_PUT = do_GET

class _Token(_SettingsSnapshot):
  OPTIONS = ("cookie", "data", "header", "headers", "auth_cred", "auth_type", "param_exclude", "url", "ignore_code", "level", "jwt")

  def setUp(self):
    _SettingsSnapshot.setUp(self)
    for name in self.OPTIONS:
      setattr(menu.options, name, None)
    settings.USER_DEFINED_POST_DATA, settings.PARAMETER_ENCODINGS, settings.PARAMETER_ENCODING_DEFAULT = "", {}, None
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = [], []
    settings.INJECTION_LEVEL, settings.JWT_KID_COOKIE, settings.JWT_KID_HEADER, settings.CUSTOM_INJECTION_MARKER = 1, None, None, False
    settings.PARAM_FILTER_PLACES = []
    settings.EXTRA_HTTP_HEADERS = False
    self.server = HTTPServer(("127.0.0.1", 0), _Target)
    self.server.seen, self.server.status, self.server.refusal, self.server.strict = [], 401, b"no", False
    thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    self.addCleanup(thread.join)
    self.addCleanup(self.server.server_close)
    self.addCleanup(self.server.shutdown)
    self.url = menu.options.url = "http://127.0.0.1:" + str(self.server.server_port) + "/"
    self.said = []
    for patch in (mock.patch.object(settings, "print_data_to_stdout", self.said.append), mock.patch.object(checks.logs, "add_line", lambda *args, **kwargs: None)):
      patch.start()
      self.addCleanup(patch.stop)

  def _scanned(self, url=None, method="GET"):
    checks.scan_jwts(url or self.url, "", method)
    return "\n".join(str(_) for _ in self.said)

class ATokenTheTargetRefusesIsStillAnAnswer(_Token):
  """
  What the target makes of a tampered token is told from how it answers one that is no token at all. A
  refusal that came as an error status ended the run, or was read as no answer.
  """
  def _carried(self):
    yield "query", self.url + "?tok=" + TOKEN, "GET", {}
    yield "form", self.url, "POST", {"data": "tok=" + TOKEN}
    yield "cookie", self.url, "GET", {"cookie": "tok=" + TOKEN}
    yield "header", self.url, "GET", {"header": "Authorization: Bearer " + TOKEN}

  def _each(self):
    for status, refusal in ((401, b"no"), (403, b"no"), (200, b"no"), (403, b"welcome")):
      self.server.status, self.server.refusal = status, refusal
      for where, url, method, options in self._carried():
        for name in ("data", "cookie", "header"):
          setattr(menu.options, name, options.get(name))
        settings.USER_DEFINED_POST_DATA = options.get("data") or ""
        settings.EXTRA_HTTP_HEADERS = bool(options.get("header"))
        del self.said[:]
        yield (status, refusal, where), self._scanned(url, method)

  def test_a_target_that_reads_no_signature_is_reported(self):
    for case, said in self._each():
      self.assertIn("a token whose signature cannot be valid", said, case)
      self.assertIn("unsigned ('alg':'none') token", said, case)
      self.assertNotIn("answers the same whether", said, case)

  def test_a_target_that_reads_it_is_not(self):
    self.server.strict = True
    for case, said in self._each():
      self.assertNotIn("signature cannot be valid", said, case)
      self.assertNotIn("unsigned", said, case)
      self.assertNotIn("answers the same whether", said, case)

  def test_a_target_that_reads_no_token_is_said_to_be_one(self):
    self.server.status, self.server.refusal = 200, b"welcome"
    self.assertIn("answers the same whether", self._scanned(self.url + "?tok=" + TOKEN))

  def test_it_is_asked_with_the_method_of_the_run(self):
    menu.options.data = settings.USER_DEFINED_POST_DATA = "tok=" + TOKEN
    self._scanned(method="PUT")
    self.assertEqual(["PUT"] * 4, [_[0] for _ in self.server.seen])

  def test_the_request_is_left_as_it_was(self):
    menu.options.cookie = "tok=" + TOKEN + "; a=b"
    self._scanned()
    self.assertEqual("tok=" + TOKEN + "; a=b", menu.options.cookie)

class ATokenInACookieIsTestedAtTheFirstLevel(_Token):
  """
  A 'kid' in a cookie was said to be tested from there on, and at the level cookies wait for was not.
  """
  def setUp(self):
    _Token.setUp(self)
    menu.options.cookie = "lang=el; tok=" + TOKEN

  def test_the_cookie_carrying_it_is_named(self):
    self.assertIn("Testing the 'tok' parameter as the token's 'kid'", self._scanned())
    self.assertEqual("tok", settings.JWT_KID_COOKIE)
    self.assertTrue(cookies.cookie_under_test("tok"))
    self.assertFalse(cookies.cookie_under_test("lang"))
    self.assertTrue(parameters.other_places_to_test())
    self.assertFalse(parameters.do_GET_check(self.url, "GET"))

  def test_not_where_cookies_are_tested_anyway(self):
    settings.INJECTION_LEVEL = settings.COOKIE_INJECTION_LEVEL
    self.assertIn("Testing the 'tok' parameter", self._scanned())
    self.assertIsNone(settings.JWT_KID_COOKIE)

  def test_not_where_the_user_left_it_out(self):
    for testable, skipped in ((["id"], []), ([], ["tok"])):
      settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = testable, skipped
      del self.said[:]
      self.assertNotIn("Testing the 'tok' parameter", self._scanned())
      self.assertIsNone(settings.JWT_KID_COOKIE)
      self.assertEqual({}, settings.PARAMETER_ENCODINGS)

  def test_not_beside_a_place_the_user_marked(self):
    settings.CUSTOM_INJECTION_MARKER = True
    self.assertNotIn("Testing the 'tok' parameter", self._scanned())
    self.assertIsNone(settings.JWT_KID_COOKIE)

  def test_nor_where_another_option_leaves_it_out(self):
    for places, excluded in ((["GET"], None), ([], "tok"), ([], "cookie")):
      settings.PARAM_FILTER_PLACES, menu.options.param_exclude = places, excluded
      del self.said[:]
      self.assertNotIn("Testing the 'tok' parameter", self._scanned())
      self.assertIsNone(settings.JWT_KID_COOKIE)
    settings.PARAM_FILTER_PLACES, menu.options.param_exclude = ["COOKIE"], "lang"
    self.assertIn("Testing the 'tok' parameter", self._scanned())

  def test_only_that_cookie_and_with_the_boundaries_of_cookies(self):
    settings.JWT_KID_COOKIE = "tok"
    settings.apply_injection_level()
    first, asked = list(settings.SUFFIXES), []
    def injection(found, *args):
      asked.append(([parameters.specify_cookie_parameter(_) for _ in found], settings.INJECTION_LEVEL, list(settings.SUFFIXES)))
    with mock.patch.object(controller, "do_injection", injection):
      controller.token_cookie_checks(self.url, "GET", "", 1)
    self.assertEqual([(["tok"], settings.COOKIE_INJECTION_LEVEL, sorted(set(settings.SUFFIXES_LVL2), key=settings.SUFFIXES_LVL2.index))], asked)
    self.assertEqual((1, first, False), (settings.INJECTION_LEVEL, settings.SUFFIXES, settings.COOKIE_INJECTION))

  def test_the_level_is_given_back_after_an_error(self):
    def injection(*args):
      raise SystemExit(1)
    settings.JWT_KID_COOKIE = "tok"
    with mock.patch.object(controller, "do_injection", injection):
      self.assertRaises(SystemExit, controller.token_cookie_checks, self.url, "GET", "", 1)
    self.assertEqual(1, settings.INJECTION_LEVEL)

class ATokenInAHeaderIsTestedAtTheFirstLevel(_Token):
  """
  A 'kid' was worth testing wherever the token rode, and in a header it never was.
  """
  def _given(self, **options):
    settings.EXTRA_HTTP_HEADERS = True
    settings.JWT_KID_HEADER = None
    settings.PARAMETER_ENCODINGS = {}
    del self.said[:]
    for name in ("header", "headers", "auth_cred", "auth_type"):
      setattr(menu.options, name, options.get(name))
    return self._scanned()

  def test_the_header_carrying_it_is_named(self):
    for name, options in (("authorization", {"header": "Authorization: Bearer " + TOKEN}), ("x-token", {"headers": "X-A: 1\\nX-Token: " + TOKEN}),
                          ("authorization", {"auth_type": "Bearer", "auth_cred": TOKEN})):
      self.assertIn("Testing the '" + name + "' parameter as the token's 'kid'", self._given(**options))
      self.assertEqual(name, settings.JWT_KID_HEADER.split(": ")[0].lower())
      self.assertIn(TOKEN, settings.JWT_KID_HEADER)
      self.assertEqual({name: settings.ENCODING_JWT_KID}, settings.PARAMETER_ENCODINGS)
      # With nothing else to test, the run still has this one.
      self.assertTrue(parameters.other_places_to_test())
      self.assertFalse(parameters.do_GET_check(self.url, "GET"))

  def test_not_where_the_user_left_it_out(self):
    header = "Authorization: Bearer " + TOKEN
    for testable, skipped, places, excluded, marked in ((["id"], [], [], None, False), ([], ["authorization"], [], None, False), ([], [], ["GET"], None, False),
                                                        ([], [], [], "authorization", False), ([], [], [], None, True)):
      settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, settings.PARAM_FILTER_PLACES = testable, skipped, places
      menu.options.param_exclude, settings.CUSTOM_INJECTION_MARKER = excluded, marked
      self.assertNotIn("Testing the", self._given(header=header))
      self.assertIsNone(settings.JWT_KID_HEADER)

  def test_one_the_user_marked_is_tested_as_marked(self):
    settings.CUSTOM_INJECTION_MARKER = True
    self.assertIn("Testing the 'authorization' parameter", self._given(header="Authorization: Bearer " + TOKEN + "*"))
    self.assertIsNone(settings.JWT_KID_HEADER)

  def test_only_that_header_and_with_the_boundaries_of_cookies(self):
    settings.JWT_KID_HEADER, menu.options.header = "Authorization: Bearer " + TOKEN, "Authorization: Bearer " + TOKEN
    asked = []
    def process(url, name, *args):
      asked.append((name, settings.CUSTOM_HEADER_NAME, settings.TESTABLE_VALUE, settings.INJECTION_LEVEL))
      menu.options.header = "changed"
    with mock.patch.object(controller, "injection_process", process), mock.patch.object(controller, "check_for_stored_sessions", lambda url, name, *args: (url, name)):
      controller.token_header_checks(self.url, "GET", "", 1)
    self.assertEqual([("authorization", "Authorization", "Bearer " + TOKEN, settings.COOKIE_INJECTION_LEVEL)], asked)
    self.assertEqual((1, [], "Authorization: Bearer " + TOKEN, False), (settings.INJECTION_LEVEL, settings.CUSTOM_HEADERS_NAMES, menu.options.header, settings.CUSTOM_HEADER_INJECTION))

  def test_the_text_around_the_token_is_kept(self):
    read = checks.encoding_from_name(settings.ENCODING_JWT_KID, "Bearer " + TOKEN + "; v=1")
    self.assertEqual("k1", checks.strip_encoding("Bearer " + TOKEN + "; v=1", read))
    written = checks.apply_encoding("k1;id", read)
    self.assertTrue(written.startswith("Bearer ey") and written.endswith(".c2ln; v=1"), written)
    self.assertEqual("k1;id", checks.strip_encoding(written, read))

# A page that hands the 'kid' of the token in its 'Authorization' header to a shell; every other page reads nothing.
class _KeyLookup(BaseHTTPRequestHandler):
  def log_message(self, *args):
    pass

  def do_GET(self):
    given = self.headers.get("Authorization") or ""
    self.server.seen.append((self.path, given))
    page = b"nothing here"
    if self.path == "/kid":
      try:
        header = given.replace("Bearer ", "").split(".")[0]
        kid = json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)).decode())["kid"]
        page = subprocess.run(["/bin/sh", "-c", "echo " + kid], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
      except (ValueError, KeyError):
        page = b"no token"
    self.send_response(200)
    self.send_header("Content-Length", str(len(page)))
    self.end_headers()
    self.wfile.write(page)

@unittest.skipIf(os.name == "nt", "the page needs a POSIX shell")
class ATokenInAHeaderIsInjectedThrough(unittest.TestCase):
  def setUp(self):
    self.server = ThreadingHTTPServer(("127.0.0.1", 0), _KeyLookup)
    self.server.seen, self.server.daemon_threads = [], True
    thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
    thread.start()
    self.addCleanup(thread.join)
    self.addCleanup(self.server.server_close)
    self.addCleanup(self.server.shutdown)
    self.address = "127.0.0.1:" + str(self.server.server_port)
    self.directory = tempfile.mkdtemp(prefix="commix-jwt-")
    self.addCleanup(shutil.rmtree, self.directory, True)

  def _run(self, *argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.run([sys.executable, os.path.join(root, "commix.py"), "--batch", "--offline", "--ignore-session", "--jwt", "--technique=r", "--output-dir=" + self.directory, "--os-cmd=echo q$((6*7))z"] + list(argv),
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120).stdout.decode("utf-8", "replace")

  def test_whichever_option_gave_it(self):
    for argv in (("--header=Authorization: Bearer " + TOKEN,), ("--header=Authorization: Bearer " + TOKEN + "*",), ("--auth-type=Bearer", "--auth-cred=" + TOKEN)):
      del self.server.seen[:]
      said = self._run("-u", "http://" + self.address + "/kid", *argv)
      self.assertIn("q42z", said, argv)
      # Whatever is tried in the 'kid', what is sent is the scheme and one token of three parts.
      self.assertEqual([], [given for _, given in self.server.seen if not re.match(r"Bearer (not-a-token|[\w-]+\.[\w-]+\.[\w-]*)\Z", given)], argv)

  def test_the_next_target_is_not_sent_it(self):
    log = os.path.join(self.directory, "requests.txt")
    with open(log, "w") as handle:
      for path, extra in (("/kid", "Authorization: Bearer " + TOKEN + "\n"), ("/other?a=1", "")):
        handle.write("=" * 54 + "\n12:00:00  http://" + self.address + "  [127.0.0.1]\n" + "=" * 54 + "\nGET " + path + " HTTP/1.1\nHost: " + self.address + "\n" + extra + "\n" + "=" * 54 + "\n\n\n")
    self._run("-l", log)
    self.assertTrue(any(path.startswith("/other") for path, _ in self.server.seen))
    self.assertEqual([], [given for path, given in self.server.seen if path.startswith("/other") and given])

if __name__ == "__main__":
  unittest.main()

# eof
