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

import threading
import unittest

try:
  from http.server import BaseHTTPRequestHandler, HTTPServer
except ImportError:
  from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer

from src.utils import settings
from src.core.requests import anticsrf, headers
from src.core.parse import cmdline as menu
from src.thirdparty.six.moves import urllib as _urllib

SETTINGS_STATE = ("CSRF_TOKEN", "CSRF_TOKEN_ORIGINAL")
OPTIONS_STATE = ("cookie", "csrf_url", "csrf_method", "csrf_data", "csrf_retries", "live_cookies")

class ARequestCarryingTheTokenInItsCookie(unittest.TestCase):
  """
  What 'anticsrf.apply_token' puts into 'menu.options.cookie' is global, process-wide state - a
  second call, on another thread, moves it on to a token this request never validated before the
  first request's own caller gets to read it back. Proved by simulating exactly that sequence
  without real threads: deterministic, and the race does not depend on how the scheduler happens
  to interleave two live ones.
  """
  def setUp(self):
    self._settings = {name: getattr(settings, name) for name in SETTINGS_STATE}
    self._options = {name: getattr(menu.options, name, None) for name in OPTIONS_STATE}
    settings.CSRF_TOKEN = "csrftoken"
    settings.CSRF_TOKEN_ORIGINAL = "csrftoken"
    menu.options.cookie = "PHPSESSID=x; csrftoken=OLD"
    menu.options.csrf_url = None
    menu.options.csrf_method = None
    menu.options.csrf_data = None
    menu.options.csrf_retries = 0
    menu.options.live_cookies = None
    self._fetch = anticsrf._fetch_token_page
    self._find = anticsrf._find_token
    anticsrf._fetch_token_page = lambda url, method: ("", None, settings.OK_RESPONSE_CODE)
    self._tokens = iter(("AAA", "BBB"))
    anticsrf._find_token = lambda page, resp_headers: ("csrftoken", next(self._tokens))

  def tearDown(self):
    anticsrf._fetch_token_page = self._fetch
    anticsrf._find_token = self._find
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def _request(self):
    return _urllib.request.Request("http://t/a.php?addr=1&csrftoken=x", method="GET")

  def test_the_returned_cookie_is_this_calls_own_not_a_later_calls(self):
    result_a = anticsrf.apply_token(self._request())
    self.assertIn("csrftoken=AAA", result_a)
    # A second call - standing in for a concurrent thread's - moves the global on.
    result_b = anticsrf.apply_token(self._request())
    self.assertIn("csrftoken=BBB", result_b)
    self.assertIn("csrftoken=BBB", menu.options.cookie)
    # The first call's own return value is untouched by the second call having run since.
    self.assertIn("csrftoken=AAA", result_a)
    self.assertNotIn("csrftoken=BBB", result_a)

  def test_do_check_sends_this_requests_own_token_not_a_later_calls(self):
    """
    The exact symptom: 'headers.do_check()' used to read 'menu.options.cookie' back *after*
    'apply_token' returned, which a second call's token had by then already moved on from.
    """
    request_a = self._request()
    saved_apply = anticsrf.apply_token
    # A second, concurrent-standing-in call lands between the token being applied to request A
    # and 'do_check' going on to build its headers from it.
    def apply_then_race(request):
      result = saved_apply(request)
      if request is request_a:
        anticsrf.apply_token(self._request())
      return result
    anticsrf.apply_token = apply_then_race
    try:
      headers.do_check(request_a)
    finally:
      anticsrf.apply_token = saved_apply
    sent = dict((name.lower(), value) for name, value in request_a.header_items())
    self.assertIn("csrftoken=AAA", sent.get(settings.COOKIE.lower(), ""))

class AParameterIsFoundAtEitherKindOfBoundary(unittest.TestCase):
  """
  'adjust_parameter' writes the token into a query string or a body, chained on '&', and into a
  cookie header, chained on ';' - found as such a bug: anchored on '&' alone, it silently left a
  cookie's token untouched whenever another cookie came before it, so the stale token went out
  unchanged and the target's check failed it the same way a non-injectable parameter would.
  """
  def test_a_cookie_token_before_the_last_pair_is_still_found(self):
    self.assertEqual("PHPSESSID=x;csrftoken=NEW",
                     anticsrf.adjust_parameter("PHPSESSID=x; csrftoken=OLD", "csrftoken", "NEW"))

  def test_a_cookie_token_as_the_first_pair_is_still_found(self):
    self.assertEqual("csrftoken=NEW; PHPSESSID=x",
                     anticsrf.adjust_parameter("csrftoken=OLD; PHPSESSID=x", "csrftoken", "NEW"))

  def test_a_query_string_token_is_unaffected(self):
    self.assertEqual("PHPSESSID=x&csrftoken=NEW&other=1",
                     anticsrf.adjust_parameter("PHPSESSID=x&csrftoken=OLD&other=1", "csrftoken", "NEW"))

  def test_a_name_that_is_only_a_substring_of_another_is_not_matched(self):
    self.assertEqual("user_token=zzz;csrftoken=NEW",
                     anticsrf.adjust_parameter("user_token=zzz;csrftoken=OLD", "csrftoken", "NEW"))

class _ATokenNamed(unittest.TestCase):
  """
  A token named as a user names it, fetched as a stand-in page hands it out, under '--batch'.
  """
  def setUp(self):
    from src.core.controller import checks
    self._checks = checks
    self._settings = {name: getattr(settings, name) for name in SETTINGS_STATE + ("ANSWERS", "RAW_HTTP_HEADERS", "LOAD_SESSION")}
    self._options = {name: getattr(menu.options, name, None) for name in OPTIONS_STATE + ("batch", "header", "headers")}
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: None
    settings.CSRF_TOKEN = settings.CSRF_TOKEN_ORIGINAL = None
    settings.ANSWERS, settings.RAW_HTTP_HEADERS, settings.LOAD_SESSION = None, None, False
    menu.options.batch = True
    menu.options.cookie = menu.options.header = menu.options.headers = None
    menu.options.csrf_url = menu.options.csrf_method = menu.options.csrf_data = None
    menu.options.csrf_retries = 0
    menu.options.live_cookies = None
    self._fetch, self._find = anticsrf._fetch_token_page, anticsrf._find_token
    anticsrf._fetch_token_page = lambda url, method: ("", None, settings.OK_RESPONSE_CODE)

  def tearDown(self):
    anticsrf._fetch_token_page, anticsrf._find_token = self._fetch, self._find
    settings.print_data_to_stdout = self._print
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def _named(self, name):
    self._checks.set_anticsrf_token(name)
    anticsrf._find_token = lambda page, resp_headers: (name, "NEW")

class ATokenIsFoundUnderTheNameItWasGiven(_ATokenNamed):
  """
  A name escaped once where it is settled and again where it is looked for named nothing the request
  carried, so a 'csrf-token' parameter, a token header or a JSON field went out stale on every request.
  """
  def test_a_name_with_a_hyphen_in_the_query(self):
    self._named("csrf-token")
    request = _urllib.request.Request("http://t/a.php?a=1&csrf-token=OLD")
    anticsrf.apply_token(request)
    self.assertEqual("http://t/a.php?a=1&csrf-token=NEW", request.full_url)

  def test_a_header_on_the_request(self):
    self._named("X-CSRF-Token")
    request = _urllib.request.Request("http://t/a.php?a=1", headers={"X-CSRF-Token": "OLD"})
    self.assertTrue(anticsrf._carries_token(request))

  def test_a_header_of_the_users_own(self):
    self._named("X-CSRF-Token")
    menu.options.header = "X-CSRF-Token: OLD"
    anticsrf.apply_token(_urllib.request.Request("http://t/a.php?a=1"))
    self.assertEqual("X-CSRF-Token: NEW", menu.options.header)

  def test_a_field_of_a_json_body(self):
    self._named("csrftoken")
    request = _urllib.request.Request("http://t/j", data=b'{"a":"1","csrftoken":"OLD"}')
    anticsrf.apply_token(request)
    self.assertEqual(b'{"a":"1","csrftoken":"NEW"}', request.data)

  def test_a_request_without_the_token_is_left_alone(self):
    self._named("csrf-token")
    anticsrf._find_token = lambda page, resp_headers: self.fail("fetched for a request without the token")
    request = _urllib.request.Request("http://t/a.php?a=1", data=b'{"a":"1"}')
    anticsrf.apply_token(request)
    self.assertEqual("http://t/a.php?a=1", request.full_url)

class ATokenReachesTheTargetAsItWasHandedOut(_ATokenNamed):
  """
  Written as it was read into a query string or a form body, a '+' reached the target as a space and
  an '&' ended the value, so every request was refused and the target read as not injectable.
  """
  TOKENS = ("abc123", "a+b/c==", "a&b=c", "a%2Bb", "a b", "a;b", "x.y-z_~", u"\u03b1\u03b2")

  def _handed_out(self, token):
    self._checks.set_anticsrf_token("csrf")
    anticsrf._find_token = lambda page, resp_headers: ("csrf", token)

  def test_a_query_string_and_a_form_body_are_read_back_as_the_token(self):
    for token in self.TOKENS:
      with self.subTest(token=token):
        self._handed_out(token)
        request = _urllib.request.Request("http://t/a.php?a=1&csrf=OLD&b=2", data=b"c=1&csrf=OLD&d=2")
        anticsrf.apply_token(request)
        self.assertEqual({"a": ["1"], "csrf": [token], "b": ["2"]}, _urllib.parse.parse_qs(request.full_url.split("?")[1]))
        self.assertEqual({"c": ["1"], "csrf": [token], "d": ["2"]}, _urllib.parse.parse_qs(request.data.decode()))

  def test_a_json_body_a_header_and_a_cookie_hold_it_as_it_is(self):
    self._handed_out("a+b/c==")
    menu.options.cookie, menu.options.header = "sid=1; csrf=OLD", "csrf: OLD"
    request = _urllib.request.Request("http://t/j", data=b'{"a":"1","csrf":"OLD"}')
    anticsrf.apply_token(request)
    self.assertEqual(b'{"a":"1","csrf":"a+b/c=="}', request.data)
    self.assertEqual(("sid=1;csrf=a+b/c==", "csrf: a+b/c=="), (menu.options.cookie, menu.options.header))

  def test_a_token_read_out_of_the_cookie_is_not_encoded_again(self):
    self._checks.set_anticsrf_token("csrf")
    anticsrf._find_token = lambda page, resp_headers: (None, None)
    menu.options.cookie = "sid=1; csrf=a%2Bb%3D"
    request = _urllib.request.Request("http://t/a.php", data=b"a=1&csrf=OLD")
    anticsrf.apply_token(request)
    self.assertEqual(b"a=1&csrf=a%2Bb%3D", request.data)

  def test_a_token_set_as_a_cookie_is_not_encoded_again(self):
    self._checks.set_anticsrf_token("csrf")
    for value, expected in (("a%2Bb%3D", b"a=1&csrf=a%2Bb%3D"), ("a+b=", b"a=1&csrf=a%2Bb%3D"), ("abc", b"a=1&csrf=abc")):
      for answered in ("Content-Type: text/html\r\nSet-Cookie: csrf=" + value + "; Path=/\r\n", "Set-Cookie: csrf=" + value + "\r\n"):
        with self.subTest(answered=answered):
          anticsrf._fetch_token_page = lambda url, method: ("", _Headers(answered), settings.OK_RESPONSE_CODE)
          request = _urllib.request.Request("http://t/a.php", data=b"a=1&csrf=OLD")
          anticsrf.apply_token(request)
          self.assertEqual(expected, request.data)

# Answered headers, read as the text they came in.
class _Headers(str):
  def get(self, name, default=None):
    return default

class ATokenIsReadWhole(_ATokenNamed):
  def test_a_header_is_read_to_the_end_of_its_value(self):
    self._checks.set_anticsrf_token("csrf")
    for answered, expected in (("csrf: a+b/c==\r\nServer: x\r\n", "a+b/c=="), ("csrf: 12ab-34cd.ef_g\r\n", "12ab-34cd.ef_g"),
                              ("csrf: abc123\r\n", "abc123"), ('csrf: "a-b"\r\n', "a-b"), ("Set-Cookie: csrf=a-b; Path=/\r\n", "a-b")):
      with self.subTest(answered=answered):
        self.assertEqual(("csrf", expected), self._find("", answered))

  def test_a_json_page_is_read_whatever_spacing_it_has(self):
    self._checks.set_anticsrf_token("csrf")
    for page in ('{"csrf":"a+b"}', '{"csrf": "a+b"}', '{ "csrf" : "a+b" }', "{'csrf':\n  'a+b'}"):
      with self.subTest(page=page):
        self.assertEqual(("csrf", "a+b"), self._find(page, ""))

class ATargetCarryingTheTokenNowhereIsRefused(_ATokenNamed):
  """
  A name the target carries nowhere is one no request is ever given a fresh value for, so every
  payload went out with the stale token and the run ended as though nothing were injectable.
  """
  def setUp(self):
    _ATokenNamed.setUp(self)
    self._target = (menu.options.url, menu.options.data, menu.options.csrf_token, settings.USER_DEFINED_POST_DATA, settings.CRAWLING_PHASE)
    self._said = []
    settings.print_data_to_stdout = self._said.append
    menu.options.url, menu.options.data, settings.USER_DEFINED_POST_DATA, settings.CRAWLING_PHASE = "http://t/a.php?a=1", None, None, False

  def tearDown(self):
    menu.options.url, menu.options.data, menu.options.csrf_token, settings.USER_DEFINED_POST_DATA, settings.CRAWLING_PHASE = self._target
    _ATokenNamed.tearDown(self)

  def _given(self, name):
    menu.options.csrf_token = name
    self._named(name)

  def test_a_header_of_another_name_is_refused_before_anything_is_fetched(self):
    self._given("csrf-token")
    menu.options.header = "X-CSRF-Token: OLD"
    anticsrf._fetch_token_page = lambda url, method: self.fail("fetched for a target that carries no such token")
    with self.assertRaises(SystemExit):
      anticsrf.apply_token(_urllib.request.Request("http://t/a.php?a=1", headers={"X-CSRF-Token": "OLD"}))
    self.assertTrue(any("'csrf-token'" in str(said) for said in self._said))

  def test_a_token_carried_anywhere_a_request_is_read_for_it_is_not_refused(self):
    for place, value in (("url", "http://t/a.php?a=1&csrf-token=OLD"), ("data", "a=1&csrf-token=OLD"),
                         ("data", '{"a":"1","csrf-token":"OLD"}'), ("cookie", "sid=1; csrf-token=OLD"),
                         ("header", "csrf-token: OLD"), ("headers", "A: 1\\ncsrf-token: OLD")):
      with self.subTest(place=place, value=value):
        menu.options.url, menu.options.data, menu.options.cookie, menu.options.header, menu.options.headers = "http://t/a.php?a=1", None, None, None, None
        setattr(menu.options, place, value)
        self._given("csrf-token")
        anticsrf.apply_token(_urllib.request.Request("http://t/a.php?a=1"))

  def test_a_request_file_s_headers_are_read_too(self):
    settings.RAW_HTTP_HEADERS = "Host: t\\ncsrf-token: OLD"
    self._given("csrf-token")
    anticsrf.apply_token(_urllib.request.Request("http://t/a.php?a=1"))

  def test_the_crawl_is_not_refused_for_a_page_without_it(self):
    settings.CRAWLING_PHASE = True
    self._given("csrf-token")
    anticsrf.apply_token(_urllib.request.Request("http://t/a.php?a=1"))

class TheTokenPageIsNotSentThePayload(_ATokenNamed):
  """
  Read off the request about to be sent, the token page was fetched from the address that already
  carried the payload, so every payload reached the target twice.
  """
  def setUp(self):
    _ATokenNamed.setUp(self)
    self._target = (menu.options.url, menu.options.csrf_token)
    anticsrf._fetch_token_page, anticsrf._find_token = self._fetch, self._find
    self.paths = []
    owner = self
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def do_GET(self):
        owner.paths.append(self.path)
        body = b'<form><input type="hidden" name="csrftoken" value="FRESH"></form>'
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.base = "127.0.0.1:" + str(self.server.server_address[1])
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()
    menu.options.csrf_token = "csrftoken"
    self._named("csrftoken")
    anticsrf._find_token = self._find

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    menu.options.url, menu.options.csrf_token = self._target
    _ATokenNamed.tearDown(self)

  def test_the_token_page_is_the_target_as_given(self):
    menu.options.url = "http://" + self.base + "/a.php?addr=1*&csrftoken=x"
    request = _urllib.request.Request("http://" + self.base + "/a.php?addr=1%3Bid&csrftoken=x", method="GET")
    anticsrf.apply_token(request)
    self.assertEqual(["/a.php?addr=1&csrftoken=x"], self.paths)
    self.assertTrue(request.full_url.endswith("csrftoken=FRESH"))

  def test_each_target_of_many_fetches_its_own(self):
    for path in ("/one.php", "/two.php"):
      with self.subTest(path=path):
        del self.paths[:]
        # Given without a scheme, the way a target list may name it.
        menu.options.url = self.base + path + "?addr=1&csrftoken=x"
        anticsrf.apply_token(_urllib.request.Request("http://" + self.base + path + "?addr=%60id%60&csrftoken=x", method="GET"))
        self.assertEqual([path + "?addr=1&csrftoken=x"], self.paths)

class TheTokenOfferIsAnsweredByAnswersUnderBatch(_ATokenNamed):
  """
  Under '--batch' the offer to keep a token up to date takes its default and leaves it alone, unless
  '--answers' says otherwise - returning before the question, it could not be answered at all.
  """
  def test_batch_alone_leaves_it_alone(self):
    self._checks.offer_anticsrf_token("csrftoken=x")
    self.assertEqual(None, settings.CSRF_TOKEN)

  def test_an_answer_takes_it(self):
    settings.ANSWERS = "anti-CSRF token=Y"
    self._checks.offer_anticsrf_token("csrftoken=x")
    self.assertEqual("csrftoken", settings.CSRF_TOKEN)

if __name__ == '__main__':
  unittest.main()

# eof
