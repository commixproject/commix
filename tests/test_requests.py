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

import io
import base64
import threading
import unittest

try:
  from http.server import BaseHTTPRequestHandler, HTTPServer
except ImportError:
  from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer

from src.utils import settings
from src.core.requests import requests, headers
from src.utils import common
from src.core.parse import cmdline as menu
from src.thirdparty.six.moves import urllib as _urllib

class WhatIsRecordedIsThePayloadNotTheRequest(unittest.TestCase):
  """
  The scripts rewrite a payload for the run they are loaded in, and what they write belongs to that
  run - a name drawn at random this time is not the one the next run draws. Handed back, it becomes
  the payload of record, written into the session and read out of it by a run that can no longer
  make sense of it.
  """
  PAYLOAD = "AAA;echo TAG$((1+2))$(echo TAG)TAG;"

  def setUp(self):
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), settings.TARGET_OS, list(settings.WHITESPACES),
                   settings.INJECT_TAG, requests.init_injection)
    settings.TARGET_OS = settings.OS.UNIX
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    self.sent = []
    requests.init_injection = lambda payload, method, url: (self.sent.append(payload), (0.0, "addr"))[1]

  def tearDown(self):
    (settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.WHITESPACES,
     settings.INJECT_TAG, requests.init_injection) = self._state

  def _injected(self):
    _, _, payload, _, _ = requests.perform_injection("", "", settings.SINGLE_WHITESPACE, self.PAYLOAD,
                                                     "addr", settings.HTTPMETHOD.GET, "http://t/a.php?addr=1")
    return payload

  def test_with_no_script_in_use_it_is_what_went_out(self):
    settings.MULTI_ENCODED_PAYLOAD = []
    self.assertEqual(self.PAYLOAD, self._injected())
    self.assertEqual([self.PAYLOAD], self.sent)

  def test_a_script_rewrites_what_is_sent_and_not_what_is_recorded(self):
    settings.MULTI_ENCODED_PAYLOAD = ["uninitializedvariable"]
    recorded = self._injected()
    self.assertEqual(self.PAYLOAD, recorded)
    # The request itself still carries the rewrite, which is the whole point of the script.
    self.assertNotEqual(self.PAYLOAD, self.sent[0])
    self.assertIn("${", self.sent[0])

class APlusStandsForASpaceOnlyWhereTheCarrierDecodesIt(unittest.TestCase):
  """
  A '+' is a space only to a carrier that form-decodes it, so a gap goes as '+' there and the
  payload's own '+' as '%2B'; a header, an encoded value or a path never turns '+' into a space, so
  there the gap is a plain space and the payload's own '+' is left to mean itself.
  """
  def setUp(self):
    from src.core.controller import checks
    self.checks = checks
    self._state = (list(settings.MULTI_ENCODED_PAYLOAD), settings.TARGET_OS, list(settings.WHITESPACES),
                   settings.USER_AGENT_INJECTION, settings.VALUE_ENCODING, requests.init_injection, requests.user_agent_injection)
    self._options = dict((name, getattr(menu.options, name)) for name in ("agent", "cookie", "referer", "host", "skip_urlencode", "tamper"))
    menu.options.agent = menu.options.cookie = menu.options.referer = menu.options.host = menu.options.tamper = None
    menu.options.skip_urlencode = False
    settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.WHITESPACES = [], settings.OS.UNIX, ["+"]
    settings.USER_AGENT_INJECTION, settings.VALUE_ENCODING = None, None
    self.sent = []
    requests.init_injection = lambda payload, method, url: (self.sent.append(payload), (0.0, "a"))[1]
    requests.user_agent_injection = lambda url, payload, method: (self.sent.append(payload), 0.0)[1]

  def tearDown(self):
    (settings.MULTI_ENCODED_PAYLOAD, settings.TARGET_OS, settings.WHITESPACES, settings.USER_AGENT_INJECTION,
     settings.VALUE_ENCODING, requests.init_injection, requests.user_agent_injection) = self._state
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def _sent(self, payload):
    requests.perform_injection("", "", "+", payload, "a", settings.HTTPMETHOD.GET, "http://t/a.php?a=1")
    return self.sent[-1]

  def test_a_gap_is_a_plus_and_a_literal_plus_is_escaped_on_a_form_decoding_carrier(self):
    query = "http://t/a.php?a=1" + settings.INJECT_TAG
    self.assertEqual("echo+1%2B2", self.checks.encode_payload("echo 1+2", query))
    self.assertEqual("echo+1%2B2", self.checks.encode_payload("echo 1+2"))
    self.assertEqual("echo 1+2", _urllib.parse.unquote_plus(self.checks.encode_payload(self._sent("echo 1+2"), query)))

  def test_a_path_never_reads_a_plus_as_a_space(self):
    path = "http://t/api/1" + settings.INJECT_TAG
    self.assertEqual("echo%201%2B2", self.checks.encode_payload("echo 1+2", path))

  def test_a_header_gets_a_plain_space(self):
    settings.USER_AGENT_INJECTION = True
    self.assertEqual("echo 1+2", self._sent("echo 1+2"))

  def test_an_encoded_value_holds_spaces_and_its_own_plus_is_escaped(self):
    import base64
    settings.VALUE_ENCODING = {"codec": "base64", "padded": True}
    encoded = self._sent("echo ~~~")
    self.assertEqual("echo ~~~", base64.b64decode(encoded).decode())
    self.assertIn("+", encoded)
    wire = self.checks.encode_payload(encoded, "http://t/a.php?a=1" + settings.INJECT_TAG)
    self.assertNotIn("+", wire)
    self.assertEqual(encoded, _urllib.parse.unquote_plus(wire))

class AUsersOwnPlusIsSentAsWritten(unittest.TestCase):
  """
  A '+' the user wrote in a query value went out as '%2B' - a plus where a space was meant - in every
  parameter, tested or not. It is sent as written; a '+' of the payload's own is still escaped.
  """
  def setUp(self):
    from src.core.controller import checks
    self.checks = checks
    self._state = (settings.TESTABLE_VALUE, list(settings.WHITESPACES), menu.options.skip_urlencode)
    settings.WHITESPACES, menu.options.skip_urlencode = [settings.SINGLE_WHITESPACE], False

  def tearDown(self):
    settings.TESTABLE_VALUE, settings.WHITESPACES, menu.options.skip_urlencode = self._state[0], self._state[1], self._state[2]

  def test_a_plus_in_the_query_is_kept_and_an_escaped_one_stays_escaped(self):
    self.assertEqual("a=1%2B2%27&b=x+y", headers.encoded_query("a=1%2B2%27&b=x+y"))
    self.assertEqual("q=a+b%20c", headers.encoded_query("q=a+b c"))

  def test_the_tested_values_own_plus_is_kept_and_the_payloads_escaped(self):
    settings.TESTABLE_VALUE = "1+2"
    query = "http://t/a.php?a=1+2" + settings.INJECT_TAG
    self.assertEqual("1+2%27%3Becho%20%24%28%281%2B2%29%29", self.checks.encode_payload("1+2';echo $((1+2))", query))

  def test_a_path_and_a_payload_that_does_not_lead_with_the_value_are_encoded_as_before(self):
    settings.TESTABLE_VALUE = "1+2"
    self.assertEqual("1%2B2%27", self.checks.encode_payload("1+2'", "http://t/api/1+2" + settings.INJECT_TAG))
    self.assertEqual("%3Becho%201%2B2", self.checks.encode_payload(";echo 1+2", "http://t/a.php?a=1+2" + settings.INJECT_TAG))
    settings.TESTABLE_VALUE = "12"
    self.assertEqual("12%2B3", self.checks.encode_payload("12+3", "http://t/a.php?a=12" + settings.INJECT_TAG))

class AHeaderValueIsSentAsUtf8AndWithoutLineBreaks(unittest.TestCase):
  """
  A character latin-1 has no byte for ended the run when it was put in a header; it goes out as its
  UTF-8 bytes instead. And a header value cannot carry a line break, so a boundary built on one would
  reach the target as the three characters '%0a' - it is not sent in a header at all.
  """
  def setUp(self):
    self._state = (settings.USER_AGENT_INJECTION, settings.TARGET_OS, settings.TIME_RELATED_ATTACK, headers.send_request)
    settings.USER_AGENT_INJECTION, settings.TARGET_OS, settings.TIME_RELATED_ATTACK = None, settings.OS.UNIX, False
    self.sent = []
    headers.send_request = lambda request: (self.sent.append(request), False)[1]

  def tearDown(self):
    (settings.USER_AGENT_INJECTION, settings.TARGET_OS, settings.TIME_RELATED_ATTACK, headers.send_request) = self._state

  def test_a_character_latin_1_cannot_carry_goes_as_utf_8(self):
    value = "curl" + chr(0xff07) + "x"
    requests.user_agent_injection("http://t/a.php", value, settings.HTTPMETHOD.GET)
    self.assertEqual(1, len(self.sent))
    self.assertEqual(value.encode("utf-8"), self.sent[0].get_header(settings.USER_AGENT.capitalize()).encode("utf-8"))

  def test_a_latin_1_value_is_sent_as_it_was(self):
    requests.user_agent_injection("http://t/a.php", "curl;id", settings.HTTPMETHOD.GET)
    self.assertEqual("curl;id", self.sent[0].get_header(settings.USER_AGENT.capitalize()))

  def test_no_line_break_boundary_is_tested_in_a_header(self):
    from src.core.controller import handler
    def _breaks():
      boundaries = handler._boundary_combinations([" "], ["", "\n"], [""], settings.SEPARATORS_LVL1)
      return sum(1 for _, prefix, suffix, separator in boundaries if "\n" in prefix + separator + suffix or "\r" in prefix + separator + suffix)
    self.assertGreater(_breaks(), 0)
    settings.USER_AGENT_INJECTION = True
    self.assertEqual(0, _breaks())

class ResponseTimeSample(unittest.TestCase):
  """
  Which answers count as one, when the model that times them is being filled.
  """
  def setUp(self):
    self.ignore_code = list(settings.IGNORE_CODE)
    self.send_raw = headers.send_raw
    self.apply_request_policy = headers.apply_request_policy
    self.do_check = headers.do_check
    headers.apply_request_policy = lambda *a, **k: None
    headers.do_check = lambda *a, **k: None

  def tearDown(self):
    settings.IGNORE_CODE[:] = self.ignore_code
    headers.send_raw = self.send_raw
    headers.apply_request_policy = self.apply_request_policy
    headers.do_check = self.do_check

  # A target answering every request with the same error code, as '--ignore-code' was given for.
  def refuse_with(self, code):
    def send_raw(request, policy=True):
      # With a body, as a real error carries one: HTTPError(fp=None).read() raises KeyError on Python 3.8, 3.9 and 3.11.1 and gives b"" on 3.10 and 3.12.
      raise _urllib.error.HTTPError(request.full_url, code, "refused", {}, io.BytesIO(b""))
    headers.send_raw = send_raw

  def test_an_ignored_error_code_is_still_a_timed_answer(self):
    """
    Every technique reads such a response as the target speaking. Thrown away here, a target that
    answers each request the same way fills nothing in, and the run is stopped for having had no
    answer at all - on a parameter other techniques may already be confirmed on.
    """
    settings.IGNORE_CODE[:] = [500]
    self.refuse_with(500)
    sample = requests.quick_response_time_sample("http://127.0.0.1/x.php?a=1", "GET")
    self.assertIsNotNone(sample)
    self.assertGreaterEqual(sample, 0)

  def test_an_error_code_nobody_asked_to_ignore_is_not(self):
    settings.IGNORE_CODE[:] = []
    self.refuse_with(500)
    self.assertIsNone(requests.quick_response_time_sample("http://127.0.0.1/x.php?a=1", "GET"))

class ARequestWithoutAPayloadCarriesNoTag(unittest.TestCase):
  """
  The page and the response times a payload is read against come from requests with the payload
  left out. The tag that says where the payload goes is left out with it wherever it sits - in the
  URL while a body is also sent, in front of or inside the value, in a JSON body or in the path - so
  the target is asked about the value the user gave, not about one it may refuse.
  """
  def setUp(self):
    self._state = (menu.options.data, settings.TESTABLE_VALUE, settings.CUSTOM_INJECTION_MARKER, settings.VERBOSITY_LEVEL,
                   headers.send_raw, headers.apply_request_policy, headers.do_check)
    headers.apply_request_policy = lambda *a, **k: None
    headers.do_check = lambda *a, **k: None
    settings.VERBOSITY_LEVEL = 0
    self.sent = []
    def send_raw(request, policy=True):
      self.sent.append((request.full_url, request.data.decode() if request.data else None))
      return io.BytesIO(b"page")
    headers.send_raw = send_raw

  def tearDown(self):
    (menu.options.data, settings.TESTABLE_VALUE, settings.CUSTOM_INJECTION_MARKER, settings.VERBOSITY_LEVEL,
     headers.send_raw, headers.apply_request_policy, headers.do_check) = self._state

  # What each of the three requests without a payload sends for this URL and body.
  def _sent(self, url, data=None, value="127.0.0.1", marker=False):
    menu.options.data, settings.TESTABLE_VALUE, settings.CUSTOM_INJECTION_MARKER = data, value, marker
    self.sent = []
    requests.page_without_payload(url, "POST" if data else "GET")
    requests.quick_response_time_sample(url, "POST" if data else "GET")
    requests._measure_response_time_with_auth_handling(url, "POST" if data else "GET")
    self.assertEqual(3, len(self.sent))
    return self.sent

  def test_a_url_parameter_tested_while_a_body_is_sent(self):
    sent = self._sent("http://t/vhost?addr=127.0.0.1" + settings.INJECT_TAG + "&b=2", data="x=1")
    self.assertEqual([("http://t/vhost?addr=127.0.0.1&b=2", "x=1")] * 3, sent)

  def test_a_marker_in_front_of_the_value(self):
    sent = self._sent("http://t/vhost?addr=" + settings.INJECT_TAG + "127.0.0.1", marker=True)
    self.assertEqual([("http://t/vhost?addr=127.0.0.1", None)] * 3, sent)

  def test_a_marker_inside_the_value(self):
    sent = self._sent("http://t/vhost?addr=127.0" + settings.INJECT_TAG + ".0.1", marker=True)
    self.assertEqual([("http://t/vhost?addr=127.0.0.1", None)] * 3, sent)

  def test_a_marker_in_a_json_body(self):
    sent = self._sent("http://t/vhost", data='{"addr": "' + settings.INJECT_TAG + '127.0.0.1", "x": "1"}', marker=True)
    self.assertEqual([("http://t/vhost", '{"addr": "127.0.0.1", "x": "1"}')] * 3, sent)

  def test_a_marker_in_the_path(self):
    sent = self._sent("http://t/" + settings.INJECT_TAG + "127.0.0.1/vhost", marker=True)
    self.assertEqual([("http://t/127.0.0.1/vhost", None)] * 3, sent)

class AnHttpProxyFollowsARedirect(unittest.TestCase):
  """
  An HTTP proxy is named on each request, so the request a redirect builds went straight to the
  host it named, past the proxy the run was told to use.
  """
  def setUp(self):
    self._state = (menu.options.proxy, menu.options.ignore_proxy, menu.options.tor,
                   menu.options.tor_type, menu.options.proxy_cred, settings.PROXY_SCHEME,
                   settings.FOLLOW_REDIRECT)
    menu.options.proxy = "127.0.0.1:18093"
    menu.options.ignore_proxy = False
    menu.options.tor = False
    menu.options.proxy_cred = None
    settings.PROXY_SCHEME = "http"
    settings.FOLLOW_REDIRECT = True

  def tearDown(self):
    (menu.options.proxy, menu.options.ignore_proxy, menu.options.tor, menu.options.tor_type,
     menu.options.proxy_cred, settings.PROXY_SCHEME, settings.FOLLOW_REDIRECT) = self._state

  def _redirected(self, target="http://other.example/next"):
    from src.core.requests import redirection
    original = redirection.Request("http://first.example/a", method="GET")
    handler = redirection.RedirectHandler()
    return handler.redirect_request(original, None, 302, "Found", {}, target)

  def test_the_request_a_redirect_makes_goes_through_the_proxy(self):
    self.assertEqual("127.0.0.1:18093", self._redirected().host)

  def test_a_run_told_to_ignore_the_proxy_is_not_sent_through_it(self):
    menu.options.ignore_proxy = True
    self.assertEqual("other.example", self._redirected().host)

  def test_a_tor_run_leaves_it_to_the_opener_s_own_handler(self):
    menu.options.tor = True
    menu.options.tor_type = settings.PROXY_TYPE.HTTP
    self.assertEqual("other.example", self._redirected().host)

class AnErrorStatusIsKeptPerThread(unittest.TestCase):
  """
  Another thread's request cleared it, and the request that had been answered was sent again.
  """
  def test_what_one_thread_recorded_is_not_seen_by_another(self):
    import threading
    from src.core.requests import stability
    stability.set_last_http_error("answered 404")
    seen = []
    worker = threading.Thread(target=lambda: seen.append(stability.last_http_error()))
    worker.start()
    worker.join()
    self.assertEqual("answered 404", stability.last_http_error())
    self.assertEqual([None], seen)
    stability.set_last_http_error(None)

class ABodyTravelsWithAMarkedAddress(unittest.TestCase):
  def setUp(self):
    from src.core.requests import parameters
    self._state = (settings.USER_DEFINED_POST_DATA, settings.IGNORE_USER_DEFINED_POST_DATA, settings.TIME_RELATED_ATTACK,
                   headers.do_check, requests.get_request_response, requests.second_order_response)
    # Building a request reads the address and leaves what it learned in settings, which the other tests start from.
    import copy
    self._everything = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                            if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, tuple)))
    headers.do_check = lambda request: None
    self.sent = []
    requests.get_request_response = lambda request, **_: (self.sent.append(request), "")[1]
    requests.second_order_response = lambda payload: None
    settings.TIME_RELATED_ATTACK = False

  def tearDown(self):
    (settings.USER_DEFINED_POST_DATA, settings.IGNORE_USER_DEFINED_POST_DATA, settings.TIME_RELATED_ATTACK,
     headers.do_check, requests.get_request_response, requests.second_order_response) = self._state
    for name, value in self._everything.items():
      setattr(settings, name, value)

  def test_a_body_that_is_not_under_test_is_still_sent(self):
    settings.USER_DEFINED_POST_DATA = "b=2&csrf=xyz"
    settings.IGNORE_USER_DEFINED_POST_DATA = True
    requests.init_injection("1", "POST", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertEqual(b"b=2&csrf=xyz", self.sent[0].data)

class ACookiesFileIsReadForTheSiteItIsSentTo(unittest.TestCase):
  def setUp(self):
    self._state = (menu.options.url, menu.options.host)
    menu.options.url, menu.options.host = "http://127.0.0.1:18091/x.php?a=1", None

  def tearDown(self):
    menu.options.url, menu.options.host = self._state

  def _file(self, *rows):
    return "\n".join("\t".join(row) for row in rows)

  def test_only_the_cookies_of_that_site_are_sent(self):
    from src.core.requests import cookies
    content = self._file((".google.com", "TRUE", "/", "FALSE", "0", "SID", "g"),
                         (".bank.example", "TRUE", "/", "FALSE", "0", "session", "b"),
                         ("127.0.0.1", "FALSE", "/", "FALSE", "0", "PHPSESSID", "abc"))
    self.assertEqual("PHPSESSID=abc", cookies._parse_netscape_format(content))

  def test_an_expired_cookie_is_not_sent(self):
    from src.core.requests import cookies
    content = self._file(("127.0.0.1", "FALSE", "/", "FALSE", "1000", "old", "x"),
                         ("127.0.0.1", "FALSE", "/", "FALSE", "0", "kept", "y"))
    self.assertEqual("kept=y", cookies._parse_netscape_format(content))

  def test_the_file_is_read_again_for_each_target_of_many(self):
    # The target is handed in rather than read off the option, which belongs to whichever came first.
    from src.core.requests import cookies
    content = self._file(("127.0.0.1", "FALSE", "/", "FALSE", "0", "one", "1"),
                         ("other.example", "FALSE", "/", "FALSE", "0", "two", "2"))
    self.assertEqual("one=1", cookies._parse_netscape_format(content, "http://127.0.0.1:18091/x"))
    self.assertEqual("two=2", cookies._parse_netscape_format(content, "http://other.example/x"))

  def test_two_sets_of_cookies_are_sent_as_one(self):
    from src.core.requests import cookies
    for given, winning, sent in (("lang=el", "sid=good; ", "lang=el; sid=good"), ("sid=old; lang=el", "sid=good", "lang=el; sid=good"),
                                 (None, "sid=good; ", "sid=good"), ("lang=el", None, "lang=el"), (None, None, None), ("", "", None),
                                 ("a=1=2; flag; b=", "c=x y", "a=1=2; flag; b=; c=x y"), ("SID=1", "sid=2", "SID=1; sid=2"), ("a=1; a=2", "b=3", "a=1; a=2; b=3")):
      self.assertEqual(sent, cookies.merged(given, winning), (given, winning))

  def test_a_file_with_nothing_for_one_target_does_not_stop_the_run(self):
    import os, tempfile
    from src.core.requests import cookies
    path = os.path.join(tempfile.mkdtemp(prefix="commix-cookies-"), "cookies.txt")
    with open(path, "w") as handle:
      handle.write(self._file(("other.example", "FALSE", "/", "FALSE", "0", "two", "2")))
    state = menu.options.load_cookies
    menu.options.load_cookies = path
    try:
      self.assertIsNone(cookies.load_cookies("http://127.0.0.1:18091/x", strict=False))
      with self.assertRaises(SystemExit):
        out = settings.print_data_to_stdout
        settings.print_data_to_stdout = lambda *args: None
        try:
          cookies.load_cookies("http://127.0.0.1:18091/x")
        finally:
          settings.print_data_to_stdout = out
    finally:
      menu.options.load_cookies = state

  def test_a_name_the_run_gave_as_host_stands_for_the_site(self):
    from src.core.requests import cookies
    menu.options.host = "app.example:8080"
    content = self._file((".example", "TRUE", "/", "FALSE", "0", "sid", "z"))
    self.assertEqual("sid=z", cookies._parse_netscape_format(content))

  def test_a_host_only_cookie_is_not_sent_to_a_subdomain(self):
    from src.core.requests import cookies
    content = self._file(("example.com", "FALSE", "/", "FALSE", "0", "hostonly", "h"),
                         ("example.com", "TRUE", "/", "FALSE", "0", "domainwide", "d"))
    self.assertEqual("domainwide=d", cookies._parse_netscape_format(content, "http://www.example.com/x"))
    self.assertEqual("hostonly=h; domainwide=d", cookies._parse_netscape_format(content, "http://example.com/x"))

  def test_a_cookie_path_matches_whole_folders_only(self):
    from src.core.requests import cookies
    content = self._file(("127.0.0.1", "FALSE", "/admin", "FALSE", "0", "admin", "a"))
    self.assertEqual("admin=a", cookies._parse_netscape_format(content, "http://127.0.0.1/admin"))
    self.assertEqual("admin=a", cookies._parse_netscape_format(content, "http://127.0.0.1/admin/panel"))
    self.assertEqual("", cookies._parse_netscape_format(content, "http://127.0.0.1/administrator"))
    self.assertEqual("", cookies._parse_netscape_format(content, "http://127.0.0.1/admin2"))

class AScriptIsMinedOnlyFromTheSiteItIsOn(unittest.TestCase):
  def test_an_address_that_merely_contains_the_site_s_name_is_not_the_site(self):
    from src.core.requests import mining
    page = ('<script src="/a.js"></script>'
            '<script src="https://evil.example/a.js?x=127.0.0.1:18091"></script>'
            '<script src="//127.0.0.1:18091.evil.example/b.js"></script>')
    self.assertEqual(["http://127.0.0.1:18091/a.js"], mining.script_sources("http://127.0.0.1:18091/p", page))

class AnArrayBodyStaysAnArray(unittest.TestCase):
  def test_the_objects_of_an_array_are_all_kept(self):
    import json
    from src.core.requests import parameters
    tag = settings.INJECT_TAG
    body = parameters.json_int_check('[{"cmd":"1' + tag + '","k":"v"},{"cmd":"2"}]', "1")
    self.assertEqual([{"cmd": "1" + tag, "k": "v"}, {"cmd": "2"}], json.loads(body))

  def test_the_array_is_text_again_when_it_is_sent(self):
    # 'json_data' handed back the parsed list where it could not rebuild it - which the request then
    # could not encode, and every injection request of the run failed without a word.
    import json
    from src.core.controller import checks
    tag = settings.INJECT_TAG
    sent = checks.json_data('[{"cmd":"1' + tag + '"},{"cmd":"2"}]')
    self.assertTrue(isinstance(sent, str))
    self.assertEqual([{"cmd": "1" + tag}, {"cmd": "2"}], json.loads(sent))

  def test_a_body_that_cannot_be_rebuilt_is_handed_back_as_it_came(self):
    from src.core.controller import checks
    for body in ('[{"a":', "not json at all"):
      self.assertEqual(body, checks.json_data(body))

  def test_the_body_is_handed_back_as_it_was_given(self):
    from src.core.controller import checks
    for body in ('{"map":{"0":"x","1":"y"},"big":1E5,"dup":1,"dup":2}', '[{"a":1.50},{"0":"x"}]', '{\n  "a": [ 1 ]\n}'):
      self.assertEqual(body, checks.json_data(body))

  def test_an_object_is_still_an_object(self):
    import json
    from src.core.requests import parameters
    tag = settings.INJECT_TAG
    self.assertEqual({"cmd": "1" + tag}, json.loads(parameters.json_int_check('{"cmd":"1' + tag + '"}', "1")))

class ALoneSurrogateInABodyIsWrittenBackEscaped(unittest.TestCase):
  """
  A JSON escape may stand for half a pair, which parses to a character no codec writes: the body
  rebuilt around it could not be encoded, and the run ended on an unhandled error.
  """
  def setUp(self):
    self._formatting = settings.JSON_FORMATTING

  def tearDown(self):
    settings.JSON_FORMATTING = self._formatting

  def _sent(self, body):
    import json
    from collections import OrderedDict
    from src.core.controller import checks
    settings.JSON_FORMATTING = checks.json_formatting(body)
    return checks.format_json(json.loads(body, object_pairs_hook=OrderedDict))

  def test_the_body_encodes_and_keeps_the_escape(self):
    sent = self._sent('{"note":"x\\ud800y","user":"abc"}')
    sent.encode(settings.DEFAULT_CODEC)
    self.assertIn("\\ud800", sent)

  def test_a_whole_pair_is_still_the_character_it_stands_for(self):
    self.assertIn(u"\U0001f600", self._sent('{"e":"\\ud83d\\ude00"}'))

class CompressionIsOnlyPutBackByTheLastRequestThatTurnedItOff(unittest.TestCase):
  def test_the_first_to_finish_does_not_put_it_back_under_another(self):
    from src.core.techniques.boolean_based import bb_injector
    saved = settings.PAGE_COMPRESSION
    try:
      settings.PAGE_COMPRESSION = True
      bb_injector._compression_off()
      bb_injector._compression_off()
      bb_injector._compression_restore()
      self.assertFalse(settings.PAGE_COMPRESSION)
      bb_injector._compression_restore()
      self.assertTrue(settings.PAGE_COMPRESSION)
    finally:
      settings.PAGE_COMPRESSION = saved

class ALowFixesInTheRequests(unittest.TestCase):
  def test_a_code_stands_alone_or_is_not_named(self):
    self.assertEqual([], requests.named_status_codes(Exception(), "IncompleteRead(4012 bytes read, 3 more expected)"))
    self.assertEqual(["401"], requests.named_status_codes(Exception(), "HTTP Error 401: Unauthorized"))
    error = _urllib.error.HTTPError("http://t/", 404, "Not Found", {}, None)
    self.assertEqual(["404"], requests.named_status_codes(error, str(error)))

  def test_a_realm_is_read_wherever_it_sits(self):
    self.assertEqual("My Realm", headers.realm_of('Digest qop="auth", realm="My Realm", nonce="x"'))
    self.assertEqual("plain", headers.realm_of("Basic realm=plain"))
    self.assertIsNone(headers.realm_of("Basic"))

  def test_a_chunk_is_sized_in_bytes(self):
    from src.core.requests import chunked
    body = chunked.split_post_data("\u0391\u03b8\u03ae\u03bd\u03b1")
    sizes = [int(line.split(";")[0], 16) for line in body.split("\r\n")[0:-3:2]]
    self.assertEqual(len("\u0391\u03b8\u03ae\u03bd\u03b1".encode("utf-8")), sum(sizes))

  def test_a_redirect_leaves_the_host_and_what_was_said_to_it_behind(self):
    from src.core.requests import redirection
    state = (menu.options.proxy, settings.FOLLOW_REDIRECT)
    menu.options.proxy, settings.FOLLOW_REDIRECT = None, True
    try:
      original = redirection.Request("https://a.example/x", headers={"Host": "a.example", "Cookie": "s=1", "X-Api-Key": "k", "Accept": "*/*"}, method="GET")
      handler = redirection.RedirectHandler()
      across = handler.redirect_request(original, None, 302, "Found", {}, "https://b.example/n")
      self.assertEqual(["Accept"], sorted(across.headers))
      downgraded = handler.redirect_request(original, None, 302, "Found", {}, "http://a.example/n")
      self.assertNotIn("Cookie", downgraded.headers)
      same = handler.redirect_request(original, None, 302, "Found", {}, "https://a.example/n")
      self.assertIn("Cookie", same.headers)
    finally:
      menu.options.proxy, settings.FOLLOW_REDIRECT = state

class ARedirectToTheSameHostKeepsWhatWasSaidToIt(unittest.TestCase):
  """
  The name of a host is the same in any case, and a port left out is the scheme's own: a redirect
  between those spellings is still a redirect to the one host, and the cookie and the credentials go
  with it. Compared as the text of the address, it was taken for another host and they were dropped.
  """
  def setUp(self):
    self._state = (menu.options.proxy, settings.FOLLOW_REDIRECT, menu.options.drop_set_cookie)
    menu.options.proxy, settings.FOLLOW_REDIRECT, menu.options.drop_set_cookie = None, True, True

  def tearDown(self):
    menu.options.proxy, settings.FOLLOW_REDIRECT, menu.options.drop_set_cookie = self._state

  def _carried(self, origin, target):
    from src.core.requests import redirection
    request = redirection.Request(origin, headers={"Host": "a.example", "Cookie": "s=1", "Authorization": "Basic eA==", "X-Api-Key": "k", "Accept": "*/*"}, method="GET")
    return sorted(redirection.RedirectHandler().redirect_request(request, None, 302, "Found", {}, target).headers)

  def test_the_same_host_in_another_case_keeps_everything(self):
    self.assertEqual(["Accept", "Authorization", "Cookie", "Host", "X-api-key"], self._carried("http://a.example/x", "http://A.EXAMPLE/n"))

  def test_a_port_the_scheme_implies_is_the_same_host(self):
    for origin, target in (("http://a.example/x", "http://a.example:80/n"), ("https://a.example/x", "https://a.example:443/n"),
                           ("http://a.example:80/x", "http://a.example/n")):
      self.assertIn("Cookie", self._carried(origin, target), origin + " -> " + target)

  def test_another_port_or_host_is_still_another_host(self):
    for target in ("http://a.example:8080/n", "http://b.example/n", "http://a.example.evil/n", "http://evil.a.example/n"):
      self.assertEqual(["Accept"], self._carried("http://a.example/x", target), target)

  def test_a_port_that_is_not_a_number_is_compared_as_written(self):
    from src.core.requests import redirection
    parts = _urllib.parse.urlparse
    self.assertTrue(redirection.same_host(parts("http://a.example:x/"), parts("http://a.example:x/")))
    self.assertFalse(redirection.same_host(parts("http://a.example:x/"), parts("http://a.example:y/")))

  def test_a_secure_request_still_does_not_hand_its_cookie_to_plain_http(self):
    self.assertNotIn("Cookie", self._carried("https://a.example/x", "http://a.example/n"))

class MiningSkipsOnlyTheNamesTheAddressCarries(unittest.TestCase):
  def test_a_name_inside_another_is_not_carried(self):
    from src.core.requests import mining
    originals = (mining._candidates, mining._page)
    sent = []
    mining._candidates = lambda: ["id", "userid", "data", "metadata"]
    mining._page = lambda url, method: (sent.append(url), "same page")[1]
    try:
      mining.mine_parameters("http://t/a?userid=1&metadata=2", "GET")
    finally:
      mining._candidates, mining._page = originals
    asked = [url for url in sent if "&id=" in url or "&data=" in url]
    self.assertTrue(asked, "'id' and 'data' were never asked for")
    # 'userid' and 'metadata' are the address's own, and are not asked for a second time.
    self.assertTrue(all(url.count("userid=") == 1 and url.count("metadata=") == 1 for url in sent))

  def test_the_decoys_go_in_ahead_of_a_fragment(self):
    from src.core.requests import mining
    self.assertTrue(mining._with("http://t/a?x=1#f", ["id"]).endswith("#f"))
    self.assertIn("?id=", mining._with("http://t/a#f", ["id"]))

class AConnectionThatFailedIsNotAWrongPassword(unittest.TestCase):
  def setUp(self):
    from src.core.requests import authentication
    self.module = authentication
    self._once = authentication._try_credentials_once

  def tearDown(self):
    self.module._try_credentials_once = self._once

  def _answers(self, *answers):
    queue = list(answers)
    self.module._try_credentials_once = lambda *args: queue.pop(0)
    return self.module._try_credentials("http://t/", "r", "GET", "basic", "u", "p")

  def test_a_pair_that_got_through_on_the_second_try_is_right(self):
    self.assertTrue(self._answers(None, True))

  def test_a_pair_the_target_refused_is_not_asked_again(self):
    self.assertFalse(self._answers(False))

  def test_a_target_never_reached_leaves_the_pair_unproved(self):
    self.assertFalse(self._answers(None, None, None))

class ARequestIsTimedForWhatTheTargetDid(unittest.TestCase):
  """
  The plain baseline is taken outside the pacing and the token fetch, and a probe was taken inside
  them: with a delay of any size every undelayed probe was later than the baseline's threshold, and
  was read as the payload having asked for it.
  """
  def setUp(self):
    import copy
    self._everything = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                            if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, tuple)))
    self._saved = (headers.do_check, requests.get_request_response, requests.second_order_response, headers.send_request)
    requests.second_order_response = lambda payload: None
    settings.TIME_RELATED_ATTACK = True
    settings.DELAY, settings.ADAPTIVE_DELAY = 0.3, 0
    self._jitter = menu.options.jitter
    menu.options.jitter = None

  def tearDown(self):
    headers.do_check, requests.get_request_response, requests.second_order_response, headers.send_request = self._saved
    menu.options.jitter = self._jitter
    for name, value in self._everything.items():
      setattr(settings, name, value)

  def test_the_pacing_a_run_keeps_is_not_the_targets_time(self):
    headers.do_check = lambda request: None
    requests.get_request_response = lambda request, **_: (headers.apply_request_policy(), "")[1]
    elapsed, _ = requests.init_injection("1", "GET", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertLess(elapsed, 0.15)

  def test_a_token_fetched_for_the_request_is_not_the_targets_time(self):
    import time
    from src.core.requests import stability
    def fetch(request):
      with stability.excluded_span():
        time.sleep(0.3)
    headers.do_check = fetch
    requests.get_request_response = lambda request, **_: ""
    elapsed, _ = requests.init_injection("1", "GET", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertLess(elapsed, 0.15)

  def test_what_the_target_took_is_still_counted(self):
    import time
    headers.do_check = lambda request: None
    requests.get_request_response = lambda request, **_: (headers.apply_request_policy(), time.sleep(0.3), "")[2]
    elapsed, _ = requests.init_injection("1", "GET", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertGreaterEqual(elapsed, 0.28)
    self.assertLess(elapsed, 0.5)

  def test_a_header_injection_is_timed_the_same_way(self):
    headers.send_request = lambda request: (headers.apply_request_policy(), "")[1]
    elapsed = requests.header_injection("http://t/x.php", "1", "GET", lambda request, payload: None)
    self.assertLess(elapsed, 0.15)

  def test_a_span_inside_a_span_is_one_stretch_of_time(self):
    import time
    from src.core.requests import stability
    before = stability.excluded_seconds()
    with stability.excluded_span():
      with stability.excluded_span():
        time.sleep(0.1)
    spent = stability.excluded_seconds() - before
    self.assertGreaterEqual(spent, 0.09)
    self.assertLess(spent, 0.17)

  def test_the_time_is_kept_per_thread(self):
    import time
    import threading
    from src.core.requests import stability
    seen = []
    def work():
      with stability.excluded_span():
        time.sleep(0.1)
    worker = threading.Thread(target=work)
    before = stability.excluded_seconds()
    worker.start()
    worker.join()
    self.assertEqual(before, stability.excluded_seconds())

class AGivenUpTimeoutIsNotReadAsADelay(unittest.TestCase):
  """
  '--ignore-timeouts' gives up on a request that never answered rather than treating the target as
  unreachable - but the elapsed time of that give-up is the connection timeout's own length, not
  anything the target did, and reading it as a delay could confirm a finding from a target that
  never ran anything at all.
  """
  def setUp(self):
    import copy
    from src.core.requests import stability
    self._everything = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                            if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, tuple)))
    self._saved = (headers.do_check, requests.get_request_response, requests.second_order_response, headers.send_request)
    self._ignore_timeouts = menu.options.ignore_timeouts
    headers.do_check = lambda request: None
    requests.second_order_response = lambda payload: None
    menu.options.ignore_timeouts = True
    settings.TIME_RELATED_ATTACK = True
    settings.TIME_RELATED_ATTACK_RETRIES = 2
    stability.clear_gave_up_on_timeout()

  def tearDown(self):
    from src.core.requests import stability
    headers.do_check, requests.get_request_response, requests.second_order_response, headers.send_request = self._saved
    menu.options.ignore_timeouts = self._ignore_timeouts
    stability.clear_gave_up_on_timeout()
    for name, value in self._everything.items():
      setattr(settings, name, value)

  def test_every_attempt_timing_out_reads_as_no_answer(self):
    from src.core.requests import stability
    def never_answers(request, **_):
      stability.note_gave_up_on_timeout()
      return False
    requests.get_request_response = never_answers
    elapsed, _ = requests.init_injection("1", "GET", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertIsNone(elapsed)

  def test_a_real_answer_after_a_failed_attempt_is_still_timed(self):
    calls = []
    # Failed without being given up on for lateness, which is what the time-related resend is for.
    def answers_on_second_try(request, **_):
      calls.append(request)
      if len(calls) == 1:
        return False
      return ""
    requests.get_request_response = answers_on_second_try
    elapsed, _ = requests.init_injection("1", "GET", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertEqual(2, len(calls))
    self.assertIsNotNone(elapsed)
    self.assertGreaterEqual(elapsed, 0.0)

  def test_a_request_given_up_on_for_lateness_is_sent_once(self):
    from src.core.requests import stability
    calls = []
    def never_answers(request, **_):
      calls.append(request)
      stability.note_gave_up_on_timeout()
      return False
    requests.get_request_response = never_answers
    elapsed, _ = requests.init_injection("1", "GET", "http://t/x.php?a=1" + settings.INJECT_TAG)
    self.assertEqual(1, len(calls))
    self.assertIsNone(elapsed)

  def test_a_header_given_up_on_for_lateness_is_sent_once(self):
    from src.core.requests import stability
    calls = []
    def never_answers(request):
      calls.append(request)
      stability.note_gave_up_on_timeout()
      return False
    headers.send_request = never_answers
    elapsed = requests.header_injection("http://t/x.php", "1", "GET", lambda request, payload: None)
    self.assertEqual(1, len(calls))
    self.assertIsNone(elapsed)

  def test_a_header_injection_given_up_on_is_not_read_as_a_delay(self):
    from src.core.requests import stability
    headers.send_request = lambda request: (stability.note_gave_up_on_timeout(), False)[1]
    elapsed = requests.header_injection("http://t/x.php", "1", "GET", lambda request, payload: None)
    self.assertIsNone(elapsed)

  def test_time_related_shell_reads_no_answer_as_not_delayed(self):
    from src.core.controller import checks
    self.assertFalse(checks.time_related_shell(None, 5))

  def test_a_give_up_is_not_folded_into_the_timing_model(self):
    from src.core.controller import checks
    state = (list(settings.PROBE_RESPONSE_TIMES), list(settings.RESPONSE_TIMES))
    try:
      checks.record_probe_response_time(None)
      checks.record_baseline_response_time(None)
      self.assertEqual(state[0], settings.PROBE_RESPONSE_TIMES)
      self.assertEqual(state[1], settings.RESPONSE_TIMES)
    finally:
      settings.PROBE_RESPONSE_TIMES[:], settings.RESPONSE_TIMES[:] = state

class ARedirectToHttpsNamesItsOwnHost(AnHttpProxyFollowsARedirect):
  """
  A redirect to an HTTPS address through an HTTP proxy names the new host, not the proxy, as the host it asks.
  """
  def test_a_redirect_to_https_names_its_own_host_not_the_proxy(self):
    self.assertEqual("other.example", self._redirected("https://other.example/next").get_header("Host"))

class APlainRequestReachesAnHttpProxyInPlainAfterTheTargetTurnedHttps(AnHttpProxyFollowsARedirect):
  """
  Once a redirect had taken the target to HTTPS, every plain request after it was sent to the HTTP
  proxy over TLS - the proxy never read a request, and the run ended unable to establish SSL.
  """
  def setUp(self):
    AnHttpProxyFollowsARedirect.setUp(self)
    self._scheme = settings.SCHEME
    settings.SCHEME = "https"

  def tearDown(self):
    settings.SCHEME = self._scheme
    AnHttpProxyFollowsARedirect.tearDown(self)

  def test_a_plain_request_goes_to_the_proxy_in_plain(self):
    from src.core.requests import proxy
    request = _urllib.request.Request("http://first.example/a")
    proxy.apply_to_request(request)
    self.assertEqual(("http", "127.0.0.1:18093", None), (request.type, request.host, request._tunnel_host))

  def test_an_https_request_is_still_tunnelled_whatever_the_target_s_scheme(self):
    from src.core.requests import proxy
    settings.SCHEME = "http"
    request = _urllib.request.Request("https://other.example/next")
    proxy.apply_to_request(request)
    self.assertEqual(("https", "127.0.0.1:18093", "other.example"), (request.type, request.host, request._tunnel_host))

if __name__ == "__main__":
  unittest.main()

class AStatusIsReadOnEveryRequestNotJustTheFirst(unittest.TestCase):
  """
  What a status says about the target is true of whichever request it answered. Read only on the
  run's opening request, a '414' went unexplained, a chunked body the target would not take was
  never sent again without it, and every other error code passed in silence.
  """
  def setUp(self):
    self._state = (settings.TOTAL_OF_REQUESTS, set(settings.WARNED_HTTP_ERROR_CODES),
                   settings.print_data_to_stdout, settings.USER_DEFINED_POST_DATA)
    self.said = []
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))
    settings.WARNED_HTTP_ERROR_CODES = set()
    # Well past the opening request, which is where every real payload is sent from.
    settings.TOTAL_OF_REQUESTS = 42

  def tearDown(self):
    (settings.TOTAL_OF_REQUESTS, settings.WARNED_HTTP_ERROR_CODES,
     settings.print_data_to_stdout, settings.USER_DEFINED_POST_DATA) = self._state

  def _refused(self, code, reason):
    return _urllib.error.HTTPError("http://target/x", code, reason, {}, None)

  def test_a_request_line_the_target_will_not_take_is_explained(self):
    requests.request_failed(self._refused(414, "Request-URI Too Long"))
    said = " ".join(self.said)
    self.assertIn("414", said)
    self.assertIn("longer than it accepts", said)

  def test_the_way_past_it_is_named(self):
    settings.USER_DEFINED_POST_DATA = ""
    requests.request_failed(self._refused(414, "Request-URI Too Long"))
    self.assertIn("--data", " ".join(self.said))

  def test_any_other_error_code_is_still_reported_as_interference(self):
    requests.request_failed(self._refused(500, "Internal Server Error"))
    self.assertIn("could interfere", " ".join(self.said))

  def test_a_chunked_body_the_target_will_not_read_is_turned_off(self):
    from src.core.parse import cmdline as menu
    self._chunked = (menu.options.chunked, settings.CHUNKED_UNSUPPORTED)
    try:
      menu.options.chunked, settings.CHUNKED_UNSUPPORTED = True, False
      self.assertTrue(requests.request_failed(self._refused(405, "Method Not Allowed")))
      self.assertFalse(menu.options.chunked)
      self.assertIn("chunked", " ".join(self.said))
    finally:
      menu.options.chunked, settings.CHUNKED_UNSUPPORTED = self._chunked

  def test_it_is_said_once_rather_than_on_every_request_that_is_refused(self):
    for _ in range(4):
      requests.request_failed(self._refused(414, "Request-URI Too Long"))
    self.assertEqual(1, len([_ for _ in self.said if "longer than it accepts" in _]))

class A404ToTheProtectionProbeIsTheProbeRefused(unittest.TestCase):
  """
  The ordinary request is answered before the protection probe is sent, so a '404' to the probe
  says the probe was refused - not that the URL is wrong. Read as the latter, a '--batch' run quit
  on a target that answered it.
  """
  def setUp(self):
    from src.core.controller import checks
    self.checks = checks
    self._state = (settings.INIT_TEST, settings.WAF_PROBE_IN_FLIGHT, settings.print_data_to_stdout,
                   set(settings.WARNED_HTTP_ERROR_CODES), checks.page_not_found)
    self.asked = []
    checks.page_not_found = lambda err=None: (self.asked.append(err), "quit")[1]
    settings.print_data_to_stdout = lambda text: None
    settings.INIT_TEST = True

  def tearDown(self):
    (settings.INIT_TEST, settings.WAF_PROBE_IN_FLIGHT, settings.print_data_to_stdout,
     settings.WARNED_HTTP_ERROR_CODES, self.checks.page_not_found) = self._state

  def _404(self):
    return requests.request_failed(_urllib.error.HTTPError("http://target/x?ABCD=probe", 404, "Not Found", {}, None))

  def test_the_probe_refused_is_not_a_page_not_found(self):
    settings.WAF_PROBE_IN_FLIGHT = True
    self.assertIs(False, self._404())
    self.assertEqual([], self.asked)

  def test_the_ordinary_request_answered_404_still_is(self):
    settings.WAF_PROBE_IN_FLIGHT = False
    self.assertEqual("quit", self._404())
    self.assertEqual(1, len(self.asked))

class WhatARedirectSaidIsTrueOfItsOwnRequest(unittest.TestCase):
  """
  The code is set by the redirect handler as a request is answered. Never cleared, it outlived that
  request: the one named in the question put to the user, and read by whatever asked later whether
  a redirect had happened at all, was whichever the run had last been sent anywhere.
  """
  def setUp(self):
    self._state = (settings.REDIRECT_CODE, settings.DELAY, settings.ADAPTIVE_DELAY,
                   settings.REQUEST_COUNTER, menu.options.jitter, menu.options.proxy_freq,
                   menu.options.safe_freq)
    settings.DELAY = 0
    settings.ADAPTIVE_DELAY = 0
    menu.options.jitter = 0
    menu.options.proxy_freq = None
    menu.options.safe_freq = None

  def tearDown(self):
    (settings.REDIRECT_CODE, settings.DELAY, settings.ADAPTIVE_DELAY, settings.REQUEST_COUNTER,
     menu.options.jitter, menu.options.proxy_freq, menu.options.safe_freq) = self._state

  def test_a_request_does_not_start_carrying_the_one_before_it(self):
    settings.REDIRECT_CODE = 301
    headers.apply_request_policy()
    self.assertFalse(settings.REDIRECT_CODE)

  def test_a_request_that_was_never_redirected_says_so(self):
    headers.apply_request_policy()
    self.assertEqual("", settings.REDIRECT_CODE)


class ACodeTheRequestWentLookingForIsNotInterference(unittest.TestCase):
  """
  The read that checks whether the output file is still served answers "deleted" with a '404', so
  warning about it told the operator that the one thing which had gone right might be interfering
  with the tests.
  """
  def setUp(self):
    self._state = (settings.TOTAL_OF_REQUESTS, set(settings.WARNED_HTTP_ERROR_CODES))
    # Past the first request, which is where this warning used to be confined.
    settings.TOTAL_OF_REQUESTS = 42
    settings.WARNED_HTTP_ERROR_CODES = set()
    self.said = []
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))

  def tearDown(self):
    settings.print_data_to_stdout = self._print
    settings.TOTAL_OF_REQUESTS, settings.WARNED_HTTP_ERROR_CODES = self._state
    settings.set_side_request("file_check", False)

  def _not_found(self):
    return _urllib.error.HTTPError("http://t/o.txt", 404, "Not Found", {}, None)

  def test_a_404_on_an_ordinary_request_is_still_worth_saying(self):
    requests.request_failed(self._not_found())
    self.assertTrue([_ for _ in self.said if "could interfere" in _])

  def test_the_file_check_is_not_warned_about_for_finding_what_it_asked(self):
    settings.set_side_request("file_check", True)
    requests.request_failed(self._not_found())
    self.assertFalse([_ for _ in self.said if "could interfere" in _])

  def test_the_check_puts_the_marker_back_when_it_is_done(self):
    from src.core.controller import checks
    settings.DEFINED_WEBROOT = ""
    checks.output_file_still_served()
    self.assertFalse(settings.in_side_request("file_check"))

class AnOperatingSystemIsNamedOnce(unittest.TestCase):
  """
  The X-Powered-By header and the Server header are both read for the operating system, and a
  packaged build names its distribution in the first ("1ubuntu1") as the server names it in the
  second ("(Ubuntu)"). One system, said once, and spelled the way the list spells it.
  """
  NAMES = ("VERBOSITY_LEVEL", "TARGET_OS", "OS_HINTED", "TARGET_OS_NAMES_SAID", "WEB_ROOT", "DEFAULT_WEB_ROOT")

  def setUp(self):
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._os, self._shellshock = menu.options.os, menu.options.shellshock
    menu.options.os, menu.options.shellshock = None, False
    settings.VERBOSITY_LEVEL = 1
    settings.TARGET_OS_NAMES_SAID = set()
    self.said = []
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))

  def tearDown(self):
    settings.print_data_to_stdout = self._print
    for name, value in self._saved.items():
      setattr(settings, name, value)
    menu.options.os, menu.options.shellshock = self._os, self._shellshock

  def _named(self):
    return [_ for _ in self.said if "operating system is" in _]

  def test_the_same_system_in_both_headers_is_said_once(self):
    requests.check_os("PHP/8.3.6-1ubuntu1")
    requests.check_os("nginx/1.24.0 (Ubuntu)")
    self.assertEqual(1, len(self._named()))
    self.assertIn("'Ubuntu'", self._named()[0])

  def test_two_different_systems_are_both_said(self):
    requests.check_os("PHP/8.3.6-1ubuntu1")
    requests.check_os("Apache/2.4.58 (Debian)")
    self.assertEqual(2, len(self._named()))

  def test_a_system_named_with_os_does_not_relabel_the_banner(self):
    menu.options.os = "Windows"
    requests.check_os("nginx/1.24.0 (Ubuntu)")
    self.assertEqual(settings.OS.WINDOWS, settings.TARGET_OS)
    self.assertIn("'Ubuntu' (Unix-like)", self._named()[0])

  def test_a_windows_banner_is_labelled_windows_whatever_os_names(self):
    menu.options.os = "Unix"
    requests.check_os("Microsoft-IIS/10.0")
    self.assertIn("(Windows)", self._named()[0])

class ABodyIsUrlEncodedOnlyWhereItGoesOutAsAForm(unittest.TestCase):
  """
  A form body is URL-decoded by the target, so the payload is encoded for it; a multipart or plain-text
  body is not, and a payload encoded for one arrives as '%3B' and '%20' where ';' and ' ' were meant.
  Which one a request is comes from the Content-Type it goes out with - the default, one the user names
  with '-H' or '--headers', or the one a request file carries - not from the look of the body.
  """
  def setUp(self):
    import copy
    self._everything = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                            if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("data", "header", "headers", "requestfile", "logfile", "batch", "url"))
    self._sending = (requests.get_request_response, requests.second_order_response)
    menu.options.header = menu.options.headers = menu.options.requestfile = menu.options.logfile = None
    menu.options.batch, menu.options.url = True, "http://t/upload.php"
    settings.EXTRA_HTTP_HEADERS, settings.RAW_HTTP_HEADERS, settings.TIME_RELATED_ATTACK = False, "", False
    self.sent = []
    requests.get_request_response = lambda request, **_: (self.sent.append(request), "")[1]
    requests.second_order_response = lambda payload: None

  def tearDown(self):
    requests.get_request_response, requests.second_order_response = self._sending
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._everything.items():
      setattr(settings, name, value)

  def _form(self):
    menu.options.data = "host=127.0.0.1&x=1"
    # As a run sets it on finding '-H' or '--headers' among the options.
    settings.EXTRA_HTTP_HEADERS = bool(menu.options.header or menu.options.headers)
    return requests.headers.form_encoded_request(menu.options.url, "POST")

  def test_a_body_with_no_type_named_goes_out_as_a_form(self):
    self.assertTrue(self._form())

  def test_a_form_type_named_with_its_charset_is_still_a_form(self):
    menu.options.header = "Content-Type: application/x-www-form-urlencoded; charset=UTF-8"
    self.assertTrue(self._form())

  def test_a_multipart_type_named_with_h_is_not_a_form(self):
    menu.options.header = "Content-Type: multipart/form-data; boundary=BB"
    self.assertFalse(self._form())

  def test_a_type_named_with_headers_is_not_a_form(self):
    menu.options.headers = "Accept: */*" + settings.END_LINE.ESCAPED_LF + "Content-Type: text/plain"
    self.assertFalse(self._form())

  def test_the_type_a_request_file_carries_decides(self):
    menu.options.requestfile = "request.txt"
    settings.RAW_HTTP_HEADERS = "Host: t" + settings.END_LINE.ESCAPED_LF + "Content-Type: multipart/form-data; boundary=BB"
    self.assertFalse(self._form())

  def _sent_body(self):
    menu.options.data = settings.USER_DEFINED_POST_DATA = "host=127.0.0.1" + settings.INJECT_TAG + "&x=1"
    settings.EXTRA_HTTP_HEADERS = bool(menu.options.header or menu.options.headers)
    requests.init_injection(";echo a b;", "POST", menu.options.url)
    return self.sent[-1].data.decode()

  def test_the_payload_is_encoded_in_a_form(self):
    self.assertIn("%3Becho%20a%20b%3B", self._sent_body())

  def test_the_payload_goes_as_written_in_a_plain_text_body(self):
    menu.options.header = "Content-Type: text/plain"
    body = self._sent_body()
    self.assertIn(";echo a b;", body)
    self.assertNotIn("%3B", body)

class AChunkedBodyKeepsItsFramingHeaderAcrossARedirect(unittest.TestCase):
  """
  '--chunked' frames the body by hand and says so in a header that is not carried over a redirect,
  while the framed body is: the target then read the chunk sizes as part of the value.
  """
  def setUp(self):
    self._state = (menu.options.proxy, menu.options.ignore_proxy, menu.options.tor, settings.FOLLOW_REDIRECT)
    menu.options.proxy, menu.options.ignore_proxy, menu.options.tor, settings.FOLLOW_REDIRECT = None, False, False, True

  def tearDown(self):
    menu.options.proxy, menu.options.ignore_proxy, menu.options.tor, settings.FOLLOW_REDIRECT = self._state

  def _redirected(self, code, chunked=True):
    from src.core.requests import redirection
    original = redirection.Request("http://first.example/a", data=b"7\r\na=1&b=2\r\n0\r\n\r\n", method="POST")
    if chunked:
      original.add_unredirected_header(settings.TRANSFER_ENCODING, "chunked")
    return redirection.RedirectHandler().redirect_request(original, None, code, "Moved", {}, "http://first.example/b")

  def test_a_redirect_that_keeps_the_body_keeps_the_header(self):
    for code in (301, 302, 307, 308):
      request = self._redirected(code)
      self.assertEqual("chunked", request.get_header(settings.TRANSFER_ENCODING.capitalize()), code)
      self.assertEqual(b"7\r\na=1&b=2\r\n0\r\n\r\n", request.data)

  def test_a_redirect_to_get_sends_neither(self):
    request = self._redirected(303)
    self.assertIsNone(request.data)
    self.assertIsNone(request.get_header(settings.TRANSFER_ENCODING.capitalize()))

  def test_a_body_that_was_not_framed_gains_no_header(self):
    self.assertIsNone(self._redirected(307, chunked=False).get_header(settings.TRANSFER_ENCODING.capitalize()))

class ACookieTheServerSetsIsKeptCurrent(unittest.TestCase):
  """
  Only the last answer of a request had its cookies read, so the session a login redirect hands out
  was never used, and a cookie the server renewed kept the value it was first given.
  """
  def setUp(self):
    self._options = dict((name, getattr(menu.options, name)) for name in ("cookie", "batch", "drop_set_cookie", "proxy", "ignore_proxy", "tor", "level"))
    self._level = (settings.INJECTION_LEVEL, settings.COOKIE_INJECTION)
    menu.options.level, settings.INJECTION_LEVEL, settings.COOKIE_INJECTION = None, 1, None
    self._settings = (settings.DECLARED_COOKIES, set(settings.SERVER_SET_COOKIES), settings.RENEW_DECLARED_COOKIES, settings.CRAWLING, settings.FOLLOW_REDIRECT)
    menu.options.batch, menu.options.drop_set_cookie, menu.options.proxy, menu.options.ignore_proxy, menu.options.tor = True, False, None, False, False
    settings.DECLARED_COOKIES, settings.RENEW_DECLARED_COOKIES, settings.CRAWLING, settings.FOLLOW_REDIRECT = None, None, False, True
    settings.SERVER_SET_COOKIES = set()

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    settings.DECLARED_COOKIES, settings.SERVER_SET_COOKIES, settings.RENEW_DECLARED_COOKIES, settings.CRAWLING, settings.FOLLOW_REDIRECT = self._settings
    settings.INJECTION_LEVEL, settings.COOKIE_INJECTION = self._level

  def _answer(self, *set_cookies):
    import email.message
    message = email.message.Message()
    for value in set_cookies:
      message[settings.SET_COOKIE] = value
    return message

  def _handled(self, *set_cookies):
    import contextlib
    from src.core.requests import cookies
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
      applied = cookies.handle_server_cookies(self._answer(*set_cookies))
    return applied, said.getvalue()

  def test_a_cookie_the_server_set_follows_the_value_it_gives_next(self):
    menu.options.cookie = "user=1"
    self.assertEqual({"sid": "ROT1"}, self._handled("sid=ROT1; Path=/")[0])
    applied, said = self._handled("sid=ROT2; Path=/")
    self.assertEqual(({"sid": "ROT2"}, "user=1;sid=ROT2"), (applied, menu.options.cookie))
    self.assertNotIn("you declared", said)

  def test_a_declared_cookie_is_kept_unless_the_user_says_otherwise(self):
    menu.options.cookie = "user=1; sid=OLD"
    applied, said = self._handled("sid=NEW1")
    self.assertEqual(({}, "user=1; sid=OLD"), (applied, menu.options.cookie))
    self.assertIn("for cookie(s) you declared", said)
    # Asked once, and the answer holds for the rest of the run.
    self.assertEqual(({}, ""), self._handled("sid=NEW2"))
    settings.RENEW_DECLARED_COOKIES = True
    applied, said = self._handled("sid=NEW3")
    self.assertEqual(({"sid": "NEW3"}, "user=1; sid=NEW3", ""), (applied, menu.options.cookie, said))

  def test_the_cookie_that_carries_the_payload_is_never_renewed(self):
    menu.options.cookie = "user=1;sid=OLD" + settings.INJECT_TAG
    self.assertEqual({}, self._handled("sid=NEW")[0])
    self.assertEqual("user=1;sid=OLD" + settings.INJECT_TAG, menu.options.cookie)

  def test_a_declared_cookie_the_run_is_going_to_test_keeps_the_value_given(self):
    menu.options.cookie = "user=1; addr=127.0.0.1"
    level = menu.options.level
    try:
      menu.options.level = 2
      self.assertEqual(({}, "user=1; addr=127.0.0.1"), (self._handled("addr=172.17.0.1")[0], menu.options.cookie))
      menu.options.level = 1
      settings.TESTABLE_PARAMETERS_LIST.append("addr")
      self.assertEqual({}, self._handled("addr=172.17.0.1")[0])
    finally:
      menu.options.level = level
      settings.TESTABLE_PARAMETERS_LIST[:] = [_ for _ in settings.TESTABLE_PARAMETERS_LIST if _ != "addr"]

  def _redirected(self, target, *set_cookies):
    import contextlib
    from src.core.requests import redirection
    original = redirection.Request("http://first.example/login", method="GET")
    original.add_header(settings.COOKIE, "user=1")
    menu.options.cookie = "user=1"
    with contextlib.redirect_stdout(io.StringIO()):
      return redirection.RedirectHandler().redirect_request(original, None, 302, "Found", self._answer(*set_cookies), target)

  def test_what_a_redirect_sets_goes_on_with_the_request_it_asks_for(self):
    request = self._redirected("http://first.example/home", "sid=NEWSESSION; Path=/")
    self.assertEqual("user=1; sid=NEWSESSION", request.get_header(settings.COOKIE))
    self.assertEqual("user=1;sid=NEWSESSION", menu.options.cookie)

  def test_a_redirect_to_another_host_carries_no_cookie(self):
    request = self._redirected("http://other.example/home", "sid=NEWSESSION; Path=/")
    self.assertIsNone(request.get_header(settings.COOKIE))
    self.assertEqual("user=1", menu.options.cookie)

class AProxyOfTheListIsGivenOnlyItsOwnCredentials(unittest.TestCase):
  """
  A request moved on to the next proxy of the list kept the credentials it was given for the last
  one, so one proxy's password went to the next - and to one that asks for none.
  """
  def setUp(self):
    from src.core.requests import proxy
    self.proxy = proxy
    self._state = (menu.options.proxy, menu.options.proxy_cred, menu.options.retries, settings.PROXY_SCHEME,
                   list(settings.PROXY_LIST), settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED, settings.MULTI_TARGETS,
                   settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda text: None
    menu.options.retries, settings.MULTI_TARGETS = 5, False
    settings.PROXY_LIST[:] = [("http", "alice:a1", "127.0.0.1", "18401"), ("http", "bob:b2", "127.0.0.1", "18402"),
                              ("http", None, "127.0.0.1", "18403")]
    # Counted from here, whatever the tests before it sent.
    self.addCleanup(setattr, proxy.stability._thread_state, "attempts", proxy.stability.attempts_made())
    proxy.stability._thread_state.attempts = 0
    settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED = 0, None
    proxy.apply_proxy_from_list()

  def tearDown(self):
    (menu.options.proxy, menu.options.proxy_cred, menu.options.retries, settings.PROXY_SCHEME, proxy_list,
     settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED, settings.MULTI_TARGETS, settings.print_data_to_stdout) = self._state
    settings.PROXY_LIST[:] = proxy_list
    self.proxy.configure()

  def _credentials(self, request):
    sent = [value for name, value in request.header_items() if name.lower() == "proxy-authorization"]
    return [base64.b64decode(value.split()[1]).decode() for value in sent]

  def test_each_proxy_tried_gets_its_own_or_none(self):
    for target in ("http://target.invalid/a.php?x=1", "https://target.invalid/a.php?x=1"):
      with self.subTest(target=target):
        settings.PROXY_LIST_INDEX = 0
        self.proxy.apply_proxy_from_list()
        request = _urllib.request.Request(target)
        self.proxy.apply_to_request(request, request.type)
        self.assertEqual(["alice:a1"], self._credentials(request))
        self.assertTrue(self.proxy.failover(request, "Connection refused"))
        self.assertEqual("127.0.0.1:18402", request.host)
        self.assertEqual(["bob:b2"], self._credentials(request))
        self.assertTrue(self.proxy.failover(request, "Connection refused"))
        self.assertEqual("127.0.0.1:18403", request.host)
        self.assertEqual([], self._credentials(request))

  def test_a_header_of_the_user_s_own_is_left_as_given(self):
    request = _urllib.request.Request("http://target.invalid/a.php?x=1", headers={"Proxy-Authorization": "Basic Z2l2ZW4="})
    self.proxy.apply_to_request(request, request.type)
    self.assertEqual("Basic Z2l2ZW4=", request.headers.get("Proxy-authorization"))

class AnHttpsProxyIsSaidToBeReachedInPlain(unittest.TestCase):
  """
  Named 'https://', a proxy is still spoken to over plain HTTP - and what it is sent, credentials
  included, crosses unencrypted, which is said once rather than left to be assumed otherwise.
  """
  def setUp(self):
    from src.core.requests import proxy
    self.proxy = proxy
    self._state = (menu.options.proxy, settings.PROXY_SCHEME, settings.HTTPS_PROXY_WARNING, settings.print_data_to_stdout)
    self.said = []
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))
    settings.HTTPS_PROXY_WARNING = False
    menu.options.proxy = "127.0.0.1:18401"

  def tearDown(self):
    menu.options.proxy, settings.PROXY_SCHEME, settings.HTTPS_PROXY_WARNING, settings.print_data_to_stdout = self._state
    self.proxy.configure()

  def _warnings(self, scheme):
    settings.PROXY_SCHEME = scheme
    for _ in range(2):
      self.proxy.configure()
    return sum("plain HTTP" in _ for _ in self.said)

  def test_an_https_proxy_is_said_once(self):
    self.assertEqual(1, self._warnings("https"))

  def test_an_http_proxy_is_not(self):
    self.assertEqual(0, self._warnings("http"))


class AFailoverToASocksProxyTakesTheHttpProxyOffTheRequest(unittest.TestCase):
  """
  A request moved from an HTTP proxy to a SOCKS one kept the address of the HTTP proxy (and, for an
  HTTPS target, the tunnel to it), so the SOCKS proxy was asked to connect to the one that had just
  failed - or to itself.
  """
  def setUp(self):
    from src.core.requests import proxy
    self.proxy = proxy
    self._state = (menu.options.proxy, menu.options.proxy_cred, menu.options.retries, settings.PROXY_SCHEME,
                   list(settings.PROXY_LIST), settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED, settings.MULTI_TARGETS,
                   settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda text: None
    menu.options.retries, settings.MULTI_TARGETS = 5, False
    settings.PROXY_LIST[:] = [("http", "alice:a1", "127.0.0.1", "18401"), ("socks5", None, "127.0.0.1", "18402")]
    settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED = 0, None
    proxy.apply_proxy_from_list()

  def tearDown(self):
    (menu.options.proxy, menu.options.proxy_cred, menu.options.retries, settings.PROXY_SCHEME, proxy_list,
     settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED, settings.MULTI_TARGETS, settings.print_data_to_stdout) = self._state
    settings.PROXY_LIST[:] = proxy_list
    self.proxy.configure()

  def test_the_request_names_the_target_and_no_proxy_after_the_move(self):
    for target in ("http://target.invalid/a.php?x=1", "https://target.invalid/a.php?x=1"):
      with self.subTest(target=target):
        settings.PROXY_LIST_INDEX = 0
        self.proxy.apply_proxy_from_list()
        request = _urllib.request.Request(target)
        self.proxy.apply_to_request(request, request.type)
        self.assertEqual("127.0.0.1:18401", request.host)
        self.assertTrue(self.proxy.failover(request, "Connection refused"))
        self.assertEqual("target.invalid", request.host)
        self.assertIsNone(getattr(request, "_tunnel_host", None))
        self.assertEqual([], [name for name, value in request.header_items() if name.lower() == "proxy-authorization"])

class TheDictionaryAttackMovesOnFromADeadProxyOfTheList(unittest.TestCase):
  """
  A pair that could not be tried because the proxy in use was down was asked three times through the
  same proxy and then called wrong, so a valid pair was reported as not found with a live proxy beside it.
  """
  def setUp(self):
    from src.core.requests import authentication, proxy
    self.authentication, self.proxy = authentication, proxy
    self._state = (menu.options.proxy, menu.options.proxy_cred, settings.PROXY_SCHEME, list(settings.PROXY_LIST),
                   settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED, settings.print_data_to_stdout,
                   authentication._try_credentials_once)
    settings.print_data_to_stdout = lambda text: None
    settings.PROXY_LIST[:] = [("http", None, "127.0.0.1", "18401"), ("http", None, "127.0.0.1", "18402")]
    settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED = 0, None
    proxy.apply_proxy_from_list()
    self.used = []

  def tearDown(self):
    (menu.options.proxy, menu.options.proxy_cred, settings.PROXY_SCHEME, proxy_list, settings.PROXY_LIST_INDEX,
     settings.PROXY_LIST_CRED, settings.print_data_to_stdout, self.authentication._try_credentials_once) = self._state
    settings.PROXY_LIST[:] = proxy_list
    self.proxy.configure()

  def _once(self, *args):
    self.used.append(menu.options.proxy)
    if menu.options.proxy == "127.0.0.1:18401":
      self.authentication._unreached.reason = "Tunnel connection failed: 503 Service Unavailable"
      return None
    return True

  def test_the_pair_is_asked_again_through_the_next_proxy(self):
    self.authentication._try_credentials_once = self._once
    self.assertTrue(self.authentication._try_credentials("http://target.invalid/", "x", "GET", "basic", "admin", "admin"))
    self.assertEqual("127.0.0.1:18402", menu.options.proxy)
    self.assertIn("127.0.0.1:18402", self.used)

  def test_a_single_proxy_is_asked_three_times_and_the_pair_is_called_wrong(self):
    settings.PROXY_LIST[:] = []
    menu.options.proxy = "127.0.0.1:18401"
    self.authentication._try_credentials_once = self._once
    self.assertFalse(self.authentication._try_credentials("http://target.invalid/", "x", "GET", "basic", "admin", "admin"))
    self.assertEqual(3, len(self.used))

class MiningAPostedTargetSendsItsBody(unittest.TestCase):
  """
  The pages a POST target is mined with were asked for without the body it was given, so a target
  that reads its parameters only once the form is posted answered every candidate the same way.
  """
  def setUp(self):
    from src.core.requests import mining
    self.mining = mining
    self._state = (settings.USER_DEFINED_POST_DATA, mining._candidates, menu.options.ignore_proxy, settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda text: None
    menu.options.ignore_proxy = True
    mining._candidates = lambda: ["debug", "lang", "page", "sort"]
    self.bodies = []
    owner = self
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        owner.bodies.append(body)
        page = b"<html><body>Please fill in the form.</body></html>"
        if body == b"action=view":
          page = b"<html><body>Viewing.</body></html>"
          if "debug=" in self.path:
            page = b"<html><body>Viewing.<pre>debug trace: request handled by worker 7 in 12 ms</pre></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/view.php"
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    settings.USER_DEFINED_POST_DATA, self.mining._candidates, menu.options.ignore_proxy, settings.print_data_to_stdout = self._state

  def test_a_name_the_posted_form_answers_to_is_found(self):
    settings.USER_DEFINED_POST_DATA = "action=view"
    self.assertEqual(["debug"], self.mining.mine_parameters(self.url, "POST"))
    self.assertTrue(self.bodies and all(body == b"action=view" for body in self.bodies))

class MiningAPostedFormTriesTheNamesInIt(unittest.TestCase):
  """
  The names were only ever tried in the query, so a target posted a form that reads its fields from
  the body alone answered every candidate the same way and none was found.
  """
  def setUp(self):
    from src.core.requests import mining
    self.mining = mining
    self._state = (settings.USER_DEFINED_POST_DATA, mining._candidates, menu.options.ignore_proxy, settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda text: None
    menu.options.ignore_proxy = True
    mining._candidates = lambda: ["debug", "lang", "page", "sort"]
    self.paths = []
    owner = self
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        owner.paths.append(self.path)
        page = b"<html><body>Viewing.</body></html>"
        if body.startswith(b"action=view") and b"&debug=" in body:
          page = b"<html><body>Viewing.<pre>debug trace: request handled by worker 7 in 12 ms</pre></body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/view.php"
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    settings.USER_DEFINED_POST_DATA, self.mining._candidates, menu.options.ignore_proxy, settings.print_data_to_stdout = self._state

  def test_a_name_read_only_from_the_form_is_found_there(self):
    settings.USER_DEFINED_POST_DATA = "action=view"
    self.assertEqual(["debug"], self.mining.mine_parameters(self.url, "POST", body=True))
    self.assertFalse([path for path in self.paths if "?" in path])

  def test_the_query_alone_does_not_reach_it(self):
    settings.USER_DEFINED_POST_DATA = "action=view"
    self.assertEqual([], self.mining.mine_parameters(self.url, "POST"))

class OnlyAFormIsMinedInTheBody(unittest.TestCase):
  def setUp(self):
    self._data = settings.USER_DEFINED_POST_DATA

  def tearDown(self):
    settings.USER_DEFINED_POST_DATA = self._data

  def test_a_form_is_and_nothing_else_is(self):
    from src.core.requests import mining
    for data, expected in (("a=1", True), ("a=1&b=2", True), ('{"a": "1"}', False), ("<a>1</a>", False),
                           ("--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--b--", False),
                           ("query { user(id: 1) { name } }", False), (None, False)):
      settings.USER_DEFINED_POST_DATA = data
      self.assertEqual(expected, mining.form_body(), data)

  def test_a_name_the_form_carries_is_not_tried_in_the_query(self):
    from src.core.requests import mining
    originals = (mining._candidates, mining._page)
    sent = []
    mining._candidates = lambda: ["a", "debug"]
    mining._page = lambda url, method, data=None: (sent.append(url), "same page")[1]
    settings.USER_DEFINED_POST_DATA = "a=1"
    try:
      mining.mine_parameters("http://t/p.php", "POST")
    finally:
      mining._candidates, mining._page = originals
    self.assertTrue(sent)
    self.assertFalse([url for url in sent if "?a=" in url or "&a=" in url])

class AnEndpointIsMinedOnlyOnTheSiteItIsOn(unittest.TestCase):
  def test_a_path_written_with_two_slashes_names_another_host(self):
    from src.core.requests import mining
    script = 'fetch("//other.invalid/x.php?a=1"); fetch("/api/item.php?id=1"); fetch("//site.invalid/y.php?b=2");'
    self.assertEqual(["http://site.invalid/api/item.php?id=1", "http://site.invalid/y.php?b=2"],
                     mining.endpoints_in("http://site.invalid/app.js", script))

class TheProtectionCheckReadsAPageWithoutTheMarker(unittest.TestCase):
  """
  The page the protection check compares its probe against was fetched with the marker still in the
  request, and the probe without it: a marker that changes what the target answers made a plain
  small page read as a WAF answering in-band, and evasion scripts were loaded for nothing.
  """
  def setUp(self):
    self._state = (settings.USER_DEFINED_POST_DATA, settings.CUSTOM_INJECTION_MARKER)
    settings.CUSTOM_INJECTION_MARKER = False

  def tearDown(self):
    settings.USER_DEFINED_POST_DATA, settings.CUSTOM_INJECTION_MARKER = self._state

  def test_the_baseline_request_carries_no_marker(self):
    from src.core import main
    settings.USER_DEFINED_POST_DATA = "addr=127.0.0.1*&b=" + settings.INJECT_TAG
    request = main.build_request("http://t/x.php?a=1*&c=2" + settings.INJECT_TAG, "POST")
    self.assertEqual(("http://t/x.php?a=1&c=2", b"addr=127.0.0.1&b="), (request.get_full_url(), request.data))

  def test_the_first_request_with_a_marked_number_is_json(self):
    from src.core import main
    settings.USER_DEFINED_POST_DATA = '{"a":-1.5*,"b":[1,2*]}'
    request = main.build_request("http://t/x.php?a=1*", "POST")
    self.assertEqual(("http://t/x.php?a=1", b'{"a":-1.5,"b":[1,2]}'), (request.get_full_url(), request.data))
    # What the run goes on to test keeps its markers.
    self.assertEqual('{"a":-1.5*,"b":[1,2*]}', settings.USER_DEFINED_POST_DATA)

"""
A loopback server that records each request it is sent and answers with what 'answer' returns for it.
"""
class _Loopback(object):
  def __init__(self, answer, tls=None):
    self.seen = []
    owner = self
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def _any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        owner.seen.append((self.path, dict((name.lower(), value) for name, value in self.headers.items())))
        code, fields, page = answer(self, body)
        self.send_response(code)
        for name, value in fields:
          self.send_header(name, value)
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
      do_GET = do_POST = _any
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    if tls:
      self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
    self.netloc = "127.0.0.1:" + str(self.server.server_address[1])
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()

  def close(self):
    self.server.shutdown()
    self.server.server_close()

"""
Save every setting, option and the installed opener a test changes, and put them back afterwards.
"""
class _RunState(unittest.TestCase):
  def setUp(self):
    import copy
    import urllib.request as stdlib_request
    from src.core.requests import authentication
    self.stdlib_request, self.authentication = stdlib_request, authentication
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = copy.deepcopy(vars(menu.options))
    self._kept = (stdlib_request._opener, settings.print_data_to_stdout, vars(authentication).get("cookie_jar"))
    settings.print_data_to_stdout = lambda text: None
    menu.options.batch, menu.options.ignore_proxy, menu.options.tor, menu.options.proxy_cred = True, False, False, None
    self.servers = []

  def tearDown(self):
    for server in self.servers:
      server.close()
    self.stdlib_request._opener, settings.print_data_to_stdout, jar = self._kept
    if "cookie_jar" in vars(self.authentication):
      self.authentication.cookie_jar = jar
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)
    self.proxy_module().configure()

  def proxy_module(self):
    from src.core.requests import proxy
    return proxy

  def serve(self, answer, tls=None):
    server = _Loopback(answer, tls)
    self.servers.append(server)
    return server

  # A proxy that asks for 'needs' (when given), and hands the request on to the host it names, marked as having come through it.
  def proxy(self, needs=None):
    def answer(handler, body):
      given = handler.headers.get("Proxy-Authorization")
      if needs and given != "Basic " + base64.b64encode(needs.encode()).decode():
        return 407, [("Proxy-Authenticate", 'Basic realm="p"')], b"proxy"
      fields = dict((name, value) for name, value in handler.headers.items() if name.lower() not in ("proxy-authorization", "connection", "host"))
      fields["X-Via-Proxy"] = "1"
      onward = _urllib.request.Request(handler.path, data=body or None, headers=fields, method=handler.command)
      try:
        response = _urllib.request.build_opener(_urllib.request.ProxyHandler({})).open(onward, timeout=10)
        return response.getcode(), [(name, value) for name, value in response.headers.items() if name.lower() in ("set-cookie", "www-authenticate")], response.read()
      except _urllib.error.HTTPError as error:
        return error.code, [(name, value) for name, value in error.headers.items() if name.lower() in ("set-cookie", "www-authenticate")], error.read()
    return self.serve(answer)

  # A target that sets a cookie on its login page, and asks for Digest credentials where 'digest' is set.
  def target(self, digest=False, tls=None):
    def answer(handler, body):
      if digest and not (handler.headers.get("Authorization") or "").startswith('Digest username="u"'):
        return 401, [("WWW-Authenticate", 'Digest realm="r", nonce="abc123", qop="auth"')], b"auth"
      if handler.path.startswith("/login"):
        return 200, [("Set-Cookie", "sess=ok; Path=/")], b"logged in"
      return 200, [], b"page"
    return self.serve(answer, tls)

  # The opener the run installs at its start: the proxy it began with, without its credentials.
  def install_run_opener(self):
    handlers = [_urllib.request.HTTPSHandler(context=settings.unverified_context())]
    if menu.options.proxy:
      handlers.insert(0, _urllib.request.ProxyHandler({"http": menu.options.proxy}))
    _urllib.request.install_opener(_urllib.request.build_opener(*handlers))

  def use_proxy(self, server, cred=None):
    menu.options.proxy, menu.options.proxy_cred, settings.PROXY_SCHEME = server.netloc, cred, "http"
    settings.PROXY_LIST[:] = []

  def direct(self, server):
    return [path for path, fields in server.seen if "x-via-proxy" not in fields]

class ARedirectToAnotherHostDoesNotMoveTheRun(_RunState):
  """
  A target that redirected to another host answering with an error status had the whole run moved
  there, and every request after it took the cookie, the credentials and the user's headers with it.
  """
  def setUp(self):
    _RunState.setUp(self)
    self.other = self.serve(lambda handler, body: (int(handler.path.split("c=")[-1]), [], b"error"))
    self.first = self.serve(self._first)
    menu.options.ignore_proxy, menu.options.proxy = True, None
    menu.options.cookie, menu.options.header, menu.options.host = "sid=S1", "X-Api-Key: S2", None
    menu.options.auth_type, menu.options.auth_cred, menu.options.scope = "basic", "u:p", r"127\.0\.0\.1"
    settings.FOLLOW_REDIRECT = True

  def _first(self, handler, body):
    if handler.path.startswith("/redir"):
      return 302, [("Location", self.location)], b"moved"
    return int(handler.path.split("c=")[-1]), [], b"error"

  def _init(self, location):
    from src.core import main
    self.location = location
    url = "http://" + self.first.netloc + "/redir?addr=1"
    request, final = main.init_request(url, "GET")
    return url, request, final

  def _credentials(self, server):
    return [path for path, fields in server.seen if set(fields) & set(("cookie", "authorization", "x-api-key"))]

  def test_the_other_host_is_sent_nothing_of_the_run_s(self):
    for code in (401, 403, 500):
      with self.subTest(code=code):
        del self.other.seen[:]
        url, request, final = self._init("http://localhost:" + self.other.netloc.split(":")[1] + "/code?c=" + str(code))
        try:
          headers.send_raw(request)
        except _urllib.error.HTTPError:
          pass
        self.assertEqual((url, self.first.netloc, self.first.netloc), (final, request.host, menu.options.host))
        self.assertTrue(self.other.seen)
        self.assertEqual([], self._credentials(self.other))
        menu.options.host = None

  def test_a_redirect_on_the_same_host_still_moves_the_run(self):
    url, request, final = self._init("/code?c=500")
    self.assertEqual("http://" + self.first.netloc + "/code?c=500", final)

class ARequestTimedOrReadOnItsOwnGoesTheRunsWay(_RunState):
  """
  The requests a caller times or reads itself went out over whatever opener was installed: the proxy
  the run began with and without its credentials, around the proxy altogether where Digest or an
  '--auth-url' login was in use, and with certificate checks the rest of the run does not make.
  """
  def test_an_authenticating_proxy_is_given_its_credentials(self):
    proxy, target = self.proxy(needs="u:p"), self.target()
    self.use_proxy(proxy, "u:p")
    self.install_run_opener()
    url = "http://" + target.netloc + "/blind?addr=127.0.0.1"
    self.assertIsNotNone(requests.quick_response_time_sample(url, "GET"))
    self.assertEqual(200, headers.send_raw(_urllib.request.Request(url)).getcode())
    self.assertEqual(2, len(proxy.seen))
    self.assertTrue(all(fields.get("proxy-authorization") for path, fields in proxy.seen))
    self.assertEqual([], self.direct(target))

  def test_digest_goes_through_the_proxy(self):
    proxy, target = self.proxy(), self.target(digest=True)
    self.use_proxy(proxy)
    menu.options.url = "http://" + target.netloc + "/"
    menu.options.auth_type, menu.options.auth_cred = "digest", "u:p"
    self.install_run_opener()
    self.assertEqual(200, headers.send_raw(_urllib.request.Request(menu.options.url + "blind?addr=1")).getcode())
    self.assertTrue(proxy.seen)
    self.assertEqual([], self.direct(target))

  def test_digest_goes_through_an_http_tor_proxy(self):
    proxy, target = self.proxy(), self.target(digest=True)
    self.use_proxy(proxy)
    menu.options.tor, menu.options.tor_type = True, settings.PROXY_TYPE.HTTP
    menu.options.url = "http://" + target.netloc + "/"
    menu.options.auth_type, menu.options.auth_cred = "digest", "u:p"
    self.assertEqual(200, headers.send_raw(_urllib.request.Request(menu.options.url + "blind?addr=1")).getcode())
    self.assertTrue(proxy.seen)
    self.assertEqual([], self.direct(target))

  def test_an_auth_url_login_and_what_follows_go_through_the_proxy(self):
    from src.core.requests import authentication
    proxy, target = self.proxy(), self.target()
    self.use_proxy(proxy)
    self.install_run_opener()
    menu.options.auth_url, menu.options.auth_data = "http://" + target.netloc + "/login", "user=u&pass=p"
    authentication.authentication_process("GET")
    headers.send_raw("http://" + target.netloc + "/page").read()
    self.assertEqual(2, len(target.seen))
    self.assertEqual([], self.direct(target))
    # The cookie the login was answered with still goes along with what is sent after it.
    self.assertEqual("sess=ok", target.seen[-1][1].get("cookie"))

  def test_the_proxy_the_list_moved_on_to_is_the_one_used(self):
    first, second, target = self.proxy(needs="a:1"), self.proxy(needs="b:2"), self.target()
    settings.PROXY_LIST[:] = [("http", "a:1", "127.0.0.1", first.netloc.split(":")[1]), ("http", "b:2", "127.0.0.1", second.netloc.split(":")[1])]
    settings.PROXY_LIST_INDEX, settings.PROXY_LIST_CRED = 0, None
    proxy_module = self.proxy_module()
    proxy_module.apply_proxy_from_list()
    self.install_run_opener()
    url = "http://" + target.netloc + "/blind?addr=1"
    self.assertEqual(200, headers.send_raw(_urllib.request.Request(url)).getcode())
    proxy_module.rotate_proxy()
    self.assertEqual(200, headers.send_raw(_urllib.request.Request(url)).getcode())
    self.assertEqual((1, 1), (len(first.seen), len(second.seen)))
    self.assertEqual([], self.direct(target))

  def test_digest_over_a_self_signed_certificate_is_answered(self):
    import ssl
    import tempfile
    import subprocess
    folder = tempfile.mkdtemp()
    self.addCleanup(__import__("shutil").rmtree, folder)
    key, cert = folder + "/k.pem", folder + "/c.pem"
    try:
      subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=127.0.0.1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
      self.skipTest("no 'openssl' to make a certificate with")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    target = self.target(digest=True, tls=context)
    menu.options.ignore_proxy, menu.options.proxy = True, None
    menu.options.url = "https://" + target.netloc + "/"
    menu.options.auth_type, menu.options.auth_cred = "digest", "u:p"
    self.install_run_opener()
    self.assertIsNotNone(requests.quick_response_time_sample(menu.options.url + "blind?addr=127.0.0.1", "GET"))
    self.assertTrue(target.seen[-1][1].get("authorization", "").startswith("Digest "))


class ARequestSentAsideIsRecordedLikeAnyOther(unittest.TestCase):
  """
  Timing samples and the login go out past the run's own opener: counted, but missing from '-t' and
  the HAR, which then held fewer requests than the target received and numbers with gaps.
  """
  def setUp(self):
    import os, tempfile
    from src.utils import har
    self.har, self.os = har, os
    class Handler(BaseHTTPRequestHandler):
      def do_GET(self):
        code, body = (404, b"gone") if self.path.startswith("/gone") else (200, b"page body")
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
      def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.send_response(200)
        self.send_header("Set-Cookie", "sess=ok; Path=/")
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"logged in")
      def log_message(self, *args):
        pass
    self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=self.httpd.serve_forever)
    thread.daemon = True
    thread.start()
    self.base = "http://127.0.0.1:" + str(self.httpd.server_address[1])
    self.directory = tempfile.mkdtemp(prefix="commix-raw-")
    from src.core.requests import authentication
    self.authentication = authentication
    import urllib.request as stdlib_request
    self.stdlib_request = stdlib_request
    self._jar, self._installed = authentication.cookie_jar, stdlib_request._opener
    self._options = dict((name, getattr(menu.options, name, None)) for name in ("traffic_file", "har", "proxy", "ignore_proxy", "tor", "auth_url", "auth_data", "cookie"))
    self._total, self._entries = settings.TOTAL_OF_REQUESTS, list(har.ENTRIES)
    del har.ENTRIES[:]
    menu.options.proxy = menu.options.tor = None
    menu.options.ignore_proxy = True
    menu.options.traffic_file = os.path.join(self.directory, "traffic.txt")
    menu.options.har = os.path.join(self.directory, "run.har")
    settings.TOTAL_OF_REQUESTS = 0

  def tearDown(self):
    import shutil
    self.httpd.shutdown()
    self.httpd.server_close()
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    settings.TOTAL_OF_REQUESTS = self._total
    self.authentication.cookie_jar = self._jar
    self.stdlib_request._opener = self._installed
    del self.har.ENTRIES[:]
    self.har.ENTRIES.extend(self._entries)
    shutil.rmtree(self.directory, ignore_errors=True)

  def test_an_answer_and_a_refusal_are_both_recorded_and_still_read(self):
    response = headers.send_raw(self.base + "/page", policy=False)
    self.assertEqual(b"page body", response.read())
    response.close()
    with self.assertRaises(_urllib.error.HTTPError) as refused:
      headers.send_raw(self.base + "/gone", policy=False)
    self.assertEqual(b"gone", refused.exception.read())
    refused.exception.close()
    traffic = open(menu.options.traffic_file).read()
    self.assertEqual(["HTTP request [#1]:", "HTTP request [#2]:"], [_ for _ in traffic.splitlines() if _.startswith("HTTP request")])
    self.assertIn("HTTP response [#1] (200):", traffic)
    self.assertIn("HTTP response [#2] (404):", traffic)
    self.assertIn("GET /page HTTP/1.1", traffic)
    self.assertIn("page body", traffic)
    self.assertEqual([200, 404], [entry["response"]["status"] for entry in self.har.ENTRIES])

  def test_the_login_is_recorded_and_counted(self):
    menu.options.auth_url, menu.options.auth_data = self.base + "/login", "user=u&pass=p"
    self.authentication.authentication_process("GET").close()
    self.assertEqual(1, settings.TOTAL_OF_REQUESTS)
    self.assertIn("HTTP request [#1]:", open(menu.options.traffic_file).read())
    self.assertEqual([("POST", 200)], [(entry["request"]["method"], entry["response"]["status"]) for entry in self.har.ENTRIES])
    self.assertTrue(menu.options.cookie.startswith("sess=ok"))

  def test_the_cookies_of_the_user_go_along_with_the_ones_of_the_login(self):
    menu.options.auth_url, menu.options.auth_data = self.base + "/login", "user=u&pass=p"
    menu.options.cookie = "lang=el; sess=old"
    self.authentication.authentication_process("GET").close()
    self.assertEqual("lang=el; sess=ok", menu.options.cookie)

  def test_nothing_is_read_ahead_when_nothing_records(self):
    menu.options.traffic_file = menu.options.har = None
    response = headers.send_raw(self.base + "/page", policy=False)
    self.assertEqual(b"page body", response.read())
    response.close()
    self.assertEqual([], self.har.ENTRIES)

class ThePathIsSentAsItWasTyped(unittest.TestCase):
  """
  A ';' or '=' typed into the path was re-encoded on every request, so '/p;jsessionid=1' was asked for as another address.
  """
  def _sent(self, url):
    return headers.encode_non_ascii_url(_urllib.request.Request(url)).get_full_url()

  def test_a_parameter_in_the_path_is_left_as_typed(self):
    self.assertEqual("http://h/p;jsessionid=1?a=1", self._sent("http://h/p;jsessionid=1?a=1"))

  def test_what_a_request_cannot_carry_is_still_encoded(self):
    self.assertEqual("http://h/a%20b/caf%C3%A9/%01", self._sent(u"http://h/a b/café/\x01"))

  def test_an_encoded_payload_is_not_encoded_again(self):
    self.assertEqual("http://h/rest/1%3Bid", self._sent("http://h/rest/1%3Bid"))

class A401TheCredentialsStepSettlesIsNotReportedAsAnError(unittest.TestCase):
  """
  A first connection answered 401 for Basic or Digest credentials, with none given, goes on to the
  credentials step, which says what the target needs and offers the dictionary attack. Said as a
  critical error first, it told the operator to re-run a run that was carrying on.
  """
  def setUp(self):
    self._state = (settings.WARNED_HTTP_ERROR_CODES, settings.print_data_to_stdout, settings.INIT_TEST,
                   settings.CRAWLING, settings.PERFORM_CRACKING, list(settings.IGNORE_CODE),
                   menu.options.auth_cred, menu.options.auth_type)
    self.said = []
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))
    settings.WARNED_HTTP_ERROR_CODES = set()
    settings.INIT_TEST, settings.CRAWLING, settings.PERFORM_CRACKING, settings.IGNORE_CODE = True, False, False, []
    menu.options.auth_cred, menu.options.auth_type = None, None

  def tearDown(self):
    (settings.WARNED_HTTP_ERROR_CODES, settings.print_data_to_stdout, settings.INIT_TEST,
     settings.CRAWLING, settings.PERFORM_CRACKING, settings.IGNORE_CODE,
     menu.options.auth_cred, menu.options.auth_type) = self._state

  def _challenge(self, scheme):
    # Headers as a response carries them: looked up whatever the case they were sent in.
    from email.message import Message
    headers = Message()
    headers["WWW-Authenticate"] = scheme + ' realm="r"'
    return _urllib.error.HTTPError("http://target/x", 401, "Unauthorized", headers, None)

  def _critical(self):
    return [_ for _ in self.said if "Not authorized" in _]

  def test_a_basic_or_digest_challenge_on_the_first_connection_is_left_to_the_credentials_step(self):
    for scheme in ("Basic", "Digest"):
      requests.request_failed(self._challenge(scheme))
    self.assertEqual([], self._critical())

  def test_a_challenge_the_credentials_step_has_no_attack_for_is_still_an_error(self):
    with self.assertRaises(SystemExit):
      requests.request_failed(self._challenge("Bearer"))
    self.assertEqual(1, len(self._critical()))

  def test_a_challenge_with_no_scheme_named_ends_the_run_as_well(self):
    from email.message import Message
    with self.assertRaises(SystemExit):
      requests.request_failed(_urllib.error.HTTPError("http://target/x", 401, "Unauthorized", Message(), None))
    self.assertEqual(1, len(self._critical()))

  def test_a_challenge_that_was_asked_to_be_ignored_goes_on(self):
    settings.IGNORE_CODE = [401]
    self.assertFalse(requests.request_failed(self._challenge("Bearer")))
    self.assertEqual([], self._critical())

  def test_a_401_after_the_first_connection_is_still_an_error(self):
    settings.INIT_TEST = False
    with self.assertRaises(SystemExit):
      requests.request_failed(self._challenge("Basic"))
    self.assertEqual(1, len(self._critical()))

  def test_credentials_that_were_given_and_refused_still_end_the_run(self):
    menu.options.auth_type, menu.options.auth_cred = "basic", "admin:wrong"
    with self.assertRaises(SystemExit):
      requests.request_failed(self._challenge("Basic"))
    self.assertEqual(1, len(self._critical()))

  def test_a_crawl_still_says_it_skips_the_target(self):
    settings.CRAWLING = True
    requests.request_failed(self._challenge("Basic"))
    self.assertIn("Skipping to the next target", " ".join(self._critical()))

class AnErrorOpeningTheRequestIsNotBlamedOnAGoodUrl(unittest.TestCase):
  """
  Opening a request can raise a ValueError for reasons the address given has nothing to do with: a
  redirect to an address that does not parse, or a challenge the authentication handler cannot answer.
  """
  def setUp(self):
    self._saved = (_urllib.request.build_opener, settings.print_data_to_stdout, settings.VERBOSITY_LEVEL)
    self.said = []
    settings.print_data_to_stdout = lambda text: self.said.append(settings.strip_ansi_codes(str(text)))
    settings.VERBOSITY_LEVEL = 2

  def tearDown(self):
    _urllib.request.build_opener, settings.print_data_to_stdout, settings.VERBOSITY_LEVEL = self._saved

  def _opened(self, url, error):
    class Opener(object):
      def open(self, request, timeout=None):
        raise ValueError(error)
    _urllib.request.build_opener = lambda *handlers: Opener()
    with self.assertRaises(SystemExit) as ended:
      headers.check_http_traffic(_urllib.request.Request(url))
    self.assertEqual(settings.EXIT_FAILURE, ended.exception.code)
    return " ".join(self.said)

  def test_a_redirect_to_an_address_that_does_not_parse_names_the_error(self):
    said = self._opened("http://127.0.0.1:9/x.php?a=1", "Invalid IPv6 URL")
    self.assertIn("'Invalid IPv6 URL'", said)
    self.assertIn("'http://127.0.0.1:9/x.php?a=1'", said)
    self.assertNotIn("invalid target URL", said)

  def test_a_challenge_the_handler_cannot_answer_names_the_error(self):
    said = self._opened("http://127.0.0.1:9/x.php?a=1", "AbstractDigestAuthHandler does not support the following scheme: 'Bearer'")
    self.assertIn("'Bearer'", said)
    self.assertNotIn("invalid target URL", said)

  def test_an_address_without_a_host_is_still_the_url(self):
    request = _urllib.request.Request("http://127.0.0.1:9/")
    request.full_url = "http:///x.php"
    class Opener(object):
      def open(self, request, timeout=None):
        raise ValueError("no host given")
    _urllib.request.build_opener = lambda *handlers: Opener()
    with self.assertRaises(SystemExit):
      headers.check_http_traffic(request)
    self.assertIn("You provided an invalid target URL.", " ".join(self.said))


class AConsecutiveTimeoutsStopTheTargetOnlyWhenTheyPileUp(unittest.TestCase):
  """
  A target that has not answered in time for fifteen requests in a row is asked whether to go on,
  as the reference asks after its fifteen connection errors, with 'N' as the answer in a batch run.
  Any answer from the target starts the count again; a time-related technique's own lateness is
  its measurement, and is not counted.
  """
  NAMES = ("CONSECUTIVE_TIMEOUTS", "CONTINUE_AFTER_TIMEOUTS", "TIME_RELATED_ATTACK", "INIT_TEST",
           "MULTI_TARGETS", "CRAWLING", "CRAWLING_PHASE", "IGNORED_TIMEOUTS", "VALID_URL",
           "BIND_TCP", "REVERSE_TCP", "OOB_IGNORE_TIMEOUT", "UNRESPONSIVE_TARGET_SAID")

  def setUp(self):
    from src.core.requests import stability
    from src.core.parse import cmdline as menu
    self._settings = dict((_, getattr(settings, _)) for _ in self.NAMES)
    self._ignore = menu.options.ignore_timeouts
    self._printed = []
    self._print = settings.print_data_to_stdout
    self._retries_left = stability.retries_left
    settings.print_data_to_stdout = lambda text: self._printed.append(str(text))
    settings.CONSECUTIVE_TIMEOUTS, settings.CONTINUE_AFTER_TIMEOUTS = 0, None
    settings.TIME_RELATED_ATTACK, settings.INIT_TEST = False, False
    settings.MULTI_TARGETS = settings.CRAWLING = settings.CRAWLING_PHASE = False
    settings.BIND_TCP = settings.REVERSE_TCP = settings.OOB_IGNORE_TIMEOUT = False
    settings.UNRESPONSIVE_TARGET_SAID = False
    menu.options.ignore_timeouts = False
    stability.retries_left = lambda: False
    self.asked = []
    self.answer = "N"
    self._read_input = common.read_input
    def read_input(message, default=None, check_batch=False):
      self.asked.append(message)
      return self.answer
    common.read_input = read_input

  def tearDown(self):
    from src.core.requests import stability
    from src.core.parse import cmdline as menu
    for name, value in self._settings.items():
      setattr(settings, name, value)
    menu.options.ignore_timeouts = self._ignore
    stability.retries_left = self._retries_left
    stability.note_answer_not_needed(False)
    settings.print_data_to_stdout = self._print
    common.read_input = self._read_input

  def _late(self, times):
    for _ in range(times):
      requests.request_failed(Exception("timed out"))

  def test_fourteen_in_a_row_are_not_yet_a_reason_to_ask(self):
    self._late(14)
    self.assertEqual([], self.asked)

  def test_the_fifteenth_is_asked_and_a_batch_run_answers_no_and_ends(self):
    with self.assertRaises(SystemExit) as stop:
      self._late(15)
    self.assertEqual(settings.EXIT_FAILURE, stop.exception.code)
    self.assertEqual(1, len(self.asked))
    self.assertTrue(any("15 requests in a row" in _ for _ in self._printed))

  def test_an_answer_from_the_target_starts_the_count_again(self):
    from src.core.requests import stability
    self._late(14)
    stability.note_answered()
    self._late(14)
    self.assertEqual([], self.asked)

  def test_a_yes_goes_on_and_is_not_asked_again(self):
    self.answer = "y"
    self._late(40)
    self.assertEqual(1, len(self.asked))
    self.assertTrue(settings.CONTINUE_AFTER_TIMEOUTS)

  def test_a_time_related_techniques_lateness_is_its_measurement_not_counted(self):
    settings.TIME_RELATED_ATTACK = True
    self._late(30)
    self.assertEqual([], self.asked)
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  # Ended, not carried on: each crawled target is tested inside a guard that takes this as its end and goes on with the next.
  def test_a_crawled_target_ends_as_one_of_many_does(self):
    settings.CRAWLING = True
    with self.assertRaises(SystemExit):
      self._late(15)
    self.assertEqual(1, len(self.asked))
    self.assertTrue(any("Skipping to the next target" in _ for _ in self._printed))

  def test_a_link_the_crawl_could_not_fetch_is_not_counted(self):
    settings.CRAWLING = settings.CRAWLING_PHASE = True
    menu.options.ignore_timeouts = True
    self._late(30)
    self.assertEqual([], self.asked)
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  # '--ignore-timeouts' gives up on these as on any other request; their lateness is what was expected of them.
  def test_a_request_expected_to_be_left_unanswered_is_not_counted(self):
    from src.core.requests import stability
    menu.options.ignore_timeouts = True
    for name in ("an out-of-band payload", "BIND_TCP", "REVERSE_TCP"):
      with self.subTest(name=name):
        if name.startswith("an "):
          stability.note_answer_not_needed(True)
        else:
          setattr(settings, name, True)
        try:
          self._late(30)
        finally:
          stability.note_answer_not_needed(False)
          if not name.startswith("an "):
            setattr(settings, name, False)
        self.assertEqual([], self.asked)
        self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  def test_under_ignore_timeouts_the_fifteenth_is_asked_too(self):
    menu.options.ignore_timeouts = True
    with self.assertRaises(SystemExit):
      self._late(15)
    self.assertEqual(1, len(self.asked))

  # The channel stays open for the rest of the run once out-of-band testing starts; only the payloads sent through it are expected to go unanswered.
  def test_with_the_out_of_band_channel_open_the_other_requests_are_counted(self):
    from src.core.requests import stability
    settings.OOB_IGNORE_TIMEOUT = True
    for ignore in (False, True):
      with self.subTest(ignore_timeouts=ignore):
        menu.options.ignore_timeouts = ignore
        settings.CONSECUTIVE_TIMEOUTS, settings.CONTINUE_AFTER_TIMEOUTS, settings.UNRESPONSIVE_TARGET_SAID = 0, None, False
        self.asked = []
        stability.note_answer_not_needed(True)
        try:
          self._late(30)
        finally:
          stability.note_answer_not_needed(False)
        self.assertEqual([], self.asked)
        with self.assertRaises(SystemExit):
          self._late(15)
        self.assertEqual(1, len(self.asked))

  def test_an_out_of_band_payload_is_marked_only_while_it_is_sent(self):
    from src.core.requests import stability
    from src.core.controller import handler
    seen = []
    perform = requests.perform_injection
    requests.perform_injection = lambda *args: seen.append(stability.answer_not_needed()) or (None, None, None, None, None)
    try:
      handler.oob_inject("", "", " ", "payload", "addr", "GET", "http://127.0.0.1/")
    finally:
      requests.perform_injection = perform
    self.assertEqual([True], seen)
    self.assertFalse(stability.answer_not_needed())

  # Counted up to the limit, then an answer on another thread before the question: the count it rests on is gone.
  def test_no_question_on_a_count_another_answer_started_again(self):
    real = settings.REQUESTS_LOCK
    class Lock(object):
      entered = 0
      def __enter__(self):
        Lock.entered += 1
        real.acquire()
        if Lock.entered == 2:
          settings.CONSECUTIVE_TIMEOUTS = 0
      def __exit__(self, *exc):
        real.release()
    settings.CONSECUTIVE_TIMEOUTS = 14
    settings.REQUESTS_LOCK = Lock()
    try:
      self.assertFalse(requests._too_many_timeouts_in_a_row())
    finally:
      settings.REQUESTS_LOCK = real
    self.assertEqual([], self.asked)

  # Threads still waiting on the target when it is given up on end the same way, and say nothing more.
  def test_a_target_given_up_on_is_said_to_be_so_once(self):
    with self.assertRaises(SystemExit):
      self._late(15)
    with self.assertRaises(SystemExit):
      self._late(1)
    said = [_ for _ in self._printed if "15 requests in a row." in _]
    self.assertEqual(1, len(said))
    self.assertEqual(1, len(self.asked))


class AnAnswerOnAnyRequestStartsTheTimeoutCountAgain(unittest.TestCase):
  """
  Any answer the target gives starts the count of requests in a row it has not answered in time
  again, as the reference resets its count on every response: an answer to a request sent again,
  and one to a request sent past the run's own opener, an error status included.
  """
  def setUp(self):
    from src.core.requests import stability
    self._state = (settings.CONSECUTIVE_TIMEOUTS, settings.TIMEOUT, settings.INIT_TEST,
                   menu.options.ignore_proxy, settings.print_data_to_stdout, stability.should_keep_retrying)
    settings.print_data_to_stdout = lambda text: None
    menu.options.ignore_proxy = True
    settings.TIMEOUT, settings.INIT_TEST = 5, False
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def do_GET(self):
        page = b"answered"
        self.send_response(404 if "missing" in self.path else 200)
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1])
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()
    settings.CONSECUTIVE_TIMEOUTS = 14

  def tearDown(self):
    from src.core.requests import stability
    self.server.shutdown()
    self.server.server_close()
    (settings.CONSECUTIVE_TIMEOUTS, settings.TIMEOUT, settings.INIT_TEST,
     menu.options.ignore_proxy, settings.print_data_to_stdout, stability.should_keep_retrying) = self._state

  # Reached where the first attempts stopped without an answer while the request still has one left.
  def test_an_answer_to_a_request_sent_again_counts(self):
    from src.core.requests import stability
    stability.should_keep_retrying = lambda *args: False
    response = headers.check_http_traffic(_urllib.request.Request(self.url + "/?a=1"))
    self.assertNotIn(response, (None, False))
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  def test_an_answer_at_the_first_attempt_counts(self):
    response = headers.check_http_traffic(_urllib.request.Request(self.url + "/?a=1"))
    self.assertNotIn(response, (None, False))
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  def test_an_error_status_on_the_runs_opener_is_an_answer_too(self):
    try:
      headers.check_http_traffic(_urllib.request.Request(self.url + "/missing"))
    except (_urllib.error.HTTPError, SystemExit):
      pass
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  def test_an_answer_to_a_request_sent_past_the_runs_opener_counts(self):
    headers.send_raw(self.url + "/?a=1", policy=False).read()
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

  def test_an_error_status_sent_past_the_runs_opener_is_an_answer_too(self):
    with self.assertRaises(_urllib.error.HTTPError):
      headers.send_raw(self.url + "/missing", policy=False)
    self.assertEqual(0, settings.CONSECUTIVE_TIMEOUTS)

class AnyStatusTheTargetAnswersWithIsItsAnswer(unittest.TestCase):
  """
  A target, or a protection in front of it, answers with whatever number it likes: 999, 600, 199. The
  run goes on as it does for a 403 or a 500 - the answer is read, and counted - rather than ending
  on the first status outside the classes the HTTP specification names.
  """
  def setUp(self):
    self._state = (settings.TIMEOUT, settings.INIT_TEST, menu.options.ignore_proxy, settings.print_data_to_stdout,
                   list(settings.IGNORE_CODE), list(settings.HTTP_ERROR_CODES_SUM))
    settings.print_data_to_stdout = lambda text: None
    menu.options.ignore_proxy = True
    settings.TIMEOUT, settings.INIT_TEST = 5, False
    settings.IGNORE_CODE[:] = []
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def do_GET(self):
        page = b"answered"
        self.send_response(int(self.path.split("?")[0].strip("/")))
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1])
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    (settings.TIMEOUT, settings.INIT_TEST, menu.options.ignore_proxy, settings.print_data_to_stdout) = self._state[:4]
    settings.IGNORE_CODE[:] = self._state[4]
    settings.HTTP_ERROR_CODES_SUM[:] = self._state[5]

  def _answer(self, code):
    return headers.check_http_traffic(_urllib.request.Request(self.url + "/" + str(code) + "?a=1"))

  def test_the_usual_error_classes_are_an_answer_that_ends_nothing(self):
    for code in (403, 418, 500):
      self.assertIsNone(self._answer(code), code)

  def test_a_status_outside_those_classes_is_one_too(self):
    for code in (199, 600, 999):
      self.assertIsNone(self._answer(code), code)

  def test_it_is_counted_with_the_others(self):
    self._answer(999)
    self.assertIn(999, settings.HTTP_ERROR_CODES_SUM)

  def test_it_is_handed_back_as_the_answer_where_the_run_was_told_to_ignore_it(self):
    # With its body, as an ordinary error status is; a 1xx has none, the client reading it as an answer without one.
    settings.IGNORE_CODE[:] = [500]
    usual = self._answer(500).read()
    for code in (199, 600, 999):
      settings.IGNORE_CODE[:] = [code]
      error = self._answer(code)
      self.assertEqual(code, error.code)
      self.assertEqual(b"" if code < 200 else usual, error.read(), code)

class APageIsReadNoFurtherThanAPageMayReach(unittest.TestCase):
  """
  Only the answer to an ordinary request was read up to the page size limit. An error page, and every
  answer read on the raw path (stability, response-time samples, traffic recording), was read whole,
  so a target that sent an endless or huge body filled the memory of the machine running the tool.
  """
  class _Endless(object):
    def __init__(self):
      self.asked = []
    def read(self, amt=None):
      self.asked.append(amt)
      return b"A" * (amt if amt is not None else 1000)
    def info(self):
      return {}
    def getheader(self, *a):
      return None
    def close(self):
      pass

  def setUp(self):
    self._limit = settings.MAX_PAGE_SIZE
    settings.MAX_PAGE_SIZE = 10

  def tearDown(self):
    settings.MAX_PAGE_SIZE = self._limit

  def test_an_error_page_is_read_up_to_the_limit(self):
    from src.core.controller import checks
    served = self._Endless()
    try:
      checks.process_page_content(served, action="encode")
    except Exception:
      pass
    self.assertEqual([10], served.asked)

  def test_no_answer_on_the_raw_path_is_read_whole(self):
    import inspect, re
    for module in (requests, headers):
      code = [l for l in inspect.getsource(module).split("\n") if not l.strip().startswith("#")]
      self.assertEqual([], [l.strip() for l in code if re.search(r"\b\w*response\.read\(\)", l)], module.__name__)

class ABodyCutShortIsTheAnswerOnTheRawPathToo(unittest.TestCase):
  """
  A target that closed the connection before the whole body arrived had the part that did arrive read
  as its answer on the way a page is first read, but on the raw path (stability, response-time samples)
  the same answer raised, was counted as no answer, and could take the time-related techniques away.
  """
  def setUp(self):
    import socket
    self.server = socket.socket()
    self.server.bind(("127.0.0.1", 0))
    self.server.listen(1)
    def serve():
      for _ in range(2):
        conn, _ = self.server.accept()
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nContent-Type: text/html\r\n\r\nabc")
        conn.close()
    self.thread = threading.Thread(target=serve)
    self.thread.daemon = True
    self.thread.start()
    self._proxy, menu.options.proxy = menu.options.proxy, None
    # Recording reads the answer before the test does, so a '-t' or '--har' left set elsewhere is cleared here.
    self._recording = (menu.options.traffic_file, menu.options.har)
    menu.options.traffic_file = menu.options.har = None

  def tearDown(self):
    menu.options.proxy = self._proxy
    menu.options.traffic_file, menu.options.har = self._recording
    self.server.close()

  def test_the_part_that_arrived_is_read(self):
    from src.thirdparty.six.moves import http_client as _http_client
    url = "http://127.0.0.1:" + str(self.server.getsockname()[1]) + "/"
    # Read whole, the same answer raises - which is why no answer on this path is read whole.
    with self.assertRaises(_http_client.IncompleteRead):
      headers.send_raw(_urllib.request.Request(url), timeout=5, policy=False).read()
    response = headers.send_raw(_urllib.request.Request(url), timeout=5, policy=False)
    self.assertEqual(b"abc", response.read(settings.MAX_PAGE_SIZE))
