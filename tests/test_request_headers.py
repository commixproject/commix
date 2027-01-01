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
import json
import collections
import socket
import shutil
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The modules below read the command line as they are imported, so keep pytest's own
# arguments away from them and hand the real ones back even if an import fails.
_COMMAND_LINE = list(sys.argv)
try:
  sys.argv = ["commix.py"]
  from src.utils import settings
  from src.core.parse import cmdline as menu
  from src.core.parse import request
finally:
  sys.argv = _COMMAND_LINE

TARGET = "/review?x=1"
SETTINGS_STATE = ("RAW_HTTP_HEADERS", "HTTP_METHOD", "USER_DEFINED_POST_DATA",
                  "IGNORE_USER_DEFINED_POST_DATA", "MULTI_REQUEST_TARGETS", "SKIPPED_OUT_OF_SCOPE")
SOCKET_ATTEMPTS = []

"""
Fail closed: a parser test that reaches for the network is a broken test, not a slow one.
"""
def _no_transport(*args, **kwargs):
  SOCKET_ATTEMPTS.append(args[:1])
  raise RuntimeError("Request parsing is exercised offline; no transport may be opened.")

def _raw(*headers, **kwargs):
  target = kwargs.get("target", TARGET)
  return kwargs.get("method", "GET") + " " + target + " HTTP/1.1\n" + "".join(line + "\n" for line in headers) + "\n"

class _OfflineRequests(unittest.TestCase):
  """
  A captured request file, parsed through the public entry point, with the network and the
  command line state it touches put back the way they were found.
  """
  def setUp(self):
    self.saved_options = dict(vars(menu.options))
    self.saved_command_line = dict(request._command_line_options)
    self.saved_settings = {name: getattr(settings, name) for name in SETTINGS_STATE}
    self.saved_sockets = (socket.socket, socket.create_connection, socket.getaddrinfo)
    socket.socket, socket.create_connection, socket.getaddrinfo = _no_transport, _no_transport, _no_transport
    # Nothing another test, an earlier suite or a real run left behind may decide what is expected here.
    menu.options.scope = None
    settings.SKIPPED_OUT_OF_SCOPE = []
    request._command_line_options.clear()
    self.directory = tempfile.mkdtemp(prefix="commix-request-")
    self.path = os.path.join(self.directory, "captured.invalid.txt")

  def tearDown(self):
    socket.socket, socket.create_connection, socket.getaddrinfo = self.saved_sockets
    for name in SETTINGS_STATE:
      setattr(settings, name, self.saved_settings[name])
    vars(menu.options).clear()
    vars(menu.options).update(self.saved_options)
    request._command_line_options.clear()
    request._command_line_options.update(self.saved_command_line)
    shutil.rmtree(self.directory, ignore_errors=True)
    self.assertEqual([], SOCKET_ATTEMPTS, "a request parser test opened a transport")

  def write(self, text):
    with open(self.path, "w", encoding=settings.DEFAULT_CODEC) as handle:
      handle.write(text)
    return self.path

  def targets(self, text):
    try:
      return request.parse_requests(self.write(text))
    except SystemExit:
      self.fail("a valid captured request was rejected: " + repr(text))

  def rejected(self, text):
    with self.assertRaises(SystemExit):
      request.parse_requests(self.write(text))

class HeaderValue(_OfflineRequests):
  """
  The optional whitespace a field line may carry, read off the value of one known header.
  Guarded like the rest: a helper test that opens a transport is just as wrong as a parse one.
  """
  def test_a_plain_space_is_not_part_of_the_value(self):
    for line in ("Host: asset.invalid", "host: asset.invalid", "HOST: asset.invalid"):
      self.assertEqual("asset.invalid", request._extract_header_value(settings.HOST, line))

  def test_no_whitespace_after_the_colon_is_allowed(self):
    for line in ("Host:asset.invalid", "Host:\tasset.invalid", "User-Agent:probe-a/1.0"):
      expected = "asset.invalid" if "Host" in line else "probe-a/1.0"
      name = settings.HOST if "Host" in line else settings.USER_AGENT
      self.assertEqual(expected, request._extract_header_value(name, line))

  def test_the_boundary_whitespace_of_the_value_is_dropped(self):
    for line, expected in (("Host:  asset.invalid", "asset.invalid"),
                           ("Host: \t asset.invalid", "asset.invalid"),
                           ("Host:\tasset.invalid \t", "asset.invalid"),
                           ("Host: asset.invalid   ", "asset.invalid"),
                           ("Cookie: \ta=1; b=2\t", "a=1; b=2")):
      self.assertEqual(expected, request._extract_header_value(line.split(":")[0], line))

  def test_the_inside_of_the_value_is_left_alone(self):
    for line, expected in (("Cookie: a=1;  b=2", "a=1;  b=2"),
                           ("Referer: https://ref.invalid/p?q=a:b", "https://ref.invalid/p?q=a:b"),
                           ("User-Agent: probe  agent/1.0", "probe  agent/1.0")):
      self.assertEqual(expected, request._extract_header_value(line.split(":")[0], line))

  def test_a_different_header_is_not_the_one_asked_for(self):
    for name, line in ((settings.HOST, "X-Host: other.invalid"),
                       (settings.HOST, "Hosted-By: other.invalid"),
                       (settings.HOST, "User-Agent: probe-a/1.0")):
      self.assertIsNone(request._extract_header_value(name, line))

class ParsedRequest(_OfflineRequests):
  """
  The same field line, read through the public parse of a captured request file.
  """
  def test_a_standard_request_is_parsed_as_before(self):
    targets = self.targets(_raw("Host: asset.invalid", "User-Agent: probe-a/1.0",
                                "Cookie: a=1; b=2", "Referer: http://ref.invalid/p?q=a:b"))
    self.assertEqual(1, len(targets))
    self.assertEqual("asset.invalid", targets[0]["host"])
    self.assertEqual("probe-a/1.0", targets[0]["agent"])
    self.assertEqual("a=1; b=2", targets[0]["cookie"])
    self.assertEqual("http://ref.invalid/p?q=a:b", targets[0]["referer"])
    self.assertEqual("http://asset.invalid" + TARGET, targets[0]["url"])

  def test_a_host_field_parses_whatever_whitespace_follows_its_colon(self):
    for line in ("Host: asset.invalid",
                 "Host:asset.invalid",
                 "Host:\tasset.invalid",
                 "Host:  asset.invalid",
                 "Host: \t asset.invalid",
                 "Host:\tasset.invalid \t",
                 "hOsT: asset.invalid"):
      with self.subTest(line=line):
        targets = self.targets(_raw(line))
        self.assertEqual(1, len(targets))
        self.assertEqual("asset.invalid", targets[0]["host"])
        self.assertEqual("http://asset.invalid" + TARGET, targets[0]["url"])

  def test_the_boundary_whitespace_of_a_known_field_does_not_survive(self):
    targets = self.targets(_raw("Host: asset.invalid", "User-Agent:\tprobe  agent/1.0 \t",
                                "Cookie:\ta=1; b=2  ", "Referer:  https://ref.invalid/p?q=a:b "))
    self.assertEqual("probe  agent/1.0", targets[0]["agent"])
    self.assertEqual("a=1; b=2", targets[0]["cookie"])
    self.assertEqual("https://ref.invalid/p?q=a:b", targets[0]["referer"])

  def test_a_host_field_without_a_value_is_rejected(self):
    for line in ("Host:", "Host: ", "Host:\t", "Host: \t "):
      with self.subTest(line=line):
        self.rejected(_raw(line, "User-Agent: probe-a/1.0"))

  def test_a_request_without_a_host_field_is_rejected(self):
    self.rejected(_raw("User-Agent: probe-a/1.0", "Cookie: a=1"))

  def test_a_field_that_only_ends_in_host_is_not_the_host(self):
    for line in ("X-Host: other.invalid", "X-Forwarded-Host: other.invalid", "Hosted-By: other.invalid"):
      with self.subTest(line=line):
        self.rejected(_raw(line, "User-Agent: probe-a/1.0"))

  def test_a_host_named_field_does_not_overrule_the_real_one(self):
    targets = self.targets(_raw("Host: asset.invalid", "X-Forwarded-Host: other.invalid",
                                "X-Host: other.invalid"))
    self.assertEqual("asset.invalid", targets[0]["host"])
    self.assertEqual("http://asset.invalid" + TARGET, targets[0]["url"])

class LogfileTarget(_OfflineRequests):
  """
  The same file, applied to the run's options the way '--requestfile' applies it.
  """
  def test_a_captured_request_becomes_the_run_target(self):
    self.write(_raw("Host:asset.invalid", "User-Agent:\tprobe-a/1.0", "Referer: https://ref.invalid/"))
    menu.options.requestfile = self.path
    menu.options.logfile = None
    targets = request.logfile_parser()
    self.assertEqual(1, len(targets))
    self.assertEqual("asset.invalid", menu.options.host)
    self.assertEqual("probe-a/1.0", menu.options.agent)
    self.assertEqual("https://ref.invalid/", menu.options.referer)
    self.assertEqual("http://asset.invalid" + TARGET, menu.options.url)
    self.assertTrue(settings.RAW_HTTP_HEADERS.startswith("Host:"))
    self.assertEqual(targets, settings.MULTI_REQUEST_TARGETS)

class _GivenBesideAFile(_OfflineRequests):
  """
  A captured request read with options of the command line beside it.
  """
  RAW = "POST /p HTTP/1.1\nHost: file.test\nUser-Agent: fileUA\nReferer: http://file.ref/\nCookie: c=file\nX-A: file\n\na=file"
  ROW = "=" * 54

  def _sent(self, option, raw=None, **given):
    raw = raw or self.RAW
    if option == "logfile":
      raw = self.ROW + "\n10:20:30  http://file.test:80  [192.0.2.1]\n" + self.ROW + "\n" + raw + "\n" + self.ROW + "\nHTTP/1.1 200 OK\n\nx\n" + self.ROW + "\n"
    for name in ("cookie", "agent", "referer", "host", "header", "headers", "requestfile", "logfile", "auth_type", "auth_cred", "random_agent", "mobile"):
      setattr(menu.options, name, None)
    menu.options.data = False
    menu.options.batch = True
    for name, value in given.items():
      setattr(menu.options, name, value)
    setattr(menu.options, option, self.write(raw))
    target = request.logfile_parser()[0]
    headers = [_.split(":", 1) for _ in settings.RAW_HTTP_HEADERS.split(settings.END_LINE.ESCAPED_LF)]
    self.headers = dict((name.strip(), value.strip()) for name, value in headers)
    self.assertEqual(len(headers), len(self.headers), "a header is carried twice")
    return target

class AnOptionGivenBesideARequestFile(_GivenBesideAFile):
  """
  With '-r' the cookie, the body and the extra headers of the command line are the ones sent.
  """
  def test_the_cookie_and_the_body(self):
    self._sent("requestfile", cookie="c=opt", data="a=opt")
    self.assertEqual(("c=opt", "a=opt", "a=opt", "POST"), (menu.options.cookie, menu.options.data, settings.USER_DEFINED_POST_DATA, settings.HTTP_METHOD))

  def test_an_empty_body_is_one_given(self):
    self._sent("requestfile", data="")
    self.assertEqual("", menu.options.data)

  def test_a_body_beside_a_request_that_had_none(self):
    raw = "%s /p?a=1 HTTP/1.1\nHost: file.test\n\n"
    for method, sent in (("GET", "POST"), ("PUT", "PUT"), ("DELETE", "DELETE")):
      self._sent("requestfile", raw % method, data="a=opt")
      self.assertEqual((sent, "a=opt"), (settings.HTTP_METHOD, menu.options.data))

  def test_the_other_named_options_leave_the_file_its_own(self):
    self._sent("requestfile", agent="optUA", referer="http://opt.ref/", host="opt.test")
    self.assertEqual(("fileUA", "http://file.ref/", "file.test"), (menu.options.agent, menu.options.referer, menu.options.host))

  def test_the_cookie_option_beats_the_cookie_header(self):
    self._sent("requestfile", cookie="c=opt", header="Cookie: c=hdr")
    self.assertEqual("c=opt", menu.options.cookie)

  def test_every_request_of_the_file_is_sent_so(self):
    row = "\n" + self.ROW + "\n"
    self._sent("requestfile", row + self.RAW + row + row + self.RAW.replace("/p ", "/q ") + row, cookie="c=opt", data="a=opt")
    self.assertEqual([("c=opt", "a=opt")] * 2, [(_["cookie"], _["data"]) for _ in settings.MULTI_REQUEST_TARGETS])

class AnOptionGivenBesideAProxyLog(_GivenBesideAFile):
  """
  With '-l' each request keeps its own cookie and body, and only the extra headers take the place of its own.
  """
  def test_the_cookie_and_the_body_stay_as_logged(self):
    self._sent("logfile", cookie="c=opt", data="a=opt")
    self.assertEqual(("c=file", "a=file"), (menu.options.cookie, menu.options.data))

  def test_a_cookie_stands_in_where_the_log_has_none(self):
    self._sent("logfile", self.RAW.replace("Cookie: c=file\n", ""), cookie="c=opt")
    self.assertEqual("c=opt", menu.options.cookie)

  def test_the_cookie_header_beats_the_cookie_option(self):
    self._sent("logfile", cookie="c=opt", header="Cookie: c=hdr")
    self.assertEqual("c=hdr", menu.options.cookie)

class AnExtraHeaderTakesThePlaceOfTheCapturedOne(_GivenBesideAFile):
  """
  '-H' and '--headers' were read first and then overwritten by the captured request, for '-r' and '-l' alike.
  """
  FILES = ("requestfile", "logfile")

  def test_a_header_of_its_own(self):
    for option in self.FILES:
      self._sent(option, headers="x-a: opt\\nX-B: new")
      self.assertEqual(("opt", "new", "fileUA"), (self.headers["x-a"], self.headers["X-B"], self.headers["User-Agent"]))
      self.assertNotIn("X-A", self.headers)

  def test_the_headers_that_have_an_option(self):
    for option in self.FILES:
      self._sent(option, headers="Cookie: c=hdr\\nUser-Agent: optUA\\nReferer: http://opt.ref/\\nHost: opt.test")
      self.assertEqual(("c=hdr", "optUA", "http://opt.ref/", "opt.test"), (menu.options.cookie, menu.options.agent, menu.options.referer, menu.options.host))
      self.assertEqual("http://opt.test/p", menu.options.url)

  def test_the_first_of_two_with_the_same_name(self):
    for option in self.FILES:
      self._sent(option, headers="X-A: one\\nX-A: two")
      self.assertEqual("one", self.headers["X-A"])

  def test_a_name_that_only_ends_alike_is_its_own(self):
    self._sent("requestfile", self.RAW.replace("X-A:", "X-Forwarded-Host:"), header="Host: opt.test")
    self.assertEqual("file", self.headers["X-Forwarded-Host"])

  def test_a_request_that_is_replayed_keeps_its_own(self):
    self._sent("requestfile", header="X-A: opt", cookie="c=opt", data="a=opt")
    menu.options.header, menu.options.headers = "X-A: opt", None
    replayed = request.parse_single_request(self.path, "second-order")
    self.assertEqual("a=file", replayed["data"])
    self.assertEqual("file", dict(replayed["headers"])["X-A"])

class TheCommandThatRepeatsAFindingNamesAHeaderOnce(_GivenBesideAFile):
  """
  What a captured request carried in a header that has an option was written twice, and curl sent both.
  """
  def test_a_header_that_has_an_option(self):
    from src.core.requests import reproduce
    self._sent("requestfile", self.RAW.replace("POST", "GET").replace("a=file", ""), cookie="c=opt")
    menu.options.headers = settings.RAW_HTTP_HEADERS
    command = reproduce.curl_command("http://file.test/p?a=1", "GET", "a", "1;id")
    self.assertEqual([1] * 5, [command.lower().count("-h '" + name + ":") for name in ("cookie", "user-agent", "referer", "host", "x-a")], command)
    self.assertIn("Cookie: c=opt", command)

  def test_what_does_not_belong_to_the_request_written(self):
    from src.core.requests import reproduce
    self._sent("requestfile", "GET /p?a=1 HTTP/1.1\nHost: file.test\nAccept-Encoding: gzip, br\nX-A: 1\n\n")
    for headers, header in ((settings.RAW_HTTP_HEADERS, None), ("accept-encoding: gzip\\nX-A: 1", None), (None, "Accept-Encoding:gzip"), (None, "X-A: 1")):
      menu.options.headers, menu.options.header = headers, header
      command = reproduce.curl_command("http://file.test/p?a=1", "GET", "a", "1;id")
      self.assertTrue(command.startswith("curl "))
      self.assertNotIn("accept-encoding", command.lower())
      self.assertEqual("X-A" in (headers or header), "-H 'X-A: 1'" in command)

class ACookieCapturedOverSeveralHeaders(_GivenBesideAFile):
  """
  HTTP/2 lets a cookie be split over headers of the same name, and only the last of them was sent.
  """
  SPLIT = "GET /p?a=1 HTTP/1.1\nHost: file.test\nCookie: c1=1\nX-A: 1\ncookie: c2=2; c3=3\nCookie:\n\n"

  def test_every_part_is_sent_in_the_order_captured(self):
    self.assertEqual("c1=1; c2=2; c3=3", request.parse_requests(self.write(self.SPLIT))[0]["cookie"])

  def test_one_given_beside_it_takes_the_place_of_them_all(self):
    menu.options.header, menu.options.headers = "Cookie: k=v", None
    self.assertEqual("k=v", request.parse_requests(self.write(self.SPLIT))[0]["cookie"])

  def test_one_header_alone_and_none_at_all(self):
    self.assertEqual("c=file", request.parse_requests(self.write(self.RAW))[0]["cookie"])
    self.assertEqual(None, request.parse_requests(self.write(self.RAW.replace("Cookie: c=file\n", "")))[0]["cookie"])

class AStaticFileWithAQueryIsTested(_OfflineRequests):
  """
  An address ending in the name of a static file was passed over, a query after it notwithstanding.
  """
  def _found(self, method, address):
    return request._is_static_request(method, "http://t.test" + address) is False

  def test_what_has_something_to_test(self):
    for address in ("/img.png?id=1", "/a.b/s.css?v=1&x=2", "/img.png?id=1*", "/a*/img.png", "/p.php", "/"):
      self.assertTrue(self._found("GET", address), address)
    self.assertTrue(self._found("POST", "/img.png"))

  def test_what_has_nothing(self):
    for address in ("/img.png", "/a/b.JPG", "/x.y/z.woff"):
      self.assertFalse(self._found("GET", address), address)

class AMarkerInPlaceOfAJsonValue(_GivenBesideAFile):
  """
  Each target of a file is applied on its own, so its body is made ready there as well.
  """
  def test_the_body_of_the_target_stays_valid(self):
    for option in ("requestfile", "logfile"):
      self._sent(option, raw='POST /in HTTP/1.1\nHost: target.invalid\nContent-Type: application/json\n\n{"a":*,"b":1}')
      self.assertEqual(('{"a":"*","b":1}',) * 2, (menu.options.data.strip(), settings.USER_DEFINED_POST_DATA.strip()), option)

class ABrowserAgentBesideACapturedOne(_GivenBesideAFile):
  """
  The agent a log entry carries was taken for '--user-agent', so either switch ended the run.
  """
  def setUp(self):
    _OfflineRequests.setUp(self)
    self.saved_agent = (settings.USER_APPLIED_AGENT, settings.BROWSER_LIKE_HEADERS, settings.USER_AGENT_SETTLED, settings.MULTI_TARGETS, settings.STDIN_PARSING)
    settings.USER_APPLIED_AGENT = settings.USER_AGENT_SETTLED = settings.MULTI_TARGETS = settings.STDIN_PARSING = False

  def tearDown(self):
    settings.USER_APPLIED_AGENT, settings.BROWSER_LIKE_HEADERS, settings.USER_AGENT_SETTLED, settings.MULTI_TARGETS, settings.STDIN_PARSING = self.saved_agent
    _OfflineRequests.tearDown(self)

  def test_either_switch_picks_the_agent(self):
    from src.core.requests import headers
    for option in ("requestfile", "logfile"):
      for switch in ("random_agent", "mobile"):
        self._sent(option, **{switch: True})
        headers.user_agent()
        self.assertTrue(menu.options.agent.startswith(("Mozilla", "Opera")), (option, switch, menu.options.agent))

  def test_one_typed_next_to_a_random_one_is_what_a_request_file_is_sent_with(self):
    from src.core.requests import headers
    for captured in ("fileUA", "optUA"):
      settings.USER_APPLIED_AGENT = "optUA"
      self._sent("requestfile", agent=captured, random_agent=True)
      menu.options.agent, settings.BROWSER_LIKE_HEADERS = captured, False
      headers.user_agent()
      self.assertEqual(("optUA", False), (menu.options.agent, settings.BROWSER_LIKE_HEADERS))

  def test_one_asked_for_on_the_command_line_is_still_refused(self):
    from src.core.requests import headers
    settings.USER_APPLIED_AGENT = True
    for switch in ("random_agent", "mobile"):
      self._sent("logfile", agent="optUA", **{switch: True})
      with self.assertRaises(SystemExit):
        headers.user_agent()

class TheSchemeIsTheOneTheRequestWasMadeOver(_OfflineRequests):
  """
  What says it is the request line, the port or the log the request came from - never the page that linked to it.
  """
  REFERERS = (None, "https://asset.invalid/x", "https://other.invalid/x", "http://asset.invalid/x")

  def fields(self, host, referer):
    return ["Host: " + host] + (["Referer: " + referer] if referer else [])

  def test_a_referer_says_nothing_about_the_scheme(self):
    for referer in self.REFERERS:
      for host, target, expected in (("asset.invalid", TARGET, "http://asset.invalid" + TARGET),
                                     ("asset.invalid:8443", TARGET, "http://asset.invalid:8443" + TARGET),
                                     ("asset.invalid:443", TARGET, "https://asset.invalid:443" + TARGET),
                                     ("asset.invalid", "https://asset.invalid" + TARGET, "https://asset.invalid" + TARGET),
                                     ("asset.invalid", "http://asset.invalid" + TARGET, "http://asset.invalid" + TARGET)):
        with self.subTest(referer=referer, host=host, target=target):
          targets = self.targets(_raw(*self.fields(host, referer), target=target))
          self.assertEqual(expected, targets[0]["url"])
          self.assertEqual(referer, targets[0]["referer"])

  def test_a_referer_says_nothing_about_a_request_that_is_replayed_either(self):
    for referer in self.REFERERS:
      self.write(_raw(*self.fields("asset.invalid", referer)))
      self.assertEqual("http://asset.invalid" + TARGET, request.parse_safe_request(self.path)["url"])
      self.assertEqual("http://asset.invalid" + TARGET, request.parse_single_request(self.path, "second-order")["url"])

  # The same requests, as each of the three logs keeps them: (scheme, port, host as sent, address expected).
  ENTRIES = (("http", 80, "a.invalid", "http://a.invalid"), ("https", 443, "b.invalid", "https://b.invalid"),
             ("https", 8443, "c.invalid:8443", "https://c.invalid:8443"), ("http", 8080, "d.invalid:8080", "http://d.invalid:8080"),
             ("http", 443, "e.invalid:443", "http://e.invalid:443"))

  def logs(self, entries, referer):
    import base64
    import json
    row = "=" * 54
    raw = [_raw(*self.fields(host, referer)) for _, _, host, _ in entries]
    names = [host.split(":")[0] for _, _, host, _ in entries]
    yield "text", "".join(row + "\n10:20:30  " + scheme + "://" + name + ":" + str(port) + "  [192.0.2.1]\n" + row + "\n" + text + row +
                          "\nHTTP/1.1 200 OK\n\nx\n" + row + "\n\n\n\n" for (scheme, port, _, _), name, text in zip(entries, names, raw))
    yield "xml", "".join("<port>" + str(port) + "</port>\n<protocol>" + scheme + "</protocol>\n<request base64=\"true\"><![CDATA[" +
                         base64.b64encode(text.encode()).decode() + "]]></request>\n" for (scheme, port, _, _), text in zip(entries, raw))
    yield "har", json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": scheme + "://" + host + TARGET, "headers":
                             [{"name": _.split(": ")[0], "value": _.split(": ")[1]} for _ in self.fields(host, referer)]}} for scheme, _, host, _ in entries]}})

  def test_a_log_entry_is_reached_over_the_scheme_the_log_names(self):
    for referer in self.REFERERS:
      for kind, text in self.logs(self.ENTRIES, referer):
        with self.subTest(kind=kind, referer=referer):
          targets = self.targets(text)
          self.assertEqual([address + TARGET for _, _, _, address in self.ENTRIES], [_["url"] for _ in targets])
          self.assertEqual([host for _, _, host, _ in self.ENTRIES], [_["host"] for _ in targets])

  def test_a_port_only_the_log_names_is_kept(self):
    for kind, text in self.logs((("https", 8443, "a.invalid", None),), None):
      if kind != "har":
        with self.subTest(kind=kind):
          self.assertEqual("https://a.invalid:8443" + TARGET, self.targets(text)[0]["url"])

  def test_a_log_that_names_no_scheme_is_read_as_before(self):
    import base64
    row = "=" * 54
    text = _raw("Host: a.invalid")
    self.assertEqual("http://a.invalid" + TARGET, self.targets(row + "\n" + text + row + "\n")[0]["url"])
    encoded = base64.b64encode(text.encode()).decode()
    for port, expected in (("80", "http://a.invalid"), ("443", "https://a.invalid:443"), ("8080", "http://a.invalid:8080")):
      self.assertEqual(expected + TARGET, self.targets("<port>" + port + "</port><request base64=\"true\"><![CDATA[" + encoded + "]]></request>")[0]["url"])

  def test_a_har_entry_that_is_not_a_web_request_does_not_end_the_run(self):
    import json
    entries = [{"request": {"method": "GET", "url": url, "headers": []}} for url in ("wss://a.invalid/s?x=1", "https://user:pass@b.invalid/p?x=1")]
    targets = self.targets(json.dumps({"log": {"entries": entries}}))
    self.assertEqual("https://b.invalid/p?x=1", targets[-1]["url"])

class AMultipartBodyIsSentAsTheFileHoldsIt(_OfflineRequests):
  """
  A multipart body is cut into parts at CRLF, so it is taken from the file as written - its
  boundaries, its part headers and every value, a file's own line feeds included.
  """
  BODY = ('--BB\r\nContent-Disposition: form-data; name="host"\r\n\r\n127.0.0.1\r\n'
          '--BB\r\nContent-Disposition: form-data; name="note"\r\n\r\nline one\r\nline two\r\n'
          '--BB\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nfirst\nsecond\r\n'
          '--BB--')

  def _request(self, body, content_type, newline="\r\n"):
    head = newline.join(("POST /upload.php HTTP/1.1", "Host: asset.invalid", "Content-Type: " + content_type))
    return head + newline + newline + body + newline

  def _data(self, text):
    with open(self.path, "w", encoding=settings.DEFAULT_CODEC, newline="") as handle:
      handle.write(text)
    try:
      return request.parse_requests(self.path)[0]["data"]
    except SystemExit:
      self.fail("a valid captured request was rejected")

  def test_a_multipart_body_keeps_the_line_endings_it_was_captured_with(self):
    self.assertEqual(self.BODY, self._data(self._request(self.BODY, "multipart/form-data; boundary=BB")))

  def test_a_multipart_body_captured_with_line_feeds_is_left_as_written(self):
    body = self.BODY.replace("\r\n", "\n")
    self.assertEqual(body, self._data(self._request(body, "multipart/form-data; boundary=BB", newline="\n")))

class EveryBodyIsSentAsTheFileHoldsIt(_OfflineRequests):
  """
  Any other body kept its lines but lost their carriage returns, and a JSON one was laid out again
  with an indent of its own - bytes and a length other than those the request was captured with.
  """
  _request = AMultipartBodyIsSentAsTheFileHoldsIt._request
  _data = AMultipartBodyIsSentAsTheFileHoldsIt._data

  def test_an_xml_body_keeps_its_line_endings(self):
    xml = "<root>\r\n  <host>127.0.0.1</host>\r\n</root>"
    self.assertEqual(xml, self._data(self._request(xml, "application/xml")))

  def test_a_compact_json_body_is_left_compact(self):
    body = '{"a":"1","b":"2"}'
    self.assertEqual(body, self._data(self._request(body, "application/json")))

  def test_a_json_body_keeps_its_indent_and_line_endings(self):
    body = '{\r\n    "a": "1",\r\n    "b": "2"\r\n}'
    self.assertEqual(body, self._data(self._request(body, "application/json")))

  def test_a_json_body_rebuilt_with_a_payload_is_laid_out_alike(self):
    from src.core.controller import checks
    body = '{\r\n    "a": "1",\r\n    "b": [\r\n        2\r\n    ]\r\n}'
    state = settings.JSON_FORMATTING
    try:
      settings.JSON_FORMATTING = checks.json_formatting(body)
      self.assertEqual(body, checks.format_json(json.loads(body, object_pairs_hook=collections.OrderedDict)))
    finally:
      settings.JSON_FORMATTING = state

if __name__ == "__main__":
  unittest.main()

class ARandomizedFieldIsRefreshedInEveryBodyFormat(unittest.TestCase):
  """
  '--randomize' read 'name=value' alone, so a JSON, XML or multipart field kept the first value it
  was given in every request - the stale nonce the option exists to avoid.
  """
  def setUp(self):
    from src.utils import settings
    from src.core.parse import cmdline as menu
    self.settings, self.menu = settings, menu
    self._state = (settings.RANDOMIZE_PARAMETERS_LIST, menu.options.cookie)
    settings.RANDOMIZE_PARAMETERS_LIST, menu.options.cookie = ["r"], None

  def tearDown(self):
    self.settings.RANDOMIZE_PARAMETERS_LIST, self.menu.options.cookie = self._state

  def _sent(self, body):
    from src.thirdparty.six.moves import urllib as _urllib
    from src.core.requests import headers
    request = _urllib.request.Request("http://t/x", body.encode("utf-8"), method="POST")
    return headers.randomize_parameters(request).data.decode("utf-8")

  def test_a_json_field(self):
    import json
    sent = json.loads(self._sent('{"r":"12345","a":"12345"}'))
    self.assertNotEqual("12345", sent["r"])
    self.assertEqual("12345", sent["a"])

  def test_an_xml_element(self):
    sent = self._sent("<x><r>12345</r><a>12345</a></x>")
    self.assertNotIn("<r>12345</r>", sent)
    self.assertIn("<a>12345</a>", sent)
    self.assertRegex(sent, r"\A<x><r>\w+</r><a>12345</a></x>\Z")

  def test_a_multipart_field(self):
    body = '--BB\r\nContent-Disposition: form-data; name="r"\r\n\r\n12345\r\n--BB\r\nContent-Disposition: form-data; name="a"\r\n\r\n12345\r\n--BB--\r\n'
    sent = self._sent(body)
    self.assertNotIn('name="r"\r\n\r\n12345\r\n', sent)
    self.assertIn('name="a"\r\n\r\n12345\r\n', sent)

  def test_a_form_field_as_before(self):
    sent = self._sent("r=12345&a=12345")
    self.assertNotIn("r=12345", sent)
    self.assertIn("a=12345", sent)

class AContentTypeTheUserNamedIsTheOneSent(unittest.TestCase):
  """
  A JSON, XML, GraphQL or multipart body had its type set by the tool in a way that outranks the
  header the user gave, so a SOAP or vendor-typed endpoint got 'application/xml' or 'application/json'
  and refused every request. The type is only guessed where the user named none.
  """
  def setUp(self):
    self._state = (menu.options.data, menu.options.headers, menu.options.header, menu.options.requestfile, menu.options.logfile, settings.EXTRA_HTTP_HEADERS)
    menu.options.requestfile = menu.options.logfile = menu.options.header = None

  def tearDown(self):
    (menu.options.data, menu.options.headers, menu.options.header, menu.options.requestfile, menu.options.logfile, settings.EXTRA_HTTP_HEADERS) = self._state

  def _sent_type(self, data, supplied):
    from src.core.requests import headers
    from src.thirdparty.six.moves import urllib as _urllib
    menu.options.data, menu.options.headers = data, supplied
    settings.EXTRA_HTTP_HEADERS = bool(supplied)
    request = _urllib.request.Request("http://t/x", data=data.encode())
    headers.do_check(request)
    # As the request goes out: a header added unredirected outranks one of the same name.
    wire = dict(request.unredirected_hdrs)
    wire.update(dict((k, v) for k, v in request.headers.items() if k not in wire))
    return dict((k.lower(), v) for k, v in wire.items()).get("content-type")

  def test_a_named_type_is_kept_for_every_guessed_body(self):
    for data, named in (("<r><b>1</b></r>", "text/xml; charset=utf-8"), ("<r><b>1</b></r>", "application/soap+xml"),
                        ('{"a":"1"}', "application/vnd.api+json")):
      self.assertEqual(named, self._sent_type(data, "Content-Type: " + named), data)

  def test_with_none_named_the_type_is_still_guessed(self):
    self.assertEqual(settings.HTTP_CONTENT_TYPE_XML_HEADER_VALUE, self._sent_type("<r><b>1</b></r>", None))
    self.assertEqual(settings.HTTP_CONTENT_TYPE_JSON_HEADER_VALUE, self._sent_type('{"a":"1"}', None))

  def test_a_header_whose_name_only_contains_it_does_not_count(self):
    self.assertEqual(settings.HTTP_CONTENT_TYPE_JSON_HEADER_VALUE, self._sent_type('{"a":"1"}', "X-Content-Type-Options: nosniff"))

class ACookieIsTakenOnlyFromTheHostTheRequestWasMadeTo(unittest.TestCase):
  """
  A redirect the target answers with is followed to whichever host it names, and what that host set
  was merged into the run's cookies and sent to the target with every request after it.
  """
  class _Answer(object):
    def __init__(self, url):
      self._url = url
    def geturl(self):
      return self._url

  def _from_requested_host(self, answered_from):
    from src.thirdparty.six.moves import urllib as _urllib
    from src.core.requests import headers
    request = _urllib.request.Request("http://target.example:8080/p?a=1")
    return headers.from_requested_host(request, self._Answer(answered_from))

  def test_the_host_asked_is_its_own(self):
    self.assertTrue(self._from_requested_host("http://TARGET.example:8080/other"))

  def test_another_host_a_redirect_led_to_is_not(self):
    self.assertFalse(self._from_requested_host("http://localhost:18442/landing"))
    self.assertFalse(self._from_requested_host("http://target.example:9090/p"))
