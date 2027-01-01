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
import re
import sys
import json
import base64
import shutil
import tempfile
import threading
import subprocess
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# The modules below read the command line as they are imported, so keep pytest's own
# arguments away from them and hand the real ones back even if an import fails.
_COMMAND_LINE = list(sys.argv)
try:
  sys.argv = ["commix.py"]
  from src.utils import har
  from src.utils import logs
  from src.utils import settings
  from src.utils import session_handler
  from src.core import convert
  from src.core.parse import cmdline as menu
  from src.core.parse import request
  from src.core.requests import chunked
  from src.core.requests import headers
  from src.core.requests import reproduce
  from src.core.controller import checks
  from src.thirdparty.six.moves import urllib as _urllib
finally:
  sys.argv = _COMMAND_LINE

EVERY_BYTE = bytes(bytearray(_ for _ in range(256) if _ not in (10, 13)))
PNG = b"\x89PNG\x1a\x00\x00\x00\x0dIHDR\xff\xd8\xfe\x00"
BODIES = {
  "image": b'--BB\r\nContent-Disposition: form-data; name="addr"\r\n\r\n1\r\n--BB\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n' + PNG + b"\r\n--BB--",
  "every byte": b"addr=1&x=" + EVERY_BYTE,
  "latin-1": b"addr=1&x=caf\xe9",
  "utf-8": u"addr=1&x=café € \U0001f600".encode("utf-8"),
  "utf-8 beside latin-1": b"addr=1&x=caf\xc3\xa9&y=caf\xe9",
  "gbk": u"addr=1&x=中文".encode("gbk"),
  "cut utf-8": b"addr=1&x=\xe2\x82",
  "json": b'{"addr":"1","x":"caf\xe9"}',
  "xml": b"<r><addr>1</addr><x>caf\xe9</x></r>",
}

def _bytes(text):
  return text.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)

class _Captured(unittest.TestCase):
  OPTIONS = ("requestfile", "logfile", "cookie", "agent", "referer", "host", "header", "headers", "data", "url", "traffic_file", "har", "scope", "chunked", "randomize", "no_logging")
  SETTINGS = ("RAW_HTTP_HEADERS", "HTTP_METHOD", "USER_DEFINED_POST_DATA", "IGNORE_USER_DEFINED_POST_DATA", "MULTI_REQUEST_TARGETS", "TESTABLE_VALUE", "SESSION_FILE", "LAST_LOG_GROUP")

  def setUp(self):
    self._options = dict(vars(menu.options))
    self._settings = dict((name, getattr(settings, name)) for name in self.SETTINGS)
    self._given = dict(request._command_line_options)
    request._command_line_options.clear()
    for name in self.OPTIONS:
      setattr(menu.options, name, None)
    menu.options.batch = True
    self.directory = tempfile.mkdtemp(prefix="commix-bytes-")

  def tearDown(self):
    vars(menu.options).clear()
    vars(menu.options).update(self._options)
    for name, value in self._settings.items():
      setattr(settings, name, value)
    request._command_line_options.clear()
    request._command_line_options.update(self._given)
    shutil.rmtree(self.directory, ignore_errors=True)

  def path(self, name):
    return os.path.join(self.directory, name)

  def read(self, raw, option="requestfile"):
    with open(self.path("captured"), "wb") as handle:
      handle.write(raw)
    setattr(menu.options, option, self.path("captured"))
    return request.parse_requests(self.path("captured"))[0]

  def captured(self, body, line=b"POST /p.php HTTP/1.1", *lines):
    return b"\r\n".join((line, b"Host: t.invalid") + lines) + b"\r\n\r\n" + body

class ABodyIsReadAsTheBytesItHolds(_Captured):
  """
  A body need not be text in the encoding commix reads files with, and one that is not is sent as it was captured.
  """
  def test_from_a_request_file(self):
    for name, body in BODIES.items():
      self.assertEqual(body, _bytes(self.read(self.captured(body))["data"]), name)

  def test_from_a_proxy_log(self):
    row = b"=" * 54
    for name, body in BODIES.items():
      if b"\r\n" in body:
        continue
      log = row + b"\r\n10:20:30  http://t.invalid:80  [192.0.2.1]\r\n" + row + b"\r\n" + self.captured(body) + b"\r\n" + row + b"\r\nHTTP/1.1 200 OK\r\n\r\n\xff\xfe\r\n" + row + b"\r\n"
      self.assertEqual(body, _bytes(self.read(log, "logfile")["data"]), name)

  def test_from_an_xml_history(self):
    for name, body in BODIES.items():
      xml = b'<?xml version="1.0"?><items burpVersion="1"><item><port>80</port><protocol>http</protocol><request base64="true"><![CDATA[' + base64.b64encode(self.captured(body)) + b"]]></request></item></items>"
      self.assertEqual(body, _bytes(self.read(xml, "logfile")["data"]), name)

  def test_text_is_still_read_as_text(self):
    self.assertEqual(u"addr=1&x=café € \U0001f600", self.read(self.captured(BODIES["utf-8"]))["data"])

  def test_an_address_writes_such_a_byte_escaped(self):
    self.assertEqual("http://t.invalid/p%FF.php?a=q%FE&b=%FF", self.read(self.captured(b"", b"GET /p\xff.php?a=q\xfe&b=%FF HTTP/1.1"))["url"])

class ABodyIsRebuiltAroundTheBytesItHolds(_Captured):
  """
  What rewrites a request on its way out leaves the bytes it does not touch as they were.
  """
  def test_a_body_framed_in_chunks(self):
    framed = _bytes(chunked.split_post_data(BODIES["every byte"].decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)))
    body = b""
    while framed:
      size, framed = framed.split(b"\r\n", 1)
      size = int(size.split(b";")[0], 16)
      body, framed = body + framed[:size], framed[size + 2:]
    self.assertEqual(BODIES["every byte"], body)

  def test_a_tested_value_is_escaped_byte_for_byte(self):
    self.assertEqual("v%FF%C3%A9", checks.payload_fixation(u"v\udcffé"))
    self.assertEqual("v%FF%C3%A9%3Bid", checks.encode_payload(u"v\udcffé;id").replace(";", "%3B"))

  def test_a_tested_value_written_in_an_encoding(self):
    self.assertEqual("76ff", checks.apply_encoding(u"v\udcff", {"codec": "hex"}))
    self.assertEqual(base64.b64encode(b"v\xff").decode(), checks.apply_encoding(u"v\udcff", {"codec": "base64", "padded": True}))
    self.assertEqual("76ff", convert.hexencode(u"v\udcff"))

class ABodyAroundAPayloadIsOneTheTargetReadsTheSame(_Captured):
  """
  Around a payload the bytes of a form that are no text go as '%XX'; a body of another type has no such writing.
  """
  def _sent(self, body, form="application/x-www-form-urlencoded", given=b"addr=1"):
    settings.RAW_HTTP_HEADERS = "Content-Type: " + form
    settings.USER_DEFINED_POST_DATA = given.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
    menu.options.requestfile = "r.txt"
    built = _urllib.request.Request("http://t.test/p.php", body, method="POST")
    headers.escape_form_bytes(built)
    return built.data

  def test_every_byte_reads_back_as_itself(self):
    body = b"addr=1;id&x=" + EVERY_BYTE.replace(b"%", b"")
    self.assertNotEqual(body, self._sent(body))
    self.assertEqual(body, _unescaped(self._sent(body)))
    self.assertEqual(b"x=a%FF%FE%80b&y=caf%E9", self._sent(b"x=a\xff\xfe\x80b&y=caf\xe9"))

  def test_text_and_what_is_escaped_already_are_left_alone(self):
    for body in (u"x=café &y=中".encode("utf-8"), b"x=%FF%zz+a b\r\n\ty"):
      self.assertEqual(body, self._sent(body))
    self.assertEqual(b"x=%FF%FE", self._sent(b"x=%FF\xfe"))

  def test_the_form_that_was_given_is_sent_as_it_was(self):
    self.assertEqual(b"addr=1&x=\xff", self._sent(b"addr=1&x=\xff", given=b"addr=1&x=\xff"))

  def test_a_body_that_is_no_form(self):
    for form in ("text/plain", "application/octet-stream"):
      self.assertEqual(b"x=\xff", self._sent(b"x=\xff", form))
    for name in ("IS_JSON", "IS_XML", "IS_GRAPHQL", "IS_MULTIPART"):
      self.addCleanup(setattr, settings, name, getattr(settings, name))
      setattr(settings, name, True)
      self.assertEqual(b"x=\xff", self._sent(b"x=\xff"), name)
      setattr(settings, name, False)

  def test_nothing_is_escaped_where_that_was_asked_for(self):
    self.addCleanup(setattr, menu.options, "skip_urlencode", menu.options.skip_urlencode)
    menu.options.skip_urlencode = True
    self.assertEqual(b"x=\xff", self._sent(b"x=\xff"))

class AnUploadedFileHoldsNoMarker(unittest.TestCase):
  def setUp(self):
    self._marker = settings.CUSTOM_INJECTION_MARKER
    settings.CUSTOM_INJECTION_MARKER = True

  def tearDown(self):
    settings.CUSTOM_INJECTION_MARKER = self._marker

  def _body(self, value, line="\r\n", content="*%PNG*" + "\r\r\n\n*"):
    return line.join(["--BB", 'Content-Disposition: form-data; name="a"', "", value, "--BB",
                      'Content-Disposition: form-data; name="f"; filename="*.png"', "Content-Type: image/png", "", content, "--BB--", ""])

  def test_only_the_field_loses_its_marker(self):
    for line in ("\r\n", "\n"):
      self.assertEqual(self._body("1", line), checks.remove_tags(self._body("1*", line)))
      self.assertEqual(self._body("1" + settings.ASTERISK_MARKER, line), checks.process_custom_injection_data(self._body("1*", line)))

  def test_a_field_that_only_speaks_of_a_file(self):
    self.assertEqual(self._body("filename=x"), checks.remove_tags(self._body("filename=x*")))

  def test_a_tag_is_taken_out_of_a_file_too(self):
    self.assertEqual(self._body("1"), checks.remove_tags(self._body("1", content="*%PNG*" + settings.INJECT_TAG + "\r\r\n\n*")))

  def test_a_file_alone_marks_no_place_to_test(self):
    self.addCleanup(vars(menu.options).update, dict(vars(menu.options)))
    for name in ("cookie", "agent", "referer", "host", "header", "headers"):
      setattr(menu.options, name, None)
    for value, marked in (("1", False), ("1*", True)):
      menu.options.data = self._body(value)
      with mock.patch.object(settings, "CUSTOM_HEADER_CHECK", False), mock.patch.object(checks.common, "read_input", return_value="Y"):
        self.assertEqual(marked, bool(checks.custom_injection_marker_character("http://t.test/p.php", "POST")))

  def test_other_data_loses_it_everywhere(self):
    self.assertEqual("filename=a&b=c", checks.remove_tags("filename=a*&b=c*"))

class _Target(BaseHTTPRequestHandler):
  protocol_version = "HTTP/1.0"

  def _answer(self):
    # The header block is read as latin-1, one character for each byte.
    self.server.seen.append(dict((name.lower(), value.encode("latin-1")) for name, value in self.headers.items()))
    moved = self.path == "/first"
    self.send_response(302 if moved else 200)
    if moved:
      self.send_header("Location", "/second")
      self.send_header("Set-Cookie", "new=1")
    self.send_header("Content-Length", "0")
    self.end_headers()

  do_GET = do_POST = _answer

  def log_message(self, *args):
    pass

class AHeaderIsSentAsTheBytesItHolds(_Captured):
  """
  A header value captured in another encoding ended the run, since the client writes only latin-1 text.
  """
  def setUp(self):
    _Captured.setUp(self)
    self.server = HTTPServer(("127.0.0.1", 0), _Target)
    self.server.seen = []
    threading.Thread(target=self.server.serve_forever, daemon=True).start()
    self.address = "http://127.0.0.1:" + str(self.server.server_port)

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    _Captured.tearDown(self)

  def _open(self, path, values):
    sent = _urllib.request.Request(self.address + path, headers=values)
    _urllib.request.build_opener(_urllib.request.ProxyHandler({}), headers.captured_headers(), headers.redirection.RedirectHandler()).open(sent, timeout=10).read()
    return self.server.seen

  def test_bytes_that_are_no_text_and_text_latin1_cannot_carry(self):
    menu.options.requestfile = "captured"
    seen = self._open("/", {"X-A": u"h\udcff", "Cookie": u"c=€", "Referer": "http://r/"})[0]
    self.assertEqual((b"h\xff", u"c=€".encode("utf-8"), b"http://r/"), (seen["x-a"], seen["cookie"], seen["referer"]))

  def test_one_typed_without_a_captured_request_goes_as_utf_8(self):
    self.assertEqual(u"café".encode("utf-8"), self._open("/", {"X-A": u"café"})[0]["x-a"])

  def test_a_redirect_that_sets_a_cookie_keeps_the_one_sent(self):
    menu.options.requestfile = "captured"
    menu.options.drop_set_cookie = False
    follow, settings.FOLLOW_REDIRECT = settings.FOLLOW_REDIRECT, True
    try:
      seen = self._open("/first", {"Cookie": u"c=k\udcff"})
    finally:
      settings.FOLLOW_REDIRECT = follow
    self.assertEqual(2, len(seen))
    self.assertIn(b"c=k\xff", seen[1]["cookie"])

def _unescaped(body):
  return re.sub(b"%([0-9A-F]{2})", lambda match: bytes(bytearray([int(match.group(1), 16)])), body)

class _Form(BaseHTTPRequestHandler):
  protocol_version = "HTTP/1.0"

  def _body(self):
    if self.headers.get("Transfer-Encoding", "").lower() != "chunked":
      return self.rfile.read(int(self.headers.get("Content-Length") or 0))
    body = b""
    while True:
      size = int(self.rfile.readline().split(b";")[0], 16)
      body += self.rfile.read(size)
      self.rfile.readline()
      if not size:
        return body

  def _answer(self):
    body = self._body()
    if self.command == "POST":
      self.server.seen.append((body, self.headers.get("User-Agent"), self.headers.get("Transfer-Encoding")))
      if not self.server.accepts(body):
        self.send_response(400)
        self.end_headers()
        return
    page = b"<html><form><input type='hidden' name='tok' value='T0KEN'></form>a page</html>"
    self.send_response(200)
    self.send_header("Content-Type", "text/html")
    self.send_header("Content-Length", str(len(page)))
    self.end_headers()
    self.wfile.write(page)

  do_GET = do_POST = _answer

  def log_message(self, *args):
    pass

class EveryRequestOfARunHoldsTheBytesItWasGiven(_Captured):
  """
  A whole run, from the first request to the last payload, leaves the field it does not test as it was captured.
  """
  # Neither what parts two fields nor what marks the place to inject.
  KEPT = b"&x=" + EVERY_BYTE.replace(b"&", b"").replace(b"*", b"") + b"&y="
  BODY = b"addr=1" + KEPT + b"abc&tok=1"

  def setUp(self):
    _Captured.setUp(self)
    self.server = HTTPServer(("127.0.0.1", 0), _Form)
    self.server.seen = []
    self.server.accepts = lambda body: True
    threading.Thread(target=self.server.serve_forever, daemon=True).start()
    self.address = "http://127.0.0.1:" + str(self.server.server_port)

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    _Captured.tearDown(self)

  def _run(self, *argv, **kwargs):
    host = self.address[7:].encode()
    raw = b"POST /p.php HTTP/1.1\r\nHost: " + host + b"\r\nUser-Agent: captured\r\nContent-Type: " + kwargs.get("form", b"application/x-www-form-urlencoded") + b"\r\n\r\n" + kwargs.get("body", self.BODY)
    if kwargs.get("option") == "-l":
      row = b"=" * 54
      raw = row + b"\r\n10:20:30  " + self.address.encode() + b"  [127.0.0.1]\r\n" + row + b"\r\n" + raw + b"\r\n" + row + b"\r\nHTTP/1.1 200 OK\r\n\r\nx\r\n" + row + b"\r\n"
    with open(self.path("run.txt"), "wb") as handle:
      handle.write(raw)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done = subprocess.run([sys.executable, "commix.py", kwargs.get("option", "-r"), self.path("run.txt")] + (["-p", "addr"] if kwargs.get("name", "addr") else []) + ["--batch", "--technique=c",
                    "--ignore-proxy", "--output-dir=" + self.path("out")] + list(argv), cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    # Every test was made: a request that cannot be built ends the run, or is left out without a word.
    self.assertIn(b"do not appear to be injectable", done.stdout, done.stdout[-2000:])
    self.assertGreater(len(self.server.seen), 500)
    if "body" not in kwargs:
      # Escaped around a payload: the same bytes to whoever reads the form.
      self.assertIn(b"&x=%00%01", self.server.seen[-1][0])
      for body, _, _ in self.server.seen:
        self.assertIn(self.KEPT, _unescaped(body))
    return self.server.seen

  def test_as_captured(self):
    self.assertEqual(self.BODY, self._run()[0][0])

  def test_framed_in_chunks(self):
    self.assertTrue(all(framing == "chunked" for _, _, framing in self._run("--chunked")[2:]))

  def test_beside_a_randomized_field(self):
    self.assertGreater(len(set(body.split(b"&y=")[1] for body, _, _ in self._run("--randomize=y"))), 10)

  def test_beside_a_token_that_is_refreshed(self):
    self.assertTrue(all(body.endswith(b"&tok=T0KEN") for body, _, _ in self._run("--csrf-token=tok", "--csrf-url=" + self.address + "/form")[-50:]))

  def test_a_last_character_that_was_cut_short(self):
    for body, _, _ in self._run(body=b"addr=1&x=caf\xe9"):
      self.assertTrue(_unescaped(body).endswith(b"&x=caf\xe9"), body)

  def test_an_uploaded_file(self):
    image = b"\x89PNG\r\n\x1a\n\r\x00\rA\r\rB\n\r%41+" + bytes(bytearray(range(256))) + b"\r"
    body = b'--BB\r\nContent-Disposition: form-data; name="addr"\r\n\r\n1\r\n--BB\r\nContent-Disposition: form-data; name="f"; filename="a.png"\r\nContent-Type: image/png\r\n\r\n' + image + b"\r\n--BB--\r\n"
    # Refused as soon as one byte of the file is not the one that was captured.
    self.server.accepts = lambda sent: b"Content-Type: image/png\r\n\r\n" + image + b"\r\n--BB--" in sent
    self.assertTrue(all(self.server.accepts(sent) for sent, _, _ in self._run("--skip-waf", body=body, form=b"multipart/form-data; boundary=BB")))

  def test_a_marked_json_value_and_a_server_that_reads_nothing_else(self):
    def accepts(body):
      try:
        return sorted(json.loads(body.decode("utf-8"))) == ["addr", "b"]
      except ValueError:
        return False
    self.server.accepts = accepts
    for value in (b"-1.5*", b"true*", b"[1,2*]"):
      del self.server.seen[:]
      seen = self._run("--skip-waf", body=b'{"addr":' + value + b',"b":2}', form=b"application/json", name=None)
      self.assertEqual([], [body for body, _, _ in seen if not accepts(body)], value)

  def test_the_agent_of_a_log_gives_way_to_a_switch(self):
    self.assertTrue(all(agent.startswith("Mozilla") for _, agent, _ in self._run("--mobile", option="-l")))

class WhatIsWrittenDownHoldsSuchBytesToo(_Captured):
  """
  The session, the logs and the command that repeats a finding are given the request as it was.
  """
  VALUE = u"c=k\udcff; d=é"

  def test_the_session_gives_a_value_back_as_it_was(self):
    settings.SESSION_FILE = self.path("session.db")
    with session_handler._session_connection() as conn:
      conn.execute("CREATE TABLE t (a VARCHAR, b VARCHAR, n INTEGER);")
      conn.execute("INSERT INTO t VALUES (?, ?, ?);", (self.VALUE, u"é", 3))
      conn.commit()
      self.assertEqual((self.VALUE, u"é", 3), conn.execute("SELECT a, b, n FROM t WHERE a = ?;", (self.VALUE,)).fetchone())
      cursor = conn.cursor()
      cursor.execute("SELECT a FROM t;")
      self.assertEqual([(self.VALUE,)], cursor.fetchall())

  def test_the_log_and_the_traffic_file(self):
    menu.options.no_logging = False
    logs.add_line(self.path("logs.txt"), self.VALUE)
    menu.options.traffic_file = self.path("traffic.txt")
    logs.log_traffic(self.VALUE)
    for name in ("logs.txt", "traffic.txt"):
      with open(self.path(name), "rb") as handle:
        self.assertIn(b"c=k\xff; d=\xc3\xa9", handle.read())

  def test_the_har_file_stays_one_that_can_be_read(self):
    menu.options.har = self.path("run.har")
    entries, har.ENTRIES[:] = list(har.ENTRIES), []
    try:
      har.collect(_urllib.request.Request("http://t/", headers={"X-A": self.VALUE}), 200, "OK", {}, "", 1000.0, 1001.0)
      har.write()
    finally:
      har.ENTRIES[:] = entries
    with open(menu.options.har, encoding="utf-8") as handle:
      self.assertEqual(1, len(json.load(handle)["log"]["entries"]))

  def test_the_command_names_the_byte_by_its_number(self):
    self.assertEqual(u"$'c=k\\377; it\\'s \\\\ é'", reproduce._quote(u"c=k\udcff; it's \\ é"))

  def test_a_command_of_text_alone_is_quoted_as_before(self):
    self.assertEqual(u"'it'\\''s \\ é'", reproduce._quote(u"it's \\ é"))

if __name__ == "__main__":
  unittest.main()
