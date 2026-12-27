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

import os
import re
import ssl
import sys
import time
import base64
import errno
import shutil
import socket
import struct
import tempfile
import threading
import subprocess
import unittest
import unittest.mock as mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.argv = ["commix.py"]

from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.requests import proxy
from src.core.requests import requests
from src.core.requests import stability
from src.core.requests import reproduce
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.socks import socks

RESET = struct.pack("ii", 1, 0)


def listener(port=0):
  server = socket.socket()
  server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  server.bind(("127.0.0.1", port))
  server.listen(64)
  return server


def read_exactly(connection, length):
  data = b""
  while len(data) < length:
    chunk = connection.recv(length - len(data))
    if not chunk:
      raise EOFError()
    data += chunk
  return data


class Socks5Proxy(object):
  """
  A SOCKS5 proxy that asks for a username and a password, and keeps what it was sent byte for byte.
  """
  def __enter__(self):
    self.server, self.seen = listener(), []
    self.port = self.server.getsockname()[1]
    self.thread = threading.Thread(target=self._accept)
    self.thread.daemon = True
    self.thread.start()
    return self

  def __exit__(self, *exc):
    self.server.close()

  def _accept(self):
    while True:
      try:
        connection, _ = self.server.accept()
      except OSError:
        return
      try:
        connection.settimeout(3)
        methods = read_exactly(connection, read_exactly(connection, 2)[1])
        user = password = b""
        if b"\x02" in methods:
          connection.sendall(b"\x05\x02")
          read_exactly(connection, 1)
          user = read_exactly(connection, read_exactly(connection, 1)[0])
          password = read_exactly(connection, read_exactly(connection, 1)[0])
          connection.sendall(b"\x01\x00")
        else:
          connection.sendall(b"\x05\x00")
        kind = read_exactly(connection, 4)[3]
        host = read_exactly(connection, 4 if kind == 1 else read_exactly(connection, 1)[0])
        port = struct.unpack(">H", read_exactly(connection, 2))[0]
        self.seen.append((user, password, host, port))
        connection.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
      except (OSError, EOFError):
        self.seen.append(None)
      finally:
        connection.close()


class TheLengthsSentToASocks5ProxyAreOneByte(unittest.TestCase):
  """
  A length was written as a character and encoded with the text around it, so from 128 on it went out
  as two bytes and the proxy read the credentials one byte off.
  """
  def _sent(self, username=None, password=None, host="target.invalid"):
    with Socks5Proxy() as server:
      connection = socks.socksocket()
      connection.settimeout(3)
      try:
        connection.set_proxy(socks.SOCKS5, "127.0.0.1", server.port, True, username, password)
        connection.connect((host, 80))
      finally:
        connection.close()
      return server.seen[-1]

  def test_credentials_of_every_length_up_to_255_bytes(self):
    for length in (1, 127, 128, 200, 255):
      with self.subTest(length=length):
        self.assertEqual((b"u" * length, b"p", b"target.invalid", 80), self._sent("u" * length, "p"))
        self.assertEqual((b"u", b"p" * length, b"target.invalid", 80), self._sent("u", "p" * length))

  def test_the_length_is_of_the_bytes_sent(self):
    self.assertEqual(u"\u00e9".encode("utf-8") * 100, self._sent("u", u"\u00e9" * 100)[1])

  def test_a_name_longer_than_127(self):
    host = ".".join(["a" * 60] * 3)
    self.assertEqual(host.encode(), self._sent(host=host)[2])

  def test_what_does_not_fit_is_said_and_not_sent(self):
    for arguments in ({"username": "u" * 256, "password": "p"}, {"username": "u", "password": "p" * 256}, {"username": "u", "password": u"\u00e9" * 128}):
      with self.assertRaises(socks.ProxyError) as failed:
        self._sent(**arguments)
      self.assertIn("255 bytes", str(failed.exception))


class ProxyCredentialsAreDecoded(unittest.TestCase):
  """
  The credentials written into '--proxy' were sent as typed, so there was no way to give a password that holds a '/'.
  """
  def test_what_the_proxy_is_sent(self):
    self.assertEqual(["u:p/w", "u:p@w", "u:100%", "u:%zz"], [proxy.decoded_credentials(_) for _ in ("u:p%2Fw", "u:p%40w", "u:100%", "u:%zz")])

  def test_a_run_through_the_proxy(self):
    from tests.test_synthetic import Server, reply, run_commix
    folder = tempfile.mkdtemp(prefix="commix-proxy-")
    try:
      for option in ("--proxy", "--proxy-file"):
        for written, sent in (("me@x.org:p%2Fw", "me@x.org:p/w"), ("u:p@w%25", "u:p@w%")):
          with self.subTest(option=option, written=written), Server(lambda handler, number: reply(handler, "<html><body>static page</body></html>")) as server:
            value = "http://" + written + "@127.0.0.1:" + str(server.port)
            if option == "--proxy-file":
              with open(os.path.join(folder, "list"), "w") as listing:
                listing.write(value + "\n")
              value = listing.name
            run_commix(["-u", "http://target.invalid/?a=1", option + "=" + value, "--technique=c", "--skip-waf", "--offline"], timeout=60)
            given = set(_["headers"].get("proxy-authorization") for _ in server.requests)
            self.assertEqual({"Basic " + base64.b64encode(sent.encode()).decode()}, given)
    finally:
      shutil.rmtree(folder, ignore_errors=True)

  def test_a_slash_is_said_how_to_write(self):
    from tests.test_synthetic import run_commix
    out = run_commix(["-u", "http://target.invalid/?a=1", "--proxy=http://u:S3cret/w@127.0.0.1:9", "--offline"], timeout=60)
    self.assertIn("is written as '%2F'", out)
    self.assertNotIn("S3cret", out)


class ConnectionsThatWereNotMadeAreToldByTheirType(unittest.TestCase):
  """
  They were told by the English text of one system, which Windows and a resolver do not use.
  """
  def test_the_errors_of_each_system(self):
    windows = ConnectionRefusedError(10061, "No connection could be made because the target machine actively refused it")
    for err in (windows, ConnectionRefusedError(61, "Connection refused"), ConnectionRefusedError(111, "Connection refused"),
                socket.gaierror(8, "nodename nor servname provided, or not known"), socket.gaierror(-2, "Name or service not known"), socket.gaierror(11001, "getaddrinfo failed"),
                OSError(errno.ENETUNREACH, "x"), OSError(errno.EHOSTUNREACH, "x")):
      with self.subTest(err=err):
        self.assertTrue(stability.could_not_connect(err))
        self.assertTrue(stability.could_not_connect(_urllib.error.URLError(err)))
        self.assertTrue(stability.could_not_connect(socks.ProxyConnectionError("Error connecting to SOCKS5 proxy", err)))

  def test_what_may_have_reached_the_target_is_not_one(self):
    for err in (socket.timeout("timed out"), ConnectionResetError(errno.ECONNRESET, "Connection reset by peer"), _urllib.error.URLError(ssl.SSLError(1, "[SSL] x")),
                BrokenPipeError(errno.EPIPE, "Broken pipe"), _urllib.error.HTTPError("http://t/", 401, "Unauthorized", {}, None), "timed out", "", None):
      with self.subTest(err=err):
        self.assertFalse(stability.could_not_connect(err))


class _Failing(unittest.TestCase):
  NAMES = ("CONSECUTIVE_TIMEOUTS", "CONTINUE_AFTER_TIMEOUTS", "TIME_RELATED_ATTACK", "INIT_TEST", "MULTI_TARGETS", "CRAWLING", "CRAWLING_PHASE", "UNDELIVERED_REQUESTS",
           "VISIBLE_CONNECTION_ERRORS", "VERBOSITY_LEVEL", "BIND_TCP", "REVERSE_TCP", "UNRESPONSIVE_TARGET_SAID", "USER_APPLIED_RETRIES", "PROXY_LIST", "PROXY_LIST_INDEX",
           "PROXY_LIST_CRED", "PROXY_SCHEME", "print_data_to_stdout")
  OPTIONS = ("retries", "tor", "ignore_timeouts", "proxy", "proxy_cred", "batch")

  def setUp(self):
    self._settings = dict((_, getattr(settings, _)) for _ in self.NAMES)
    self._options = dict((_, getattr(menu.options, _, None)) for _ in self.OPTIONS)
    self.printed = []
    settings.print_data_to_stdout = lambda text: self.printed.append(str(text))
    settings.CONSECUTIVE_TIMEOUTS = settings.UNDELIVERED_REQUESTS = settings.VISIBLE_CONNECTION_ERRORS = settings.VERBOSITY_LEVEL = 0
    settings.CONTINUE_AFTER_TIMEOUTS = None
    settings.TIME_RELATED_ATTACK = settings.INIT_TEST = settings.MULTI_TARGETS = settings.CRAWLING = settings.CRAWLING_PHASE = False
    settings.BIND_TCP = settings.REVERSE_TCP = settings.UNRESPONSIVE_TARGET_SAID = False
    settings.PROXY_LIST = []
    menu.options.tor = menu.options.ignore_timeouts = menu.options.proxy = menu.options.proxy_cred = None
    menu.options.batch = True

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    stability.clear_gave_up_on_timeout()
    proxy.configure()


class AConnectionThatIsNotMadeMidRunIsNotTheEndOfIt(_Failing):
  """
  One refused connection or broken handshake ended the run, whatever it had found and however many retries were left.
  """
  REFUSED = _urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"))
  HANDSHAKE = _urllib.error.URLError(ssl.SSLError(1, "[SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:1000)"))

  def _fail(self, err, left):
    with mock.patch.object(stability, "retries_left", lambda: left), mock.patch.object(stability, "give_up_request") as given_up:
      return requests.request_failed(err), given_up.call_count

  def test_it_is_put_again_while_an_attempt_is_left(self):
    for err in (self.REFUSED, self.HANDSHAKE):
      self.assertEqual((False, 0), self._fail(err, True))
    self.assertEqual(0, settings.UNDELIVERED_REQUESTS)

  def test_then_it_alone_is_given_up_on(self):
    for number, err in enumerate((self.REFUSED, self.HANDSHAKE), 1):
      stability.clear_gave_up_on_timeout()
      self.assertEqual((False, 1), self._fail(err, False))
      self.assertTrue(stability.gave_up_on_timeout())
      self.assertEqual((number, number), (settings.UNDELIVERED_REQUESTS, settings.VISIBLE_CONNECTION_ERRORS))
    self.assertEqual(1, sum("request is skipped" in _ for _ in self.printed))

  def test_the_first_request_still_ends_the_run(self):
    settings.INIT_TEST = True
    for err in (self.REFUSED, self.HANDSHAKE):
      with self.assertRaises(SystemExit):
        self._fail(err, False)

  def test_a_target_among_many_gives_way_to_the_next(self):
    settings.MULTI_TARGETS = True
    try:
      self._fail(self.REFUSED, False)
    except SystemExit:
      pass
    self.assertEqual(0, settings.UNDELIVERED_REQUESTS)

  def test_fifteen_in_a_row_end_it_in_a_timed_technique_as_well(self):
    for timed in (False, True):
      settings.TIME_RELATED_ATTACK, settings.CONSECUTIVE_TIMEOUTS, settings.CONTINUE_AFTER_TIMEOUTS = timed, 0, None
      with self.subTest(timed=timed):
        for _ in range(14):
          self._fail(self.REFUSED, False)
        with self.assertRaises(SystemExit) as stop:
          self._fail(self.REFUSED, False)
        self.assertEqual(settings.EXIT_FAILURE, stop.exception.code)
        self.assertTrue(any("could not be reached for 15 requests in a row" in _ for _ in self.printed))


class EveryProxyOfTheListIsTriedForATargetAmongMany(_Failing):
  """
  A target among many has no retries of its own, so a dead proxy at the top of the list was the end of every target.
  """
  REFUSED = _urllib.error.URLError(ConnectionRefusedError(errno.ECONNREFUSED, "Connection refused"))

  def _tried(self, retries):
    settings.PROXY_LIST, settings.PROXY_LIST_INDEX = [("http", None, "127.0.0.1", str(_)) for _ in (1, 2, 3)], 0
    menu.options.retries, settings.MULTI_TARGETS = retries, True
    proxy.apply_proxy_from_list()
    request, moved = _urllib.request.Request("http://target.invalid/?a=1"), 0
    while proxy.failover(request, self.REFUSED):
      moved += 1
    return moved

  def test_each_is_tried_once(self):
    settings.USER_APPLIED_RETRIES = False
    with mock.patch.object(stability, "retries_left", lambda: False):
      self.assertEqual(2, self._tried(3))

  def test_none_where_no_attempt_was_wanted(self):
    settings.USER_APPLIED_RETRIES = True
    with mock.patch.object(stability, "retries_left", lambda: False):
      self.assertEqual(0, self._tried(0))


class AProxyThatRefusesTheLoginGivesWayToTheNext(_Failing):
  """
  A refused login ended the run, although the list held other proxies.
  """
  def _raised(self, err):
    return _urllib.error.URLError(socks.GeneralProxyError("Socket error", err))

  def _moves_on(self, err, entries=2):
    settings.PROXY_LIST, settings.PROXY_LIST_INDEX = [("socks5", ("u", "p"), "127.0.0.1", str(_)) for _ in range(1, entries + 1)], 0
    moved = []
    with mock.patch.object(proxy, "rotate_proxy", lambda: moved.append(1)), mock.patch.object(stability, "retries_left", lambda: True), mock.patch.object(stability, "note_attempt", lambda: None), mock.patch.object(proxy, "is_socks", lambda: True):
      by_itself = proxy.failover(_urllib.request.Request("http://target.invalid/?a=1"), err)
      by_the_caller = proxy.advance(menu.options.proxy, err)
    self.assertEqual(sum((by_itself, by_the_caller)), len(moved))
    return by_itself, by_the_caller

  def test_with_another_one_in_the_list(self):
    for err in (socks.SOCKS5AuthError("SOCKS5 authentication failed"), self._raised(socks.SOCKS5AuthError("SOCKS5 authentication failed"))):
      self.assertEqual((True, True), self._moves_on(err))

  def test_not_with_none_left(self):
    self.assertEqual((False, False), self._moves_on(self._raised(socks.SOCKS5AuthError("SOCKS5 authentication failed")), entries=1))

  def test_not_for_an_answer_that_is_not_the_proxy_refusing(self):
    for err in (self._raised(socks.SOCKS5Error("0x02: Connection not allowed by ruleset")), _urllib.error.HTTPError("http://target.invalid/", 407, "Proxy Authentication Required", {}, None)):
      self.assertEqual((False, False), self._moves_on(err))


class TheCommandThatRepeatsAFindingCarriesThePayload(unittest.TestCase):
  """
  A structured body was written without the payload, and a captured request with the length of the body it had before.
  """
  NAMES = ("IS_JSON", "IS_XML", "IS_GRAPHQL", "IS_MULTIPART", "USER_DEFINED_POST_DATA", "TESTABLE_VALUE", "CUSTOM_INJECTION_MARKER")
  PAYLOAD = "1;printf '%s\\40' \"A&<\""

  def setUp(self):
    self._settings = dict((_, getattr(settings, _)) for _ in self.NAMES)
    self._options = dict(vars(menu.options))
    for name in ("header", "headers", "cookie", "agent", "referer", "host", "data"):
      setattr(menu.options, name, None)
    settings.IS_JSON = settings.IS_XML = settings.IS_GRAPHQL = settings.IS_MULTIPART = False
    settings.TESTABLE_VALUE = "1"

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    vars(menu.options).clear()
    vars(menu.options).update(self._options)

  def _arguments(self, command):
    out = subprocess.run(["bash", "-c", "curl() { printf '%s\\0' \"$@\"; }; " + command], stdout=subprocess.PIPE).stdout
    return out.decode("utf-8").split("\0")[:-1]

  def test_a_type_the_user_gave_is_written_once(self):
    settings.IS_JSON, settings.USER_DEFINED_POST_DATA, menu.options.data = True, '{"addr":"1"}', '{"addr":"1' + settings.INJECT_TAG + '"}'
    menu.options.headers = "content-type: application/vnd.api+json"
    command = reproduce.curl_command("http://t.test/p", "POST", "addr", self.PAYLOAD)
    self.assertEqual(1, command.lower().count("content-type"))
    self.assertIn("application/vnd.api+json", command)

  def test_a_command_stays_on_one_line(self):
    self.assertEqual("$'a\\r\\nb\\'\\\\'", reproduce._quote("a\r\nb'\\"))

  def test_the_log_gives_it_the_payload_as_sent(self):
    from src.utils import logs
    with mock.patch.object(reproduce, "curl_command", return_value="") as command, mock.patch.object(logs, "add_line"), mock.patch.object(logs, "results_note"), \
         mock.patch.object(settings, "SHOW_LOGS_MSG", False), mock.patch.object(settings, "LOGGED_FINDINGS_HEADER", True), mock.patch.object(settings, "LAST_LOGGED_PARAMETER", None):
      logs.add_finding("x", "results-based classic command injection technique", "classic", "POST", "addr", "1\nid")
    self.assertEqual("1\nid", command.call_args[0][3])

  def _command(self, body, kind=None, url="http://t.test/p", method="POST", payload=None):
    if kind:
      setattr(settings, kind, True)
    settings.USER_DEFINED_POST_DATA = body.replace(settings.INJECT_TAG, "")
    menu.options.data = body
    return self._arguments(reproduce.curl_command(url, method, "addr", payload or self.PAYLOAD))

  def _body(self, arguments):
    return arguments[arguments.index("--data-raw") + 1]

  @unittest.skipUnless(shutil.which("bash"), "the command is read by bash")
  def test_a_json_body(self):
    import json
    for payload in (self.PAYLOAD, "1\nid"):
      sent = self._command('{"addr":"1' + settings.INJECT_TAG + '","b":-2}', "IS_JSON", payload=payload)
      self.assertEqual({"addr": payload, "b": -2}, json.loads(self._body(sent)))
      self.assertEqual(1, sum(_ == "Content-Type: application/json" for _ in sent))

  @unittest.skipUnless(shutil.which("bash"), "the command is read by bash")
  def test_an_xml_body(self):
    import xml.etree.ElementTree as tree
    sent = self._command("<r><addr>1" + settings.INJECT_TAG + "</addr></r>", "IS_XML")
    self.assertEqual(self.PAYLOAD, tree.fromstring(self._body(sent)).find("addr").text)

  @unittest.skipUnless(shutil.which("bash"), "the command is read by bash")
  def test_a_multipart_body_keeps_its_line_ends(self):
    menu.options.headers = "Content-Type: multipart/form-data; boundary=BB\\nContent-Length: 9"
    body = '--BB\r\nContent-Disposition: form-data; name="addr"\r\n\r\n1' + settings.INJECT_TAG + "\r\n--BB--\r\n"
    sent = self._command(body, "IS_MULTIPART")
    self.assertIn("\r\n\r\n" + self.PAYLOAD + "\r\n--BB--", self._body(sent))
    self.assertEqual(1, sum(_.lower().startswith("content-type:") for _ in sent))
    self.assertEqual([], [_ for _ in sent if _.lower().startswith("content-length")])

  @unittest.skipUnless(shutil.which("bash"), "the command is read by bash")
  def test_the_captured_length_is_left_out(self):
    menu.options.headers = "X-A: 1\\nContent-Length: 6\\ncontent-length: 6"
    sent = self._command("addr=1")
    self.assertIn("X-A: 1", sent)
    self.assertIn("addr=" + self.PAYLOAD, sent)
    self.assertEqual([], [_ for _ in sent if _.lower().startswith("content-length")])

  @unittest.skipUnless(shutil.which("bash"), "the command is read by bash")
  def test_a_parameter_of_the_address_beside_a_body(self):
    for body, kind in (('{"b":"2"}', "IS_JSON"), ("q=2", None)):
      sent = self._command(body, kind, url="http://t.test/p?z=a%20b&addr=1", method="GET")
      self.assertEqual("GET", sent[sent.index("-X") + 1])
      self.assertEqual(body, self._body(sent))
      query = _urllib.parse.parse_qs(_urllib.parse.urlsplit(sent[-1]).query, separator="&") if sys.version_info >= (3, 10) else _urllib.parse.parse_qs(_urllib.parse.urlsplit(sent[-1]).query.replace(";", "%3B"))
      self.assertEqual({"z": ["a b"], "addr": [self.PAYLOAD]}, query)


class Outage(object):
  """
  A target that puts its parameter in a command, and from connection 'at' on takes no connections for
  'seconds' - or, given a certificate, breaks the handshakes of 'broken' connections.
  """
  def __init__(self, at=0, seconds=0, broken=0, certificate=None):
    self.at, self.seconds, self.broken, self.count, self.closed = at, seconds, broken, 0, False
    self.context = None
    if certificate:
      self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
      self.context.load_cert_chain(*certificate)
    self.server = listener()
    self.port = self.server.getsockname()[1]

  def __enter__(self):
    self.thread = threading.Thread(target=self._accept)
    self.thread.daemon = True
    self.thread.start()
    return self

  def __exit__(self, *exc):
    self.closed = True
    self.server.close()

  def _accept(self):
    while not self.closed:
      try:
        connection, _ = self.server.accept()
      except OSError:
        return
      self.count += 1
      bad = self.at <= self.count < self.at + self.broken
      answer = threading.Thread(target=self._answer, args=(connection, bad))
      answer.daemon = True
      if self.count == self.at and self.seconds:
        # This one is answered as usual: only those after it find the port closed.
        self.server.close()
        answer.start()
        until = time.time() + self.seconds
        while time.time() < until and not self.closed:
          time.sleep(0.05)
        if self.closed:
          return
        self.server = listener(self.port)
      else:
        answer.start()

  def _answer(self, connection, bad):
    try:
      connection.settimeout(20)
      if bad:
        connection.recv(4096)
        connection.sendall(b"HTTP/1.0 503 busy\r\n\r\n")
        return
      if self.context:
        connection = self.context.wrap_socket(connection, server_side=True)
      request = b""
      while b"\r\n\r\n" not in request:
        chunk = connection.recv(65536)
        if not chunk:
          return
        request += chunk
      query = _urllib.parse.urlsplit(request.split(b" ")[1].decode("latin-1")).query
      value = [_[5:] for _ in query.split("&") if _.startswith("addr=")]
      out = subprocess.run(["sh", "-c", "echo " + _urllib.parse.unquote_plus(value[0] if value else "")], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL).stdout
      page = b"<html><body><h1>ping</h1><pre>" + out + b"</pre></body></html>"
      connection.sendall(b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\nContent-Length: " + str(len(page)).encode() + b"\r\n\r\n" + page)
    except (OSError, ValueError):
      pass
    finally:
      connection.close()


@unittest.skipUnless(os.name == "posix", "the target runs its commands with 'sh'")
class ARunGoesOnThroughAnOutage(unittest.TestCase):
  """
  What was found and what a command wrote are the same as on a target that never went away.
  """
  def _run(self, target, *arguments):
    folder = tempfile.mkdtemp(prefix="commix-outage-")
    try:
      with target:
        done = subprocess.run([sys.executable, "commix.py", "-u", ("https" if target.context else "http") + "://127.0.0.1:" + str(target.port) + "/?addr=1", "--batch", "--offline",
                               "--skip-waf", "--ignore-session", "--output-dir=" + folder, "--os-cmd=echo a1b2"] + list(arguments), cwd=ROOT, timeout=170,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
    finally:
      shutil.rmtree(folder, ignore_errors=True)
    return done.returncode, re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", done.stdout.decode("utf-8", "replace"))

  def _reads_the_output(self, target, *arguments):
    code, out = self._run(target, *arguments)
    self.assertEqual(0, code, out[-1500:])
    self.assertIn("Execution output: 'a1b2'", out)
    return out

  def test_results_based(self):
    self.assertIn("retrying request", self._reads_the_output(Outage(at=5, seconds=1.5), "--technique=c"))

  def test_boolean_based_with_threads(self):
    for threads in ("1", "4"):
      with self.subTest(threads=threads):
        self.assertIn("retrying request", self._reads_the_output(Outage(at=60, seconds=1.5), "--technique=b", "--threads=" + threads))

  def test_longer_than_the_retries(self):
    out = self._reads_the_output(Outage(at=4, seconds=3), "--technique=c", "--retries=1")
    self.assertRegex(out, r"\d+ requests? could not be delivered to the target and w(as|ere) skipped")

  def test_a_target_that_does_not_come_back(self):
    code, out = self._run(Outage(at=40, seconds=600), "--technique=b", "--retries=0")
    self.assertEqual(settings.EXIT_FAILURE, code, out[-1500:])
    self.assertIn("could not be reached for 15 requests in a row", out)

  @unittest.skipUnless(shutil.which("openssl"), "a self-signed certificate is made with the 'openssl' command")
  def test_a_broken_handshake(self):
    folder = tempfile.mkdtemp(prefix="commix-outage-")
    try:
      certificate = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
      subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", certificate[1], "-out", certificate[0], "-days", "2", "-subj", "/CN=127.0.0.1"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
      self.assertIn("retrying request", self._reads_the_output(Outage(at=5, broken=2, certificate=certificate), "--technique=c"))
    finally:
      shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
  unittest.main()
