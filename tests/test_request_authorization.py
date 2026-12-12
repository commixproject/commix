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
import base64
import shutil
import socket
import hashlib
import tempfile
import threading
import unittest

try:
  from http.server import BaseHTTPRequestHandler, HTTPServer
except ImportError:
  from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer

from tests._testutils import stage
from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.parse import request

CREDENTIALS = "user:pw"
ENCODED = base64.b64encode(CREDENTIALS.encode()).decode()

"""
Fail closed: a captured request is read before anything is sent, so a test of that reading which
reaches for the network is a broken test rather than a slow one.
"""
def _no_transport(*args, **kwargs):
  raise RuntimeError("Reading a captured request is exercised offline; no transport may be opened.")

class _Captured(unittest.TestCase):
  def setUp(self):
    self.saved_sockets = (socket.socket, socket.create_connection, socket.getaddrinfo)
    socket.socket, socket.create_connection, socket.getaddrinfo = (_no_transport,) * 3
    self.saved_options = dict(vars(menu.options))
    self.saved_command_line = dict(request._command_line_options)
    menu.options.scope = None
    request._command_line_options.clear()
    self.directory = tempfile.mkdtemp(prefix="commix-auth-")

  def tearDown(self):
    socket.socket, socket.create_connection, socket.getaddrinfo = self.saved_sockets
    vars(menu.options).clear()
    vars(menu.options).update(self.saved_options)
    request._command_line_options.clear()
    request._command_line_options.update(self.saved_command_line)
    shutil.rmtree(self.directory, ignore_errors=True)

  def parse(self, *headers):
    path = os.path.join(self.directory, "captured.invalid.txt")
    raw = "GET /review?x=1 HTTP/1.1\n" + "".join(line + "\n" for line in headers) + "\n"
    with open(path, "w", encoding=settings.DEFAULT_CODEC) as handle:
      handle.write(raw)
    return request.parse_requests(path)[0]

class AuthorizationField(_Captured):
  """
  The 'Authorization' field of a captured request, read the way every other known field is.

  Matched anywhere in the line rather than at its start, as it was, the name was found inside
  'X-Authorization' too - so another header's credentials were adopted as the ones to authenticate
  with, and that header never reached the request, since what is read here is not kept as an extra.
  """
  def test_the_credentials_are_read_however_the_colon_is_spaced(self):
    for line in ("Authorization: Basic " + ENCODED,
                 "Authorization:Basic " + ENCODED,
                 "Authorization:\tBasic " + ENCODED,
                 "authorization:  Basic " + ENCODED):
      with self.subTest(line=line):
        target = self.parse("Host: asset.invalid", line)
        self.assertEqual("basic", target["auth_type"])
        self.assertEqual(CREDENTIALS, target["auth_cred"])

  def test_a_field_that_merely_ends_in_the_name_is_not_the_field(self):
    for name in ("X-Authorization", "Proxy-Authorization", "My-Authorization"):
      with self.subTest(name=name):
        target = self.parse("Host: asset.invalid", name + ": Basic " + ENCODED)
        self.assertIsNone(target["auth_type"], name + " was taken for the authorization field")
        self.assertIsNone(target["auth_cred"])

  def test_such_a_field_still_reaches_the_request_as_an_extra_header(self):
    target = self.parse("Host: asset.invalid", "X-Authorization: Basic " + ENCODED, "X-Trace: keepme")
    self.assertIn("X-Authorization", target["headers"] or "")
    self.assertIn("X-Trace", target["headers"] or "")

  def test_the_field_itself_is_consumed_rather_than_sent_again(self):
    target = self.parse("Host: asset.invalid", "Authorization: Basic " + ENCODED, "X-Trace: keepme")
    self.assertNotIn("Authorization", target["headers"] or "")
    self.assertIn("X-Trace", target["headers"] or "")

def _md5(text):
  return hashlib.md5(text.encode()).hexdigest()

class TheDictionaryAttackSendsEachPairWhateverTheRealm(unittest.TestCase):
  """
  Each pair was handed to the client under the realm read here, and the client looks it up under
  the realm it reads itself - which a quote inside the realm, or a parameter ahead of it, makes a
  different one or none at all. So no pair was ever sent, and the right one was called wrong.
  """
  PAIR = ("admin", "s3cret")

  def setUp(self):
    from src.core.requests import authentication, headers
    self.module, self.headers = authentication, headers
    self.saved_options = dict(vars(menu.options))
    menu.options.ignore_proxy, menu.options.proxy, menu.options.tor = True, None, False
    menu.options.auth_cred = menu.options.auth_type = None
    self.challenge = None
    owner = self
    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass
      def do_GET(self):
        if owner._accepts(self.headers.get("Authorization") or "", self.command, self.path):
          self.send_response(200)
        else:
          self.send_response(401)
          self.send_header("WWW-Authenticate", owner.challenge)
        self.send_header("Content-Length", "0")
        self.end_headers()
    self.server = HTTPServer(("127.0.0.1", 0), Handler)
    self.url = "http://127.0.0.1:" + str(self.server.server_address[1]) + "/admin/"
    self.thread = threading.Thread(target=self.server.serve_forever)
    self.thread.daemon = True
    self.thread.start()

  def tearDown(self):
    self.server.shutdown()
    self.server.server_close()
    vars(menu.options).clear()
    vars(menu.options).update(self.saved_options)

  def _accepts(self, authorization, method, path):
    username, password = self.PAIR
    if authorization.startswith("Basic "):
      return authorization == "Basic " + base64.b64encode((username + ":" + password).encode()).decode()
    if authorization.startswith("Digest "):
      from src.thirdparty.six.moves import urllib as _urllib
      fields = _urllib.request.parse_keqv_list(_urllib.request.parse_http_list(authorization[len("Digest "):]))
      realm = _urllib.request.parse_keqv_list(_urllib.request.parse_http_list(self.challenge[len("Digest "):]))["realm"]
      expected = _md5(":".join((_md5(username + ":" + realm + ":" + password), fields["nonce"], fields["nc"],
                                fields["cnonce"], fields["qop"], _md5(method + ":" + path))))
      return fields.get("username") == username and fields.get("response") == expected
    return False

  def _tries(self, challenge, authentication_type, password):
    self.challenge = challenge
    realm = self.headers.realm_of(challenge)
    return self.module._try_credentials_once(self.url, realm, "GET", authentication_type, self.PAIR[0], password)

  def test_basic_credentials_are_sent_whatever_the_challenge_says(self):
    for challenge in ('Basic realm="Bob\'s site"', 'Basic charset="UTF-8", realm="x"', 'Basic realm="plain"'):
      with self.subTest(challenge=challenge):
        self.assertIs(True, self._tries(challenge, "basic", self.PAIR[1]))
        self.assertIs(False, self._tries(challenge, "basic", "wrong"))

  def test_digest_credentials_are_answered_whatever_the_realm(self):
    # Quoted the other way, the realm is read here up to its first space and by the client whole.
    for realm in ('"plain"', "'staff area'"):
      with self.subTest(realm=realm):
        challenge = 'Digest realm=' + realm + ', nonce="n0nce", qop="auth", algorithm=MD5'
        self.assertIs(True, self._tries(challenge, "digest", self.PAIR[1]))
        self.assertIs(False, self._tries(challenge, "digest", "wrong"))

class TheDictionaryAttackGoesThroughTheProxy(unittest.TestCase):
  """
  Every guessed pair goes out through the run's proxy, with its credentials, as every other request does.
  """
  def setUp(self):
    self._state = (menu.options.proxy, menu.options.proxy_cred, menu.options.ignore_proxy, menu.options.tor, settings.PROXY_SCHEME, settings.SCHEME)
    menu.options.proxy, menu.options.proxy_cred, menu.options.ignore_proxy, menu.options.tor = "127.0.0.1:18093", "pu:pp", False, False
    settings.PROXY_SCHEME, settings.SCHEME = "http", "http"

  def tearDown(self):
    (menu.options.proxy, menu.options.proxy_cred, menu.options.ignore_proxy, menu.options.tor, settings.PROXY_SCHEME, settings.SCHEME) = self._state

  def test_each_attempt_is_sent_to_the_proxy_with_its_credentials(self):
    from src.core.requests import authentication
    sent = []
    class Opener(object):
      def open(self, request, timeout=None):
        sent.append(request)
        raise IOError("stopped")
    saved = authentication._urllib.request.build_opener
    authentication._urllib.request.build_opener = lambda *handlers: Opener()
    try:
      authentication._try_credentials_once("http://t.example/a?b=1", "r", "GET", "basic", "u", "p")
    finally:
      authentication._urllib.request.build_opener = saved
    self.assertEqual(("127.0.0.1:18093", True), (sent[0].host, sent[0].has_header("Proxy-authorization")))

if __name__ == "__main__":
  unittest.main()
