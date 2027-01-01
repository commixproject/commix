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
import json
import shutil
import tempfile
import threading
import unittest

from http.server import BaseHTTPRequestHandler, HTTPServer

from src.utils import har
from src.utils import settings
from src.core.parse import openapi
from src.core.requests import headers
from src.core.parse import request
from src.core.parse import cmdline as menu

SPEC = {"swagger": "2.0", "info": {"title": "t", "version": "1"}, "host": "h", "basePath": "/api",
        "paths": {"/ping": {"get": {"parameters": [{"name": "addr", "in": "query", "type": "string"}]}},
                  "/other": {"get": {"parameters": [{"name": "q", "in": "query", "type": "string"}]}}}}
OPTIONS_STATE = ("openapi", "openapi_base", "openapi_tags", "scope", "method", "proxy", "ignore_proxy", "tor",
                 "cookie", "agent", "header", "headers", "host", "referer", "auth_type", "auth_cred", "random_agent", "mobile", "har")
SETTINGS_STATE = ("SKIPPED_OUT_OF_SCOPE", "MULTI_REQUEST_TARGETS", "PROXY_SCHEME", "EXTRA_HTTP_HEADERS",
                  "USER_AGENT_SETTLED", "BROWSER_LIKE_HEADERS", "REDIRECT_CODE")

class _ASpecification(unittest.TestCase):
  def setUp(self):
    self._options = dict((name, getattr(menu.options, name, None)) for name in OPTIONS_STATE)
    self._settings = dict((name, getattr(settings, name)) for name in SETTINGS_STATE)
    self._saved = (settings.print_data_to_stdout, request.apply_target)
    self.said = []
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))
    request.apply_target = lambda target: None
    for name in OPTIONS_STATE:
      setattr(menu.options, name, None)
    settings.SKIPPED_OUT_OF_SCOPE, settings.PROXY_SCHEME = set(), None
    self.directory = tempfile.mkdtemp(prefix="commix-openapi-")

  def tearDown(self):
    (settings.print_data_to_stdout, request.apply_target) = self._saved
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)
    shutil.rmtree(self.directory, ignore_errors=True)

class AnOperationOutOfScopeIsSkipped(_ASpecification):
  """
  '--scope' with '--openapi' ended the run on a traceback: the skipped address was added to a set
  as though it were a list.
  """
  def test_the_one_in_scope_is_kept(self):
    path = os.path.join(self.directory, "spec.json")
    with open(path, "w") as spec_file:
      json.dump(SPEC, spec_file)
    menu.options.openapi, menu.options.openapi_base, menu.options.scope = path, "http://h", "ping"
    targets = openapi.openapi_parser()
    self.assertEqual(["http://h/api/ping?addr=1"], [target["url"] for target in targets])
    self.assertEqual(set(["http://h/api/other?q=1"]), settings.SKIPPED_OUT_OF_SCOPE)

class ASwaggerDocumentWithoutSchemesIsServedTheWayItWasReached(_ASpecification):
  """
  A Swagger 2.0 document naming no 'schemes' is served by the scheme it was fetched with, and one
  fetched over plain HTTP had every target turned into HTTPS.
  """
  def _urls(self, spec, origin):
    return [target[0] for target in openapi.openapi_targets(json.dumps(spec), origin)]

  def test_the_scheme_it_was_reached_by(self):
    self.assertEqual("http://h/api/ping?addr=1", self._urls(SPEC, "http://h:1")[0])
    self.assertEqual("https://h/api/ping?addr=1", self._urls(SPEC, "https://h:1")[0])
    # Read from a file there is none, and its own list still wins over the one it was reached by.
    self.assertEqual("https://h/api/ping?addr=1", self._urls(SPEC, None)[0])
    self.assertEqual("https://h/api/ping?addr=1", self._urls(dict(SPEC, schemes=["https"]), "http://h:1")[0])

class TheSpecificationIsFetchedTheWayTheRunSendsItsRequests(_ASpecification):
  """
  The document was fetched before anything of the run's own was in place, so it went around
  '--proxy' and Tor and without the run's cookie, agent or headers.
  """
  def setUp(self):
    super(TheSpecificationIsFetchedTheWayTheRunSendsItsRequests, self).setUp()
    seen = self.seen = []
    body = json.dumps(SPEC).encode()

    class Handler(BaseHTTPRequestHandler):
      def do_GET(self):
        seen.append(dict((name.lower(), value) for name, value in self.headers.items()))
        if self.path.startswith("/refused"):
          self.send_response(403)
          self.send_header("Content-Length", "0")
          self.end_headers()
          return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

      def log_message(self, *args):
        pass

    self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
    self.thread = threading.Thread(target=self.httpd.serve_forever)
    self.thread.daemon = True
    self.thread.start()
    menu.options.openapi = "http://127.0.0.1:" + str(self.httpd.server_address[1]) + "/spec.json"

  def tearDown(self):
    self.httpd.shutdown()
    self.httpd.server_close()
    super(TheSpecificationIsFetchedTheWayTheRunSendsItsRequests, self).tearDown()

  def test_a_proxy_that_is_down_is_not_gone_around(self):
    menu.options.proxy, settings.PROXY_SCHEME = "127.0.0.1:9", "http"
    with self.assertRaises(SystemExit):
      openapi._read_specification()
    self.assertEqual([], self.seen)

  def test_the_cookie_agent_and_headers_go_with_it(self):
    menu.options.cookie, menu.options.agent, menu.options.header = "sid=abc", "agent/1", "X-T: 1"
    content, origin = openapi._read_specification()
    self.assertEqual(SPEC, json.loads(content))
    self.assertEqual(("sid=abc", "agent/1", "1"), (self.seen[0].get("cookie"), self.seen[0].get("user-agent"), self.seen[0].get("x-t")))

  def test_a_random_agent_is_sent_and_kept_for_the_first_target(self):
    menu.options.agent, menu.options.random_agent = settings.DEFAULT_USER_AGENT, True
    openapi._read_specification()
    sent = self.seen[0].get("user-agent")
    self.assertNotEqual(settings.DEFAULT_USER_AGENT, sent)
    self.assertEqual(menu.options.agent, sent)
    self.assertTrue(settings.BROWSER_LIKE_HEADERS)
    # The first target's own settling keeps it rather than drawing another.
    headers.user_agent()
    self.assertEqual(sent, menu.options.agent)
    self.assertFalse(settings.USER_AGENT_SETTLED)

  def test_conflicting_agents_are_refused_before_anything_is_sent(self):
    menu.options.agent, menu.options.random_agent, menu.options.mobile = settings.DEFAULT_USER_AGENT, True, True
    with self.assertRaises(SystemExit):
      openapi._read_specification()
    self.assertEqual([], self.seen)

  def test_a_tunnelled_request_names_the_document_not_the_proxy(self):
    sent = []

    class Opener(object):
      def open(self, request, timeout=None):
        sent.append(request)
        raise IOError("stopped")

    saved = openapi._urllib.request.build_opener
    openapi._urllib.request.build_opener = lambda *handlers: Opener()
    try:
      menu.options.proxy, settings.PROXY_SCHEME = "127.0.0.1:9", "http"
      menu.options.openapi = "https://api.example:8443/spec.json"
      with self.assertRaises(SystemExit):
        openapi._read_specification()
    finally:
      openapi._urllib.request.build_opener = saved
    self.assertEqual(("127.0.0.1:9", "api.example:8443"), (sent[0].host, sent[0].get_header("Host")))

  def test_the_fetch_is_in_the_har(self):
    saved = list(har.ENTRIES)
    del har.ENTRIES[:]
    try:
      menu.options.har = os.path.join(self.directory, "run.har")
      openapi._read_specification()
      menu.options.openapi = menu.options.openapi.replace("/spec.json", "/refused")
      with self.assertRaises(SystemExit):
        openapi._read_specification()
      self.assertEqual([("GET", 200), ("GET", 403)], [(entry["request"]["method"], entry["response"]["status"]) for entry in har.ENTRIES])
      self.assertTrue(har.ENTRIES[0]["request"]["url"].endswith("/spec.json"))
      self.assertEqual(SPEC, json.loads(har.ENTRIES[0]["response"]["content"]["text"]))
    finally:
      del har.ENTRIES[:]
      har.ENTRIES.extend(saved)

class TheFetchIsWrittenToTheTrafficFileUncounted(TheSpecificationIsFetchedTheWayTheRunSendsItsRequests):
  """
  The document went to the HAR but not to '-t', so the request a refused run stopped on was missing there.
  """
  def setUp(self):
    super(TheFetchIsWrittenToTheTrafficFileUncounted, self).setUp()
    self._traffic = (menu.options.traffic_file, settings.TOTAL_OF_REQUESTS)
    menu.options.traffic_file = os.path.join(self.directory, "traffic.txt")
    settings.TOTAL_OF_REQUESTS = 0

  def tearDown(self):
    menu.options.traffic_file, settings.TOTAL_OF_REQUESTS = self._traffic
    super(TheFetchIsWrittenToTheTrafficFileUncounted, self).tearDown()

  def _written(self):
    with open(menu.options.traffic_file, encoding="utf-8") as traffic:
      return traffic.read()

  def test_a_document_read_is_written_as_number_zero(self):
    openapi._read_specification()
    written = self._written()
    self.assertEqual((1, 1), (written.count("HTTP request [#0]:"), written.count("HTTP response [#0] (200):")))
    self.assertIn("GET /spec.json HTTP/1.1", written)
    self.assertEqual(0, settings.TOTAL_OF_REQUESTS)

  def test_a_document_refused_is_written_too(self):
    menu.options.openapi = menu.options.openapi.replace("/spec.json", "/refused")
    with self.assertRaises(SystemExit):
      openapi._read_specification()
    self.assertEqual(1, self._written().count("HTTP response [#0] (403):"))
    self.assertEqual(0, settings.TOTAL_OF_REQUESTS)

class ARedirectedSpecificationIsFollowedAsTheRunsOwnRequests(_ASpecification):
  """
  Redirected to another host, the document was fetched around '--proxy' with the run's cookie,
  credentials and headers handed to that host.
  """
  def setUp(self):
    super(ARedirectedSpecificationIsFollowedAsTheRunsOwnRequests, self).setUp()
    seen = self.seen = []
    body = json.dumps(SPEC).encode()

    # A proxy answering for both hosts: the first redirects to the second, which serves the document.
    class Proxy(BaseHTTPRequestHandler):
      def do_GET(self):
        seen.append((self.path, dict((name.lower(), value) for name, value in self.headers.items())))
        if self.path.startswith("http://127.0.0.1"):
          self.send_response(302)
          self.send_header("Location", "http://localhost:1/spec.json")
          self.send_header("Content-Length", "0")
          self.end_headers()
          return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

      def log_message(self, *args):
        pass

    self.httpd = HTTPServer(("127.0.0.1", 0), Proxy)
    self.thread = threading.Thread(target=self.httpd.serve_forever)
    self.thread.daemon = True
    self.thread.start()
    menu.options.proxy, settings.PROXY_SCHEME = "127.0.0.1:" + str(self.httpd.server_address[1]), "http"
    menu.options.openapi = "http://127.0.0.1:1/redir"
    menu.options.cookie, menu.options.header = "sid=abc", "X-Api-Key: k1"
    menu.options.auth_type, menu.options.auth_cred = "basic", "u:pw"
    settings.REDIRECT_CODE = ""

  def tearDown(self):
    self.httpd.shutdown()
    self.httpd.server_close()
    super(ARedirectedSpecificationIsFollowedAsTheRunsOwnRequests, self).tearDown()

  def test_it_goes_through_the_proxy_without_the_credentials(self):
    content, origin = openapi._read_specification()
    self.assertEqual(SPEC, json.loads(content))
    self.assertEqual(["http://127.0.0.1:1/redir", "http://localhost:1/spec.json"], [path for path, sent in self.seen])
    first, second = self.seen[0][1], self.seen[1][1]
    self.assertEqual(("sid=abc", "k1", True), (first.get("cookie"), first.get("x-api-key"), "authorization" in first))
    self.assertEqual((None, None, None), (second.get("cookie"), second.get("x-api-key"), second.get("authorization")))

  def test_the_first_target_is_not_taken_for_redirected(self):
    openapi._read_specification()
    self.assertEqual("", settings.REDIRECT_CODE)

class TheHeadersOfOneOperationAreNotLookedForInTheNext(_ASpecification):
  """
  An operation without headers or a body, coming after one that has them, ended with an error instead of
  being tested: the run went on expecting the headers of the one before it.
  """
  def test_each_target_says_afresh_whether_it_carries_any(self):
    from src.core import main
    from src.thirdparty.six.moves import urllib as _urllib
    menu.options.host = menu.options.referer = None
    for given in ({"header": "X-Name: a"}, {}, {"headers": "X-Name: b\\nX-Other: c"}, {}, {}):
      menu.options.header, menu.options.headers = given.get("header"), given.get("headers")
      main.defined_http_headers("http://h/api")
      self.assertEqual(bool(given), settings.EXTRA_HTTP_HEADERS)
      sent = _urllib.request.Request("http://h/api")
      headers.do_check(sent)
      self.assertEqual("".join(given.values())[8:9] or None, sent.get_header("X-name"))

class RelativeServersHangOffWhereTheDocumentWasFound(ARedirectedSpecificationIsFollowedAsTheRunsOwnRequests):
  """
  A relative server address is taken against where the document was read from, which after a
  redirect is not the address the run was pointed at.
  """
  def test_relative_servers_hang_off_where_the_document_was_found(self):
    content, origin = openapi._read_specification()
    self.assertEqual("http://localhost:1", origin)

if __name__ == '__main__':
  unittest.main()

# eof
