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
import json
import shutil
import tempfile
import threading
import unittest

from http.server import BaseHTTPRequestHandler, HTTPServer

from src.utils import settings
from src.core.parse import openapi
from src.core.parse import request
from src.core.parse import cmdline as menu

SPEC = {"swagger": "2.0", "info": {"title": "t", "version": "1"}, "host": "h", "basePath": "/api",
        "paths": {"/ping": {"get": {"parameters": [{"name": "addr", "in": "query", "type": "string"}]}},
                  "/other": {"get": {"parameters": [{"name": "q", "in": "query", "type": "string"}]}}}}
OPTIONS_STATE = ("openapi", "openapi_base", "openapi_tags", "scope", "method", "proxy", "ignore_proxy", "tor",
                 "cookie", "agent", "header", "headers", "auth_type", "auth_cred")
SETTINGS_STATE = ("SKIPPED_OUT_OF_SCOPE", "MULTI_REQUEST_TARGETS", "PROXY_SCHEME", "EXTRA_HTTP_HEADERS")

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

if __name__ == '__main__':
  unittest.main()

# eof
