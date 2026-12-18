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

import gzip
import unittest

from src.utils import har
from src.utils import settings
from src.core.parse import cmdline as menu
from src.thirdparty.six.moves import urllib as _urllib

PAGE = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n" + ("<p>the page</p>\n" * 40) + "</head>\n"

class ABodyIsKeptTheWayItWasReadBack(unittest.TestCase):
  """
  What a file like this is opened for is the answer the target gave. The bytes it arrived
  compressed in are not that answer, and stored in its place they leave every entry of a gzipped
  response reading as binary under a "text/html" of its own.
  """
  def setUp(self):
    self._state = (menu.options.har, menu.options.http10, list(har.ENTRIES))
    menu.options.har = "/dev/null"
    menu.options.http10 = False
    del har.ENTRIES[:]

  def tearDown(self):
    (menu.options.har, menu.options.http10) = self._state[:2]
    har.ENTRIES[:] = self._state[2]

  def _entry(self, body, raw_body):
    request = _urllib.request.Request("http://t/a.php?addr=1", method="GET")
    har.collect(request, 200, "OK", {"Content-Type": "text/html", "Content-Encoding": "gzip"},
                body, 1000.0, 1001.0, raw_body=raw_body)
    return har.ENTRIES[-1]

  def test_the_page_is_stored_as_text_rather_than_as_what_arrived(self):
    raw = gzip.compress(PAGE.encode())
    content = self._entry(PAGE, raw)["response"]["content"]
    self.assertEqual(PAGE, content["text"])
    self.assertNotIn("encoding", content)

  def test_the_two_lengths_are_each_their_own(self):
    raw = gzip.compress(PAGE.encode())
    response = self._entry(PAGE, raw)["response"]
    self.assertEqual(len(PAGE), response["content"]["size"])
    self.assertEqual(len(raw), response["bodySize"])

  def test_what_the_compression_saved_is_said(self):
    raw = gzip.compress(PAGE.encode())
    response = self._entry(PAGE, raw)["response"]
    self.assertEqual(len(PAGE) - len(raw), response["content"]["compression"])

  def test_nothing_is_said_where_nothing_was_saved(self):
    self.assertNotIn("compression", self._entry(PAGE, PAGE.encode())["response"]["content"])

  def test_a_body_that_is_not_text_is_still_kept_whole(self):
    binary = b"\x89PNG\r\n\x1a\n\xff\xfe\x00"
    content = self._entry(binary, binary)["response"]["content"]
    self.assertEqual("base64", content["encoding"])

class ATimeIsKeptWithTheOffsetItWasTakenAt(unittest.TestCase):
  """
  A bare local timestamp is read as whichever zone whatever opens the file happens to assume, which
  moves every entry in it by the difference.
  """
  def setUp(self):
    self._state = (menu.options.har, menu.options.http10, list(har.ENTRIES))
    menu.options.har = "/dev/null"
    menu.options.http10 = False
    del har.ENTRIES[:]

  def tearDown(self):
    (menu.options.har, menu.options.http10) = self._state[:2]
    har.ENTRIES[:] = self._state[2]

  def test_the_timestamp_names_a_zone(self):
    request = _urllib.request.Request("http://t/a.php?addr=1", method="GET")
    har.collect(request, 200, "OK", {"Content-Type": "text/html"}, "x", 1000.0, 1001.0)
    started = har.ENTRIES[-1]["startedDateTime"]
    self.assertTrue(started[10:].endswith("Z") or "+" in started[10:] or "-" in started[10:], started)

if __name__ == '__main__':
  unittest.main()

# eof

class AHarEntryGivenAsFieldsKeepsItsBody(unittest.TestCase):
  """
  HAR allows a form's body as 'postData.params' with no 'text'; read as 'text' alone, the request
  went out empty and the run ended on "No parameter(s) found".
  """
  def _entry(self, post_data):
    import json
    return json.dumps({"log": {"entries": [{"request": {"method": "POST", "url": "http://t/a.php", "headers": [], "postData": post_data}}]}})

  def setUp(self):
    self._out = settings.print_data_to_stdout
    self.said = []
    settings.print_data_to_stdout = self.said.append

  def tearDown(self):
    settings.print_data_to_stdout = self._out

  def test_the_fields_are_encoded_back_into_a_body(self):
    from src.core.parse import request
    parsed = request._parse_har(self._entry({"mimeType": "application/x-www-form-urlencoded", "params": [{"name": "a", "value": "1 2"}, {"name": "b&c", "value": "x=y"}]}))
    self.assertTrue(parsed[0].endswith("\n\na=1+2&b%26c=x%3Dy"))

  def test_text_still_wins(self):
    from src.core.parse import request
    parsed = request._parse_har(self._entry({"text": "z=9", "params": [{"name": "a", "value": "1"}]}))
    self.assertTrue(parsed[0].endswith("\n\nz=9"))

  def test_a_multipart_body_given_as_fields_is_said_and_left_empty(self):
    from src.core.parse import request
    parsed = request._parse_har(self._entry({"mimeType": "multipart/form-data; boundary=B", "params": [{"name": "a", "value": "1"}]}))
    self.assertTrue(parsed[0].endswith("\n\n"))
    self.assertEqual(1, len(self.said))

class TheHarFileIsWrittenOnceForWhatWasSent(unittest.TestCase):
  """
  Written from the end of a run as well as from where the results are written, the file must still
  be written once for the same requests - and not at all where there were none.
  """
  def setUp(self):
    import tempfile
    self._state = (menu.options.har, list(har.ENTRIES), getattr(har, "WRITTEN", 0), settings.print_data_to_stdout)
    self.said = []
    settings.print_data_to_stdout = self.said.append
    self.directory = tempfile.mkdtemp(prefix="commix-har-")
    menu.options.har = self.directory + "/run.har"
    del har.ENTRIES[:]
    har.WRITTEN = 0

  def tearDown(self):
    import shutil
    (menu.options.har, har.ENTRIES[:], har.WRITTEN, settings.print_data_to_stdout) = self._state
    shutil.rmtree(self.directory, ignore_errors=True)

  def _sent(self):
    request = _urllib.request.Request("http://t/a.php?addr=1", method="GET")
    har.collect(request, 200, "OK", {"Content-Type": "text/html"}, "page", 1000.0, 1001.0)

  def _entries(self):
    import json
    with open(menu.options.har) as har_file:
      return len(json.load(har_file)["log"]["entries"])

  def test_nothing_sent_nothing_written(self):
    import os
    har.write()
    self.assertFalse(os.path.exists(menu.options.har))
    self.assertEqual([], self.said)

  def test_the_same_requests_are_written_once(self):
    self._sent()
    har.write()
    har.write()
    self.assertEqual(1, self._entries())
    self.assertEqual(1, len(self.said))
    # Requests sent since are written again.
    self._sent()
    har.write()
    self.assertEqual(2, self._entries())
    self.assertEqual(2, len(self.said))

class ARunThatEndsEarlyStillWritesItsHar(unittest.TestCase):
  """
  The file was written only alongside the results, so a run that ended before any - no parameter
  to test, a crawl with nothing usable - left none, though its requests had been sent.
  """
  class Ended(Exception):
    pass

  def setUp(self):
    from src.core import main
    from src.utils import common
    from src.utils import logs
    from src.core.controller import checks
    self.main, self.common, self.logs, self.checks = main, common, logs, checks
    self._state = (har.write, checks.exit, main.startup.bootstrap, common.unhandled_exception, logs.finalize_report, settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda *args: None
    self.written = []
    har.write = lambda: self.written.append(True)
    checks.exit = lambda code=0: self.Ended(code)
    common.unhandled_exception = lambda: None
    logs.finalize_report = lambda code: None

  def tearDown(self):
    (har.write, self.checks.exit, self.main.startup.bootstrap, self.common.unhandled_exception, self.logs.finalize_report, settings.print_data_to_stdout) = self._state

  def _ended_by(self, error):
    def bootstrap():
      raise error
    self.main.startup.bootstrap = bootstrap

  def test_on_an_early_exit(self):
    self._ended_by(SystemExit(1))
    with self.assertRaises(self.Ended):
      self.main.run()
    self.assertEqual([True], self.written)

  def test_on_eof(self):
    self._ended_by(EOFError())
    with self.assertRaises(self.Ended):
      self.main.run()
    self.assertEqual([True], self.written)

  def test_on_an_unhandled_error(self):
    self._ended_by(ValueError("x"))
    with self.assertRaises(SystemExit) as raised:
      self.main.entry_point()
    self.assertEqual([True], self.written)
    # A crash is not a run that ended the way it meant to.
    self.assertEqual(settings.EXIT_FAILURE, raised.exception.code)

class ARunCutShortStillWritesItsHar(unittest.TestCase):
  """
  A run ended by its time limit, by a signal or by an abort leaves the process at once, past where
  the file is written at the end - so it is written there too, whole, whatever the moment it lands.
  """
  def setUp(self):
    self.run = TheHarFileIsWrittenOnceForWhatWasSent("_sent")
    self.run.setUp()
    self.addCleanup(self.run.tearDown)
    self.run._sent()

  def test_on_reaching_the_time_limit(self):
    import unittest.mock as mock
    from src.utils import logs
    class Ended(Exception):
      pass
    def _exit(code):
      raise Ended(code)
    time_limit = menu.options.time_limit
    self.addCleanup(setattr, menu.options, "time_limit", time_limit)
    menu.options.time_limit = 1
    with mock.patch.object(logs.os, "_exit", _exit), mock.patch.object(logs, "write_report", lambda status=None: None):
      with self.assertRaises(Ended):
        logs.time_limit_reached()
    self.assertEqual(1, self.run._entries())

  def test_from_the_thread_that_holds_the_entries(self):
    import threading
    done = []
    def interrupted_while_collecting():
      with har.LOCK:
        har.write()
        done.append(True)
    worker = threading.Thread(target=interrupted_while_collecting)
    worker.daemon = True
    worker.start()
    worker.join(5)
    finished = list(done)
    # A lock that cannot be taken twice holds the thread for good: let it go, so the tests after this one still run.
    if not finished:
      try:
        har.LOCK.release()
      except RuntimeError:
        pass
      worker.join(5)
    self.assertEqual([True], finished)
    self.assertEqual(1, self.run._entries())

  def test_a_write_that_fails_half_way_leaves_the_last_one_whole(self):
    import os
    import unittest.mock as mock
    har.write()
    self.run._sent()
    def half_then_fail(log, output_file, **kwargs):
      output_file.write("{\"log\": {")
      raise OSError("disk full")
    with mock.patch.object(har.json, "dump", half_then_fail):
      har.write()
    self.assertEqual(1, self.run._entries())
    self.assertFalse(os.path.exists(menu.options.har + ".partial"))
