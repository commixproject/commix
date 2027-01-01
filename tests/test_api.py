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
import os
import sys
import json
import time
import types
import shutil
import signal
import socket
import tempfile
import unittest
import subprocess

from tests._testutils import stage
from src.utils import api
from src.core.parse import cmdline as menu

"""
Fail closed: the option logic is settled before anything is served, so a test of it that reaches for
the network is a broken test rather than a slow one.
"""
def _no_transport(*args, **kwargs):
  raise RuntimeError("The API's option handling is exercised offline; no transport may be opened.")

class _Offline(unittest.TestCase):
  def setUp(self):
    self.saved = (socket.socket, socket.create_connection)
    socket.socket, socket.create_connection = _no_transport, _no_transport
    self.directory = tempfile.mkdtemp(prefix="commix-api-")
    self.task = api.Task("0123456789abcdef", self.directory)

  def tearDown(self):
    socket.socket, socket.create_connection = self.saved
    shutil.rmtree(self.directory, ignore_errors=True)

class OptionNames(unittest.TestCase):
  """
  Every spelling the command line takes answers to the same option, since the API is asked in
  whichever of them the caller happens to know.
  """
  def test_an_option_answers_to_its_store_and_to_its_flags(self):
    for spelling in ("url", "--url", "-u"):
      self.assertIsNotNone(api._option(spelling.lstrip("-")), spelling + " names no option")
    self.assertEqual(api._option("url").dest, api._option("u").dest)

  def test_a_name_the_parser_does_not_know_names_nothing(self):
    self.assertIsNone(api._option("not_an_option_of_any_kind"))

class RefusedOptions(_Offline):
  """
  The options a task may not be given. Three of these lists exist for different reasons, and the
  first is the one that matters most: every option on it would act on the host serving the API
  rather than on the target, so a task that could set one would be remote code execution wearing
  the API's own clothes.
  """
  def test_an_option_that_would_act_on_the_api_host_is_refused(self):
    for name in sorted(api.REFUSED_OPTIONS):
      refusal = self.task.set_option(name, "whatever")
      self.assertIsNotNone(refusal, "'" + name + "' was accepted over the API")
      self.assertIn("cannot be set over the API", refusal)
      self.assertNotIn(name, [k for k, v in self.task.options.items() if v == "whatever"])

  def test_an_option_the_server_settles_itself_is_refused(self):
    for name in api.SERVER_OWNED_OPTIONS:
      refusal = self.task.set_option(name, "whatever")
      self.assertIsNotNone(refusal, "'" + name + "' was accepted over the API")
      self.assertIn("settled by the server", refusal)

  def test_an_option_a_run_is_never_given_is_refused(self):
    # Named rather than swept: the point is that the list is not empty and is actually consulted.
    self.assertTrue(api.UNCARRIED_OPTIONS, "no option is listed as uncarried")
    for name in api.UNCARRIED_OPTIONS:
      if api._option(name) is None:
        continue
      self.assertIsNotNone(self.task.set_option(name, "whatever"), "'" + name + "' was accepted")

  def test_an_unknown_option_is_refused_by_name(self):
    refusal = self.task.set_option("--not-an-option", "x")
    self.assertIsNotNone(refusal)
    self.assertIn("not-an-option", refusal)

  def test_an_option_that_reads_or_writes_a_file_of_the_api_host_is_refused(self):
    for name in ("live_cookies", "load_cookies", "traffic_file", "har", "results_file", "session_file",
                 "auth_file", "proxy_file", "requestfile", "logfile", "bulkfile", "second_req",
                 "safe_req", "file_write", "msf_path", "--live-cookies", "-t", "-r"):
      refusal = self.task.set_option(name, "/etc/passwd")
      self.assertIsNotNone(refusal, "'" + name + "' was accepted over the API")
      self.assertIn("host serving the API", refusal)
      self.assertNotIn("/etc/passwd", self.task.options.values())

  def test_a_specification_is_taken_by_url_and_not_by_file(self):
    refusal = self.task.set_option("openapi", "/etc/passwd")
    self.assertIsNotNone(refusal, "a local specification was accepted over the API")
    self.assertIn("host serving the API", refusal)
    self.assertIsNone(self.task.options["openapi"])
    self.assertIsNone(self.task.set_option("openapi", "https://target.invalid/openapi.json"))
    self.assertEqual("https://target.invalid/openapi.json", self.task.options["openapi"])

class StartingRefusedOptions(_Offline):
  """
  A task read back off disk was given its options by whatever server wrote them, which is no reason
  for this one to run what it would itself have refused.
  """
  def setUp(self):
    super(StartingRefusedOptions, self).setUp()
    self.saved_tasks = api.Store.tasks
    api.Store.tasks = {self.task.taskid: self.task}
    self.task.start = self._started

  def tearDown(self):
    api.Store.tasks = self.saved_tasks
    super(StartingRefusedOptions, self).tearDown()

  def _started(self):
    raise AssertionError("a scan was started")

  def test_a_task_holding_a_refused_option_is_not_started(self):
    self.task.options["url"] = "http://target.invalid/?a=1"
    self.task.options["live_cookies"] = "/etc/passwd"
    code, answer = api.Api().scan_start(taskid=self.task.taskid, body={})
    self.assertFalse(answer["success"])
    self.assertIn("--live-cookies", answer["message"])

  def test_a_task_holding_a_local_specification_is_not_started(self):
    self.task.options["openapi"] = "/etc/passwd"
    code, answer = api.Api().scan_start(taskid=self.task.taskid, body={})
    self.assertFalse(answer["success"])
    self.assertIn("--openapi", answer["message"])

class AcceptedOptions(_Offline):
  """
  What the API does take, and what it does with it.
  """
  def test_an_ordinary_option_is_kept_where_the_run_reads_it(self):
    self.assertIsNone(self.task.set_option("url", "http://target.invalid/x?a=1"))
    self.assertEqual("http://target.invalid/x?a=1", self.task.options["url"])

  def test_an_option_is_taken_by_its_flag_as_well_as_its_name(self):
    self.assertIsNone(self.task.set_option("--level", "3"))
    self.assertEqual(3, self.task.options["level"])

  def test_a_value_the_parser_would_not_take_is_refused_here(self):
    refusal = self.task.set_option("level", "three")
    self.assertIsNotNone(refusal, "a non-numeric level was accepted")
    self.assertIn("The option", refusal)

  def test_a_switch_takes_a_boolean_and_nothing_that_merely_reads_as_one(self):
    for value in ("false", "true", 0, 1, "", [], {}):
      refusal = self.task.set_option("ignore_session", value)
      self.assertIsNotNone(refusal, repr(value) + " was accepted for a switch")
      self.assertIn("is a switch", refusal)
      self.assertIs(False, self.task.options["ignore_session"])
    self.assertIsNone(self.task.set_option("--ignore-session", True))
    self.assertIs(True, self.task.options["ignore_session"])
    self.assertIsNone(self.task.set_option("ignore_session", False))
    self.assertIs(False, self.task.options["ignore_session"])
    # A switch left unset by default is listed as null, and handed back as it was listed.
    self.assertIsNone(self.task.set_option("reg_read", self.task.options["reg_read"]))

class QueryReading(unittest.TestCase):
  """
  What the handler reads off a request, settled without one being made.
  """
  def test_a_value_is_read_as_what_it_is_written_as(self):
    self.assertIs(True, api._typed("true"))
    self.assertIs(False, api._typed("FALSE"))
    self.assertEqual(3, api._typed("3"))
    self.assertEqual("3.1", api._typed("3.1"))
    self.assertEqual("ancst", api._typed("ancst"))

  def test_bounds_are_read_where_given_and_left_alone_where_not(self):
    self.assertEqual((2, 9), api._bounds({"start": ["2"], "end": ["9"]}))
    self.assertEqual((None, None), api._bounds({}))
    self.assertEqual((None, None), api._bounds({"start": ["x"], "end": []}))

class TaskStatus(_Offline):
  """
  What a task says of its run when no process of this server is running it.
  """
  def _report(self, status):
    with open(self.task.report_file, "w") as report:
      json.dump({"status": status}, report)

  def test_a_run_left_saying_it_was_going_reads_as_interrupted(self):
    self.assertEqual("not started", api._status_of(self.task)["status"])
    for status in ("completed", "terminated", "failed", "time-limit"):
      self._report(status)
      self.assertEqual(status, api._status_of(self.task)["status"])
    self._report("running")
    self.assertEqual({"status": "interrupted", "returncode": None}, api._status_of(self.task))

class TaskListing(_Offline):
  """
  The store is shared with every request being answered at the same time.
  """
  def setUp(self):
    super(TaskListing, self).setUp()
    self.saved_store = (api.Store.tasks, api._status_of)
    api.Store.tasks = {"00": self.task, "01": self.task}

  def tearDown(self):
    api.Store.tasks, api._status_of = self.saved_store
    super(TaskListing, self).tearDown()

  def test_a_task_made_while_the_list_is_read_does_not_break_it(self):
    def status_while_a_task_is_made(task):
      api.Store.tasks[str(len(api.Store.tasks)).zfill(2)] = task
      return {"status": "not started", "returncode": None}
    api._status_of = status_while_a_task_is_made
    code, answer = api.Api().admin_list()
    self.assertEqual(200, code)
    self.assertEqual(2, answer["count"])

class TokenCheck(unittest.TestCase):
  """
  Any token that is not the one handed out is answered as wrong, whatever it is written in.
  """
  def setUp(self):
    self.saved = api.Store.token
    api.Store.token = "0123456789abcdef"

  def tearDown(self):
    api.Store.token = self.saved

  def _permitted(self, token):
    return api.Handler._permitted(types.SimpleNamespace(headers={"X-Api-Token": token}))

  def test_a_token_outside_ascii_is_refused_rather_than_raised_on(self):
    self.assertFalse(self._permitted("\xe9"))
    self.assertFalse(self._permitted("\u20ac" * 16))

  def test_the_right_token_is_still_permitted(self):
    self.assertTrue(self._permitted("0123456789abcdef"))
    self.assertFalse(self._permitted("0123456789abcdeF"))
    api.Store.token = "t\xe9"
    self.assertTrue(self._permitted("t\xe9"))

class ABodyThatIsNoSetOfOptionsIsRefused(unittest.TestCase):
  """
  One that could not be read was taken for none at all, and the scan started without the options it held.
  """
  def _body(self, sent, length=None):
    return api.Handler._body(types.SimpleNamespace(headers={"Content-Length": str(length or len(sent))}, rfile=io.BytesIO(sent)))

  def test_what_is_not_an_object(self):
    for sent in (b'{"url": "http://t/"', b"url=http://t/", b"[1]", b'"x"', b"null", b'{"cookie": "\xe9"}'):
      with self.assertRaises(ValueError) as said:
        self._body(sent)
      self.assertEqual("The body is not a JSON object.", str(said.exception), sent)

  def test_one_cut_short_or_too_large(self):
    for length, message in ((99, "The body is shorter than its Content-Length says."), (api.MAX_BODY + 1, "The body is larger than " + str(api.MAX_BODY) + " bytes.")):
      with self.assertRaises(ValueError) as said:
        self._body(b'{"url": "http://t/"}', length)
      self.assertEqual(message, str(said.exception))

  def test_an_object_and_no_body_are_read_as_before(self):
    self.assertEqual({"url": "http://t/"}, self._body(b'{"url": "http://t/"}'))
    self.assertEqual({}, self._body(b"{}"))
    self.assertIsNone(self._body(b""))

"""
A scan of the server's own, stood in for by a process that says so when asked to stop.
"""
_SERVED = """
import os, sys, time, subprocess
from src.utils import api
directory, marker = sys.argv[1], sys.argv[2]
scan = "import signal, sys, time; signal.signal(signal.SIGTERM, lambda *_: (open(sys.argv[1], 'w').close(), sys.exit(0))); open(sys.argv[1] + '.ready', 'w').close(); time.sleep(60)"
task = api.Task("00ff", os.path.join(directory, "00ff"))
os.makedirs(task.directory)
task.process = subprocess.Popen([sys.executable, "-c", scan, marker])
while not os.path.exists(marker + ".ready"):
  time.sleep(0.05)
api.Store.tasks[task.taskid] = task
print("scan " + str(task.process.pid), flush=True)
api.server("127.0.0.1", 18467, token="t", directory=directory)
"""

@unittest.skipIf(os.name == "nt", "SIGTERM is not a signal a process can be asked to stop with here")
class ServerTerminated(unittest.TestCase):
  """
  A server ended by SIGTERM stops its scans on the way out, asking them first, instead of leaving
  them running with nothing left that can stop them.
  """
  @classmethod
  def setUpClass(cls):
    cls.directory = tempfile.mkdtemp(prefix="commix-api-")
    cls.marker = os.path.join(cls.directory, "stopped")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    served = subprocess.Popen([sys.executable, "-c", _SERVED, cls.directory, cls.marker], cwd=root,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    cls.scan = None
    for line in served.stdout:
      line = line.decode("utf-8", "replace")
      if line.startswith("scan "):
        cls.scan = int(line.split()[1])
      if "Serving" in line:
        break
    served.send_signal(signal.SIGTERM)
    try:
      served.wait(15)
    except subprocess.TimeoutExpired:
      served.kill()
      served.wait()
    served.stdout.close()
    time.sleep(0.2)

  @classmethod
  def tearDownClass(cls):
    if cls.scan and cls._alive(cls.scan):
      os.kill(cls.scan, signal.SIGKILL)
    shutil.rmtree(cls.directory, ignore_errors=True)

  @staticmethod
  def _alive(pid):
    try:
      os.kill(pid, 0)
    except OSError:
      return False
    return True

  def test_the_scan_does_not_outlive_the_server(self):
    self.assertIsNotNone(self.scan, "the scan never started")
    self.assertFalse(self._alive(self.scan), "the scan was left running")

  def test_the_scan_is_asked_to_stop_before_it_is_killed(self):
    self.assertTrue(os.path.exists(self.marker), "the scan was never asked to stop")

if __name__ == "__main__":
  unittest.main()
