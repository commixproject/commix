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

Synthetic targets for the defects the Docker testbed cannot reach: a small local server that
answers the way the broken target would, or a fault put in the place the defect lived. Each test
names the defect it pins and fails on the build that still has it.
"""

import os
import re
import sys
import json
import ssl
import select
import socket
import shutil
import tempfile
import threading
import subprocess
import unittest

try:
  from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
except ImportError:  # Python 2
  from BaseHTTPServer import BaseHTTPRequestHandler, HTTPServer as ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
# What the runner was given is not for the option parser the modules below read it with.
sys.argv = ["commix.py"]

from src.utils import settings

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class Server(object):
  """
  A target on 127.0.0.1 that records every request it is sent and answers through 'respond'.

  'respond(handler, number)' writes the answer itself; 'number' is how many requests the target had
  been sent before this one.
  """
  def __init__(self, respond):
    self.requests = []
    self._lock = threading.Lock()
    owner = self

    class Handler(BaseHTTPRequestHandler):
      protocol_version = "HTTP/1.0"

      def log_message(self, *args):
        pass

      def _serve(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with owner._lock:
          number = len(owner.requests)
          owner.requests.append({"method": self.command, "path": self.path, "headers": dict((k.lower(), v) for k, v in self.headers.items()), "body": body})
        respond(self, number)

      do_GET = do_POST = do_HEAD = do_PUT = _serve

    self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.httpd.daemon_threads = True
    self.port = self.httpd.server_address[1]
    self.thread = threading.Thread(target=self.httpd.serve_forever)
    self.thread.daemon = True

  def __enter__(self):
    self.thread.start()
    return self

  def __exit__(self, *exc):
    self.httpd.shutdown()
    self.httpd.server_close()

  def url(self, path="/"):
    return "http://127.0.0.1:" + str(self.port) + path


def reply(handler, body, code=200, content_type="text/html", headers=()):
  data = body if isinstance(body, bytes) else body.encode("utf-8")
  handler.send_response(code)
  handler.send_header("Content-Type", content_type)
  handler.send_header("Content-Length", str(len(data)))
  for name, value in headers:
    handler.send_header(name, value)
  handler.end_headers()
  if handler.command != "HEAD":
    handler.wfile.write(data)


def run_commix(arguments, before="", timeout=180, extra_env=None, output_dir=None, typed=None):
  """
  Commix in a process of its own, as a user runs it. 'before' is Python run first in that process,
  which is where a fault is put in (the entry point is called after it). An 'output_dir' given is the
  caller's to keep, so a second run can resume from the first. 'typed' is what the user types at a prompt.
  """
  kept = output_dir is not None
  output_dir = output_dir or tempfile.mkdtemp(prefix="commix-synthetic-")
  code = "import sys, os\nsys.path.insert(0, os.getcwd())\n" + before + "\nimport src.core.main as _m\nsys.argv = ['commix.py'] + sys.argv[1:]\n_m.entry_point()\n"
  environment = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", **(extra_env or {}))
  try:
    process = subprocess.Popen([sys.executable, "-c", code] + list(arguments) + ["--batch", "--output-dir=" + output_dir],
                               cwd=ROOT, env=environment, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.PIPE)
    try:
      out, _ = process.communicate(input=typed, timeout=timeout) if sys.version_info[0] >= 3 else process.communicate(input=typed)
    except subprocess.TimeoutExpired:
      process.kill()
      out, _ = process.communicate()
      out += b"\n[synthetic test timeout]"
  finally:
    if not kept:
      shutil.rmtree(output_dir, ignore_errors=True)
  return ANSI.sub("", out.decode("utf-8", errors="replace"))


class AFailureInABulkRunIsNamed(unittest.TestCase):
  """
  A target that makes the run raise used to be swallowed by a bare 'except: pass', so a crash read
  as 'nothing found' and the next target started without a word.
  """
  FAULT = (
    "import src.core.main as _main\n"
    "_calls = []\n"
    "_real = _main.main\n"
    "def _faulty(filename, url, method):\n"
    "  _calls.append(url)\n"
    "  if len(_calls) == 1:\n"
    "    raise RuntimeError('synthetic fault')\n"
    "  open(os.environ['SYNTHETIC_MARK'], 'a').write('REACHED ' + url + '\\n')\n"
    "_main.main = _faulty\n"
  )

  def test_the_fault_is_reported_and_the_next_target_is_still_tested(self):
    with Server(lambda h, n: reply(h, "<html>ok</html>")) as server:
      listing = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
      try:
        listing.write(server.url("/one.php?a=1") + "\n" + server.url("/two.php?b=2") + "\n")
        listing.close()
        mark = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        mark.close()
        output = run_commix(["-m", listing.name, "--technique=r"], before=self.FAULT, timeout=120, extra_env={"SYNTHETIC_MARK": mark.name})
        with open(mark.name) as handle:
          reached = handle.read()
      finally:
        os.unlink(listing.name)
        os.unlink(mark.name)
    self.assertIn("synthetic fault", output)
    self.assertIn("RuntimeError", output)
    self.assertIn("REACHED " + server.url("/two.php?b=2"), reached)


class TheLastErrorIsPerThread(unittest.TestCase):
  """
  The error the last request came back with is read to decide whether to send it again. Another
  thread starting its own request used to wipe it in between, and the request was sent again
  although its answer (a 404) was final. Interleaved here by hand, so it does not depend on timing.
  """
  def test_another_threads_request_does_not_make_a_final_answer_repeatable(self):
    from src.core.requests import headers, stability
    from src.core.parse import cmdline as menu
    from src.thirdparty.six.moves import urllib as _urllib

    class Options(object):
      def __getattr__(self, name):
        return None

    saved_options = menu.options
    menu.options = Options()
    try:
      with Server(lambda h, n: reply(h, "gone", code=404)) as server:
        request = _urllib.request.Request(server.url("/a.php"))
        error = _urllib.error.HTTPError(server.url("/a.php"), 404, "Not Found", {}, None)
        stability.set_last_http_error(error)
        other = threading.Thread(target=stability.set_last_http_error, args=(None,))
        other.start()
        other.join()
        try:
          headers.resend(request)
        except _urllib.error.HTTPError:
          pass
        self.assertEqual(0, len(server.requests), "a 404 was sent again")
    finally:
      menu.options = saved_options
      stability.set_last_http_error(None)


class AScriptFromAnotherHostIsNotFetched(unittest.TestCase):
  """
  A page that names a script on another host must not get it fetched with the cookie and
  credentials that were given for this one.
  """
  PAGE = ('<html><script src="%s"></script></html>')

  def test_only_the_same_host_and_port_is_mined(self):
    from src.core.requests import mining
    base = "http://127.0.0.1:8081/app/index.php"
    for foreign in ("http://127.0.0.1:9999/x.js",
                    "http://127.0.0.1:8081.evil.test/x.js",
                    "http://127.0.0.1.evil.test:8081/x.js",
                    "http://127.0.0.1:8081@evil.test/x.js",
                    "//evil.test/x.js"):
      self.assertEqual([], mining.script_sources(base, self.PAGE % foreign), foreign)
    self.assertEqual(["http://127.0.0.1:8081/app/x.js"], mining.script_sources(base, self.PAGE % "x.js"))
    self.assertEqual(["http://127.0.0.1:8081/y.js"], mining.script_sources(base, self.PAGE % "/y.js"))

  def test_a_foreign_server_is_never_sent_the_operators_cookie(self):
    with Server(lambda h, n: reply(h, "var a = '/hidden/api.php?x=1';", content_type="application/javascript")) as foreign:
      page = '<html><body><a href="/b.php?z=1">b</a><script src="/own.js"></script><script src="%s"></script></body></html>' % foreign.url("/x.js")
      def answer(handler, number):
        if handler.path.startswith("/own.js"):
          reply(handler, "var a = '/hidden/api.php?x=1';", content_type="application/javascript")
        else:
          reply(handler, page)
      with Server(answer) as home:
        run_commix(["-u", home.url("/a.php?q=1"), "--crawl=1", "--mine-endpoints", "--cookie=SESSION=secret", "--technique=r"], timeout=120)
    # The script of the target's own was read, so the mining did run - and the other host heard nothing of it.
    self.assertTrue([r for r in home.requests if r["path"].startswith("/own.js")], "the mining never ran")
    self.assertEqual([], [r for r in foreign.requests if "secret" in r["headers"].get("cookie", "")])
    self.assertEqual(0, len(foreign.requests))


class NullConnectionKeepsCompressionForTheOthers(unittest.TestCase):
  """
  '--null-connection' turns compression off for the one request that reads a length. Per request
  and global, two threads overlapping left it off for everyone once the first had finished.
  """
  def test_overlapping_requests_restore_what_was_set(self):
    from src.core.techniques.boolean_based import bb_injector
    saved = settings.PAGE_COMPRESSION
    settings.PAGE_COMPRESSION = True
    inside, release = threading.Event(), threading.Event()
    seen = []

    def first():
      bb_injector._compression_off()
      inside.set()
      release.wait(5)
      bb_injector._compression_restore()

    def second():
      inside.wait(5)
      bb_injector._compression_off()
      seen.append(settings.PAGE_COMPRESSION)
      release.set()
      bb_injector._compression_restore()

    try:
      threads = [threading.Thread(target=first), threading.Thread(target=second)]
      [t.start() for t in threads]
      [t.join(10) for t in threads]
      self.assertEqual([False], seen)
      self.assertTrue(settings.PAGE_COMPRESSION, "compression was left off")
    finally:
      settings.PAGE_COMPRESSION = saved


class TheEvaluatedLanguageIsTheOneThatAnsweredMost(unittest.TestCase):
  """
  Python and Ruby (and JavaScript) share the word 'SyntaxError'. The last language swept used to
  be the one reported, so a Python traceback came back as Ruby.
  """
  # No 'Error: message' line, which would read as the shell's own complaint and not the interpreter's.
  TRACEBACK = ("<html><pre>Traceback (most recent call last)\n  File \"<string>\", line 1\n"
               "  SyntaxError</pre></html>")

  def test_a_python_traceback_is_reported_as_python(self):
    def respond(handler, number):
      # Only what was sent with a payload in it is answered with the traceback; the page as it is carries none of those words.
      reply(handler, "<html>welcome</html>" if handler.path.endswith("code=1") else self.TRACEBACK)
    with Server(respond) as server:
      output = run_commix(["-u", server.url("/e.php?code=1"), "--technique=r", "--skip-waf"], timeout=180)
    self.assertIn("identified evaluated language: 'Python'", output)
    self.assertNotIn("identified evaluated language: 'Ruby'", output)


class AShellshockSweepOutlivesAnErrorPage(unittest.TestCase):
  """
  One 500 from the target used to end the whole header sweep, so a CGI that failed once was
  reported as not vulnerable on every header it never got asked about. The error is raised where
  the sweep sends its header, which is where a target's 500 reaches it.
  """
  FAULT = (
    "import os\n"
    "import src.core.modules.shellshock.shellshock as _s\n"
    "from src.thirdparty.six.moves import urllib as _u\n"
    "_real = _s._send_header_payload\n"
    "_first = []\n"
    "def _faulty(url, header, payload):\n"
    "  open(os.environ['SYNTHETIC_MARK'], 'a').write(header + '\\n')\n"
    "  if not _first:\n"
    "    _first.append(header)\n"
    "  if header == _first[0]:\n"
    "    raise _u.error.HTTPError(url, 500, 'Internal Server Error', {}, None)\n"
    "  return _real(url, header, payload)\n"
    "_s._send_header_payload = _faulty\n"
  )

  def test_the_sweep_goes_on_to_the_next_header(self):
    with Server(lambda h, n: reply(h, "<html>cgi</html>")) as server:
      mark = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
      mark.close()
      try:
        run_commix(["-u", server.url("/cgi-bin/status.cgi"), "--module=shellshock"], before=self.FAULT, timeout=240, extra_env={"SYNTHETIC_MARK": mark.name})
        with open(mark.name) as handle:
          probed = set(line.strip() for line in handle if line.strip())
      finally:
        os.unlink(mark.name)
    self.assertGreater(len(probed), 1, "the sweep stopped at the first header: " + repr(sorted(probed)))


class AMarkerInPlaceOfAJsonValueIsSentAsJson(unittest.TestCase):
  """
  '{"a":*}' reached the target as '{"a":}', and a target that reads only valid JSON ended the run there.
  """
  def _respond(self, handler, number):
    body = self.server.requests[number]["body"]
    try:
      value = json.loads(body.decode("utf-8"))["a"]
    except ValueError:
      return reply(handler, "not JSON", code=400)
    ran = re.search(r"([A-Z]{6})\$\(\((\d+)\+(\d+)\)\)", value)
    return reply(handler, "page " + (ran.group(1) + str(int(ran.group(2)) + int(ran.group(3))) if ran else ""))

  def test_from_a_request_file_and_from_the_command_line(self):
    with Server(self._respond) as self.server, tempfile.TemporaryDirectory() as folder:
      raw = os.path.join(folder, "r.txt")
      with open(raw, "w") as handle:
        handle.write("POST /in HTTP/1.1\nHost: 127.0.0.1:" + str(self.server.port) + "\nContent-Type: application/json\n\n{\"a\":*}")
      for given in (["-r", raw], ["-u", self.server.url("/in"), "--data={\"a\":*}"]):
        del self.server.requests[:]
        with self.subTest(given=given[0]):
          said = run_commix(given + ["--technique=r", "--skip-waf"], timeout=120)
          self.assertNotIn("Unable to establish a connection", said)
          self.assertGreater(len(self.server.requests), 2)
          for sent in self.server.requests:
            json.loads(sent["body"].decode("utf-8"))


class ASlowerSecondTargetIsMeasuredForItself(unittest.TestCase):
  """
  The delay and the response time worked out for the first target stayed in force for the second,
  whose latency is its own: the second was never measured. Two targets in a list, a quick one and
  one that answers late. Each is left as soon as its timing model has been taken, which is the
  point at which what it holds is read.
  """
  WATCH = (
    "import os\n"
    "from src.utils import settings\n"
    "from src.core.controller import checks as _c\n"
    "def _watched(*a, **k):\n"
    "  open(os.environ['SYNTHETIC_MARK'], 'a').write('TARGET %r %r\\n' % (settings.ESTIMATED_TIMESEC, settings.URL_TIME_RESPONSE))\n"
    "  raise settings.NextTargetException()\n"
    "_c.warm_up_response_baseline = _watched\n"
  )

  @unittest.skipUnless(os.environ.get("COMMIX_SLOW_TESTS"), "about 2.5 minutes - set COMMIX_SLOW_TESTS=1")
  def test_each_target_in_a_list_is_measured_for_itself(self):
    import time as _time
    def late(handler, number):
      _time.sleep(1.5)
      reply(handler, "<html>late</html>")
    with Server(lambda h, n: reply(h, "<html>quick</html>")) as quick:
      with Server(late) as slow:
        listing = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        mark = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
        mark.close()
        try:
          listing.write(quick.url("/q.php?a=1") + "\n" + slow.url("/s.php?b=2") + "\n")
          listing.close()
          run_commix(["-m", listing.name, "--technique=t", "--time-sec=3"], before=self.WATCH, timeout=240, extra_env={"SYNTHETIC_MARK": mark.name})
          with open(mark.name) as handle:
            seen = [line.split() for line in handle if line.startswith("TARGET")]
        finally:
          os.unlink(listing.name)
          os.unlink(mark.name)
    self.assertEqual(2, len(seen), seen)
    quick_response, slow_response = float(seen[0][2]), float(seen[1][2])
    self.assertGreater(slow_response, quick_response + 1.0, seen)


class Auth_ATargetThatWantsCredentialsIsSettledBeforeAnyTechnique(unittest.TestCase):
  """
  The dictionary attack was started from the first response-time measurement, so a run that tests
  no time-based technique never asked for credentials and reported the login challenge as not
  injectable - and one that did test it spent the techniques before it on that challenge.
  """
  def _server(self):
    import base64
    wanted = "Basic " + base64.b64encode(b"admin:admin").decode()
    def respond(handler, number):
      if handler.headers.get("Authorization") == wanted:
        reply(handler, "<html>welcome</html>")
      else:
        reply(handler, "Authentication required", code=401, headers=(("WWW-Authenticate", 'Basic realm="Restricted area"'),))
    return Server(respond)

  def test_a_run_without_a_time_based_technique_still_finds_the_credentials(self):
    with self._server() as server:
      output = run_commix(["-u", server.url("/a.php?addr=1"), "--technique=r"], timeout=120)
    self.assertIn("Authentication succeeded using credentials: 'admin:admin'", output)

  def test_the_credentials_come_before_the_first_technique(self):
    with self._server() as server:
      output = run_commix(["-u", server.url("/a.php?addr=1"), "--technique=rb"], timeout=120)
    self.assertIn("Authentication succeeded using credentials", output)
    self.assertLess(output.index("Authentication succeeded"), output.index("Testing the results-based classic command injection technique"))

  def test_credentials_given_are_not_attacked(self):
    with self._server() as server:
      output = run_commix(["-u", server.url("/a.php?addr=1"), "--technique=r", "--auth-type=basic", "--auth-cred=admin:admin"], timeout=120)
    self.assertNotIn("dictionary-based attack", output)


class A7_APageThatEchoesTheQuestionIsNotAnAnswer(unittest.TestCase):
  """
  A page that repeats the value it was given, with quotes and expansions taken out of it, differs between a
  true and a false question by the text of the questions alone. The reflection filter cannot recognise
  what the page made of them, and a boolean finding was announced for a target that runs nothing.
  """
  def _echoing_target(self):
    def respond(handler, number):
      from urllib.parse import urlparse, parse_qs
      value = (parse_qs(urlparse(handler.path).query).get("user") or [""])[0]
      for dropped in ("'", '"', "\\", "${IFS}"):
        value = value.replace(dropped, "")
      reply(handler, "<html><body><b>" + value + "</b></body></html>")
    return Server(respond)

  def test_an_echoing_page_yields_no_boolean_finding(self):
    with self._echoing_target() as server:
      output = run_commix(["-u", server.url("/e.php?user=abc"), "--technique=b", "--os=unix", "--skip-waf"], timeout=180)
    self.assertNotIn("injectable via boolean-based blind command injection", output)


class ASkippedTimeBasedTechniqueRunsNothingElse(unittest.TestCase):
  """
  Answering 'skip' to the lagging question used to run the file-based flow under the time-based
  label, and leave the time-related flag set for every technique after it.
  """
  def test_skip_returns_false_and_clears_the_flag(self):
    from src.core.techniques.time_based import tb_handler
    from src.core.controller import checks
    from src.utils import common
    ran = []
    saved = (checks.response_times_unsteady, common.read_input, tb_handler.tb_injection_handler, settings.TIME_RELATED_ATTACK)
    checks.response_times_unsteady = lambda: True
    common.read_input = lambda *a, **k: "s"
    tb_handler.tb_injection_handler = lambda *a, **k: ran.append(a) or True
    try:
      result = tb_handler.exploitation("http://t/a.php?x=1", 3, "f", "GET", 0, "Blind command injection", "time-based")
      self.assertIs(False, result)
      self.assertEqual([], ran)
      self.assertFalse(settings.TIME_RELATED_ATTACK)
    finally:
      (checks.response_times_unsteady, common.read_input, tb_handler.tb_injection_handler, settings.TIME_RELATED_ATTACK) = saved


class AnUnknownSystemIsAskedAboutEvenWithoutHeuristics(unittest.TestCase):
  """
  '--skip-heuristics' used to go on to the techniques with the system never settled, because the
  question lived in the heuristic it skipped.
  """
  def test_the_question_is_put_and_the_run_goes_on(self):
    with Server(lambda h, n: reply(h, "<html>plain</html>")) as server:
      output = run_commix(["-u", server.url("/a.php?addr=1"), "--skip-heuristics", "--technique=r"], timeout=120)
    self.assertIn("Do you recognize the target's operating system", output)
    self.assertLess(output.index("Do you recognize the target's operating system"), output.index("Testing the results-based classic command injection technique"))


class AnEvalSinkTakesTheTimeModelBeforeItsTimeBasedTechnique(unittest.TestCase):
  """
  Once the heuristic had named the language, the command-injection skip flag was set and the
  warm-up that read it never estimated the response time for the code sink's time-based technique.
  """
  PHP_VERSION = '<html><table><tr><td>PHP Version </td><td class="v">8.1.2</td></tr></table></html>'
  WATCH = (
    "import os\n"
    "from src.core.requests import requests as _r\n"
    "_real = _r.estimate_response_time\n"
    "def _watched(*a, **k):\n"
    "  open(os.environ['SYNTHETIC_MARK'], 'a').write('ESTIMATED\\n')\n"
    "  return _real(*a, **k)\n"
    "_r.estimate_response_time = _watched\n"
  )

  def test_the_response_time_is_estimated_after_the_heuristic_names_the_language(self):
    def respond(handler, number):
      reply(handler, self.PHP_VERSION if "phpinfo" in handler.path else "<html>plain</html>")
    with Server(respond) as server:
      mark = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
      mark.close()
      try:
        output = run_commix(["-u", server.url("/e.php?code=1"), "--eval=php", "--technique=t", "--time-sec=3"], before=self.WATCH, timeout=45, extra_env={"SYNTHETIC_MARK": mark.name})
        with open(mark.name) as handle:
          estimated = handle.read()
      finally:
        os.unlink(mark.name)
    self.assertIn("identified PHP version", output)
    self.assertIn("ESTIMATED", estimated)


class ASkippedSubstitutionHasNoLengthToCompare(unittest.TestCase):
  """
  Without '$(...)' the payload cannot carry a length, so the control it is compared against would be
  the probe itself - and every answer read as a statistical anomaly.
  """
  def test_a_length_is_compared_only_where_one_can_be_carried(self):
    from src.core.controller import checks
    saved = (settings.TARGET_OS, settings.SKIP_SUBST)
    try:
      settings.TARGET_OS = settings.OS.UNIX
      settings.SKIP_SUBST = False
      self.assertTrue(checks.decision_is_length_based())
      settings.SKIP_SUBST = True
      self.assertFalse(checks.decision_is_length_based())
      settings.TARGET_OS = settings.OS.WINDOWS
      self.assertFalse(checks.decision_is_length_based())
    finally:
      settings.TARGET_OS, settings.SKIP_SUBST = saved

  def test_the_decision_payload_carries_no_length_when_substitution_is_skipped(self):
    from src.core.techniques.time_based import tb_payloads
    saved = (settings.TARGET_OS, settings.SKIP_SUBST)
    try:
      settings.TARGET_OS = settings.OS.UNIX
      settings.SKIP_SUBST = True
      payload = tb_payloads.decision(";", "TAG", 5, 5, "GET")
      self.assertEqual(";sleep 5", payload)
    finally:
      settings.TARGET_OS, settings.SKIP_SUBST = saved


class NothingLearnedAboutOneTargetIsCarriedToTheNext(unittest.TestCase):
  """
  The delay worked out for the first target, the model taken, and a stored answer to the lagging
  question were still in force for the second, whose latency is its own.
  """
  def test_the_time_state_goes_back_to_what_it_was_before_the_first_target(self):
    saved = (dict(settings._TARGET_STATE_BASELINE), dict(settings._OPTIONS_BASELINE))
    names = ("ESTIMATED_TIMESEC", "CALIBRATED_TIMESEC", "PAYLOAD_BASELINE_SAMPLED", "UNSTABLE_REQUEST_CHOICE")
    before = dict((name, getattr(settings, name)) for name in names)
    try:
      settings._TARGET_STATE_BASELINE.clear()
      settings._OPTIONS_BASELINE.clear()
      settings.reset_target_state()
      settings.ESTIMATED_TIMESEC = 9
      settings.CALIBRATED_TIMESEC = 9
      settings.PAYLOAD_BASELINE_SAMPLED = True
      settings.UNSTABLE_REQUEST_CHOICE = "s"
      settings.reset_target_state()
      for name in names:
        self.assertEqual(before[name], getattr(settings, name), name)
    finally:
      settings._TARGET_STATE_BASELINE.clear()
      settings._TARGET_STATE_BASELINE.update(saved[0])
      settings._OPTIONS_BASELINE.clear()
      settings._OPTIONS_BASELINE.update(saved[1])
      for name in names:
        setattr(settings, name, before[name])


class Bisect_AMissAndAnEmptyAnswerAreTold(unittest.TestCase):
  """
  '_bisect' used to return None both for a search whose every answer was no and for one that lost
  an answer part-way, so a question the oracle never answered while the length was being halved
  read as an output of zero length, with nothing flagged.
  """
  def _run(self, answer):
    from src.core.techniques.boolean_based import bb_handler
    saved = bb_handler._ask
    bb_handler._ask = lambda channel, payload: answer(payload)
    try:
      return bb_handler._bisect(None, lambda n: n, 0, 64)
    finally:
      bb_handler._ask = saved

  def test_a_search_of_nothing_but_noes_is_none_and_a_miss_is_not(self):
    from src.core.techniques.boolean_based import bb_handler
    self.assertIsNone(self._run(lambda n: False))
    self.assertIs(bb_handler.MISSED, self._run(lambda n: None))
    self.assertFalse(bb_handler.MISSED)

  def test_a_found_value_is_returned(self):
    self.assertEqual(37, self._run(lambda n: n <= 37))
    self.assertEqual(0, self._run(lambda n: n <= 0))

  def _length(self, answers):
    # The questions asked of the oracle, in order: whatever it is told to say for the nth one.
    from src.core.techniques.boolean_based import bb_handler
    saved = (bb_handler._ask, settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout, settings.VERBOSITY_LEVEL, settings.BOOLEAN_JITTER_SEEN)
    asked = []
    def ask(channel, payload):
      asked.append(payload)
      return answers(len(asked), payload)
    class Payloads(object):
      def get_length(self, separator, cmd, candidate, operator=None):
        return candidate
    bb_handler._ask = ask
    settings.INCOMPLETE_OUTPUT = False
    settings.print_data_to_stdout = lambda *a, **k: None
    settings.VERBOSITY_LEVEL = 1
    # An oracle that answers consistently, whatever an earlier test has seen.
    settings.BOOLEAN_JITTER_SEEN = False
    try:
      class Channel(object):
        separator = ";"
      length = bb_handler.output_length(Channel(), "id", payloads=Payloads())
      return length, settings.INCOMPLETE_OUTPUT
    finally:
      bb_handler._ask, settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout, settings.VERBOSITY_LEVEL, settings.BOOLEAN_JITTER_SEEN = saved

  def test_a_question_lost_while_halving_the_length_is_flagged_not_read_as_empty(self):
    # Yes up to a length of 2 (so the span grows to 1, 2 and is halved between 2 and 4), then nothing answers.
    length, incomplete = self._length(lambda n, q: (True if q <= 2 else None) if n <= 3 else None)
    self.assertEqual("", length)
    self.assertTrue(incomplete)

  def test_an_output_that_really_is_empty_is_not_flagged(self):
    length, incomplete = self._length(lambda n, q: q <= 0)
    self.assertEqual(0, length)
    self.assertFalse(incomplete)

  def test_a_byte_whose_answers_were_lost_asks_no_wider_range(self):
    from src.core.techniques.boolean_based import bb_handler
    asked = []
    saved = bb_handler._ask
    bb_handler._ask = lambda channel, payload: asked.append(payload)
    class Payloads(object):
      def get_char(self, separator, cmd, position, candidate, operator=None):
        return (candidate, operator)
    class Channel(object):
      separator = ";"
    try:
      result = bb_handler._confirmed(Channel(), "id", 1, Payloads(), bb_handler.MISSED, 32, 126)
    finally:
      bb_handler._ask = saved
    self.assertIsNone(result)
    self.assertEqual([], asked)


if __name__ == "__main__":
  unittest.main()


class JSON_TheParametersOwnValueStaysInFrontOfThePayload(unittest.TestCase):
  """
  A JSON body had the payload stand in place of the parameter's value, so a sink that echoes the value gave a true-answer page unlike the page the
  value returns, and the boolean sweep refused every boundary until the replace-value pass. The value is put in front of the payload as it is for
  a form, and only the replace-value retry (REPLACE_VALUE) or a resumed session leaves it off.
  """
  NAMES = ("IS_JSON", "TESTABLE_VALUE", "LOAD_SESSION", "REPLACE_VALUE")

  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._options = (menu.options.data, menu.options.prefix)
    menu.options.prefix = None
    settings.LOAD_SESSION = settings.REPLACE_VALUE = False
    settings.TESTABLE_VALUE = "127.0.0.1"

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    self.menu.options.data, self.menu.options.prefix = self._options

  def _sent(self, data, is_json=True, value="127.0.0.1"):
    from src.core.requests import requests
    settings.IS_JSON = is_json
    settings.TESTABLE_VALUE = value
    self.menu.options.data = data.replace("<TAG>", settings.INJECT_TAG)
    with Server(lambda h, n: reply(h, "<html>ok</html>")) as server:
      requests.perform_injection("", "", " ", "PAYLOAD", "", "POST", server.url("/x.php"))
      return server.requests[-1]["body"].decode("utf-8")

  def test_the_value_comes_first_in_a_json_body(self):
    body = self._sent('{"addr":"127.0.0.1<TAG>"}')
    self.assertEqual("127.0.0.1PAYLOAD", json.loads(body)["addr"])

  def test_a_form_body_carries_it_the_same_way(self):
    body = self._sent("addr=127.0.0.1<TAG>", is_json=False)
    self.assertTrue(body.startswith("addr=127.0.0.1PAYLOAD"), body)

  def test_a_numeric_looking_value_is_kept_too(self):
    body = self._sent('{"addr":"127<TAG>"}', value="127")
    self.assertEqual("127PAYLOAD", json.loads(body)["addr"])

  def test_the_other_members_of_the_body_are_untouched(self):
    body = self._sent('{"addr":"127.0.0.1<TAG>","name":"ancst"}')
    self.assertEqual({"addr": "127.0.0.1PAYLOAD", "name": "ancst"}, json.loads(body))

  def test_standing_in_place_of_the_value_still_drops_it(self):
    settings.REPLACE_VALUE = True
    body = self._sent('{"addr":"127.0.0.1<TAG>"}')
    self.assertEqual("PAYLOAD", json.loads(body)["addr"])

  def test_a_resumed_session_is_left_as_it_was(self):
    settings.LOAD_SESSION = True
    body = self._sent('{"addr":"127.0.0.1<TAG>"}')
    self.assertEqual("PAYLOAD", json.loads(body)["addr"])


class JSON_LiveAgainstTheTestbed(unittest.TestCase):
  """
  The two scenarios the change was found on. Opt-in: needs the commix-testbed container, with its address in COMMIX_TESTBED (for example http://localhost:8081).
  """
  BASE = os.environ.get("COMMIX_TESTBED")

  def _run(self, path, data, *extra):
    return run_commix(["-u", self.BASE + path, "--host=www.commix-testbed.com", "--data=" + data, "--flush-session"] + list(extra), timeout=420)

  @unittest.skipUnless(BASE, "needs the commix-testbed container - set COMMIX_TESTBED=http://localhost:8081")
  def test_blind_json_is_confirmed_without_a_retry_pass(self):
    out = self._run("/scenarios/regular/POST/blind_json.php", '{"addr":"127.0.0.1"}', "--technique=b", "--os-cmd=hostname")
    self.assertIn("appears to be injectable via boolean-based blind command injection technique", out)
    for script in ("space2ifs", "space2htab", "dashlesstest", "printf2echo"):
      self.assertNotIn("Loading tamper module '" + script + "'", out)
    self.assertNotIn("????", out)

  @unittest.skipUnless(BASE, "needs the commix-testbed container - set COMMIX_TESTBED=http://localhost:8081")
  def test_eval_json_also_reports_the_boolean_based_technique(self):
    out = self._run("/scenarios/regular/POST/eval_json.php", '{"name":"ancst"}')
    self.assertIn("appears to be injectable via boolean-based blind code injection technique", out)

class RL_ARequestIsPutAgainOnlyWhereThatHelpsAndAlwaysCounted(unittest.TestCase):
  """
  A request the target did not answer was sent again past every handler the run sends through - not
  counted, not paced, its cookies unread - and on a 500 or a cut-off page the payload ran again. A
  timeout ended the run, '--retries' notwithstanding, and '--ignore-timeouts' skipped nothing.
  """
  NAMES = ("TIMEOUT", "MAX_RETRIES", "INIT_TEST", "TIME_RELATED_ATTACK", "TOTAL_OF_REQUESTS", "IGNORED_TIMEOUTS",
           "PARTIAL_PAGE_WARNED", "FOLLOW_REDIRECT", "MULTI_TARGETS", "USER_APPLIED_RETRIES", "VALID_URL", "SCHEME",
           "VERBOSITY_LEVEL", "CONNECTION_ERROR_RETRIES", "KEEP_ALIVE")
  OPTIONS = ("retries", "ignore_timeouts", "batch", "chunked", "proxy", "ignore_proxy", "tor", "cookie", "time_limit")
  KEEP_ALIVE = False

  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self._settings = dict((name, getattr(settings, name, None)) for name in self.NAMES)
    self._options = dict((name, getattr(menu.options, name)) for name in self.OPTIONS)
    for name, value in (("retries", 2), ("ignore_timeouts", False), ("batch", True), ("chunked", False), ("proxy", None),
                        ("ignore_proxy", False), ("tor", False), ("cookie", None), ("time_limit", None)):
      setattr(menu.options, name, value)
    settings.TIMEOUT, settings.MAX_RETRIES, settings.INIT_TEST, settings.TIME_RELATED_ATTACK = 0.3, 3, False, False
    settings.TOTAL_OF_REQUESTS, settings.IGNORED_TIMEOUTS, settings.PARTIAL_PAGE_WARNED = 0, 0, False
    settings.FOLLOW_REDIRECT, settings.MULTI_TARGETS, settings.USER_APPLIED_RETRIES, settings.VALID_URL = True, False, True, True
    settings.SCHEME, settings.VERBOSITY_LEVEL, settings.CONNECTION_ERROR_RETRIES, settings.KEEP_ALIVE = "http", 0, 0, self.KEEP_ALIVE

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(self.menu.options, name, value)

  def _sent(self, respond):
    import io, contextlib
    from src.core.requests import headers, requests, stability
    from src.thirdparty.six.moves import urllib as _urllib
    stability.clear_gave_up_on_timeout()
    with Server(respond) as server, contextlib.redirect_stdout(io.StringIO()) as said:
      request = _urllib.request.Request("http://127.0.0.1:%d/x.php?addr=1" % server.port)
      headers.do_check(request)
      try:
        response = requests.get_request_response(request)
        answer = response if response is None or isinstance(response, bool) else (response.getcode(), response.read())
      except SystemExit:
        answer = "SystemExit"
      hits = len(server.requests)
    return answer, hits, settings.TOTAL_OF_REQUESTS, said.getvalue()

  @staticmethod
  def _slow(handler, number):
    import time
    time.sleep(0.8)
    try:
      reply(handler, "late")
    except Exception:
      pass

  def test_a_500_is_the_target_s_answer_and_is_not_put_again(self):
    answer, hits, counted, _ = self._sent(lambda handler, number: reply(handler, "error", code=500))
    self.assertEqual((1, 1), (hits, counted))

  def test_a_gateway_error_is_put_again_through_the_same_handler(self):
    answer, hits, counted, _ = self._sent(lambda handler, number: reply(handler, "bad gw", code=502) if number == 0 else reply(handler, "fine"))
    self.assertEqual(((200, b"fine"), 2, 2), (answer, hits, counted))

  def test_a_gateway_error_is_put_again_only_as_often_as_retries_says(self):
    answer, hits, counted, _ = self._sent(lambda handler, number: reply(handler, "bad gw", code=502))
    self.assertEqual((3, 3), (hits, counted))

  def test_a_page_cut_short_is_read_as_it_arrived_and_not_asked_for_again(self):
    def respond(handler, number):
      handler.send_response(200)
      handler.send_header("Content-Length", "1000")
      handler.end_headers()
      handler.wfile.write(b"partial page")
    answer, hits, counted, said = self._sent(respond)
    self.assertEqual(((200, b"partial page"), 1, 1), (answer, hits, counted))
    self.assertIn("before the whole page arrived", said)

  def test_a_timeout_during_the_tests_is_retried_and_then_skipped(self):
    from src.core.requests import stability
    answer, hits, counted, said = self._sent(self._slow)
    self.assertEqual((False, 3, 3), (answer, hits, counted))
    self.assertTrue(stability.gave_up_on_timeout())
    self.assertIn("retrying request (1/2)", said)

  def test_a_timeout_skipped_with_ignore_timeouts_is_not_sent_again(self):
    self.menu.options.ignore_timeouts = True
    self.assertEqual((False, 1, 1), self._sent(self._slow)[:3])

  def test_a_timeout_during_a_delay_measurement_is_not_put_again(self):
    settings.TIME_RELATED_ATTACK = True
    self.assertEqual((False, 1, 1), self._sent(self._slow)[:3])

  def test_a_connection_reset_is_put_again_only_as_often_as_retries_says(self):
    settings.TOTAL_OF_REQUESTS = 5
    def respond(handler, number):
      handler.close_connection = True
      handler.connection.close()
    self.assertEqual(("SystemExit", 3, 8), self._sent(respond)[:3])

  def test_a_timeout_on_the_first_connection_still_ends_the_run(self):
    settings.INIT_TEST = True
    self.assertEqual(("SystemExit", 1), self._sent(self._slow)[:2])


class RL_ThroughAPooledConnectionToo(RL_ARequestIsPutAgainOnlyWhereThatHelpsAndAlwaysCounted):
  """
  The same, where the run keeps its connections open: the pool sent a request that timed out or was
  cut off a second time of its own accord, below every count and handler.
  """
  KEEP_ALIVE = True


# The boolean technique's questions written as two plain words, so a target can answer them with no shell behind it.
MARKED_QUESTIONS = (
  "from src.core.controller import checks as _checks\n"
  "class _Questions(object):\n"
  "  @staticmethod\n"
  "  def decision(separator, tag, length, holds=True):\n"
  "    return ('qqyes' if holds else 'qqno') + tag\n"
  "  def __getattr__(self, name):\n"
  "    return lambda *args, **kwargs: ''\n"
  "_checks.boolean_based_payloads = lambda: _Questions()\n"
)


def answering_target(normal_code=200, true_code=200, parameters=("addr",)):
  """
  A target that answers the marked questions on each of 'parameters': 'up' for a true one and for the
  parameter's own value, 'down' for a false one, with the given status codes.
  """
  def respond(handler, number):
    from urllib.parse import urlparse, parse_qs
    query = parse_qs(urlparse(handler.path).query)
    values = [(query.get(name) or [""])[0] for name in parameters]
    if any("qqno" in value for value in values):
      reply(handler, "<html><body><b>down</b></body></html>", code=200)
    elif any("qqyes" in value for value in values):
      reply(handler, "<html><body><b>up</b></body></html>", code=true_code)
    else:
      reply(handler, "<html><body><b>up</b></body></html>", code=normal_code)
  return Server(respond)


class ATargetWhosePageIsAnErrorIsNotTakenForAProtection(unittest.TestCase):
  """
  A true answer served blocked while the false one is served is read as a protection talking. Where
  the parameter's own page already comes back with that status, the true answer is that page - and a
  target whose normal answer is a 403 was refused on every boundary, with nothing recorded to tell.
  """
  ARGUMENTS = ["--technique=b", "--os=unix", "--skip-heuristics", "--skip-waf", "--flush-session", "--ignore-code=403"]

  def test_a_page_served_as_403_is_found_when_its_true_answer_is_too(self):
    with answering_target(normal_code=403, true_code=403) as server:
      output = run_commix(["-u", server.url("/s.php?addr=1")] + self.ARGUMENTS, before=MARKED_QUESTIONS, timeout=120)
    self.assertIn("appears to be injectable", output)
    self.assertNotIn("reads as a protection rather than an injection", output)

  def test_a_true_answer_blocked_on_a_page_served_as_200_is_still_refused(self):
    with answering_target(normal_code=200, true_code=403) as server:
      output = run_commix(["-u", server.url("/s.php?addr=1")] + self.ARGUMENTS, before=MARKED_QUESTIONS, timeout=120)
    self.assertNotIn("appears to be injectable", output)
    self.assertIn("reads as a protection rather than an injection", output)


class TheKeepTestingQuestionFollowsEachFinding(unittest.TestCase):
  """
  Asked once per target: a user who said yes after the first finding was never asked again, and a
  'no' meant for the second one had nowhere to go - every parameter after it was tested as well.
  """
  # Yes after the first finding, no after the second; every question asked is written down.
  ANSWERS = (
    "import src.utils.common as _common\n"
    "_answers = ['Y', 'N']\n"
    "_read = _common.read_input\n"
    "def _answer(message, default=None, check_batch=True):\n"
    "  if 'keep testing' in message:\n"
    "    print('KEEP-TESTING-ASKED')\n"
    "    return _answers.pop(0)\n"
    "  return _read(message, default=default, check_batch=check_batch)\n"
    "_common.read_input = _answer\n"
  )

  def test_a_no_after_the_second_finding_leaves_the_third_parameter_untested(self):
    with answering_target(parameters=("a", "b", "c")) as server:
      output = run_commix(["-u", server.url("/s.php?a=1&b=2&c=3"), "--technique=b", "--os=unix", "--skip-heuristics", "--skip-waf", "--flush-session"],
                          before=MARKED_QUESTIONS + self.ANSWERS, timeout=120)
      tested_c = [entry for entry in server.requests if "qq" in entry["path"].split("c=", 1)[-1]]
    self.assertEqual(2, output.count("KEEP-TESTING-ASKED"))
    self.assertEqual([], tested_c)


class APageThatMovesOnItsOwnIsMeasuredForTheBooleanTechnique(unittest.TestCase):
  """
  The second sample of the target's page, and the regions it marks as moving on their own, were taken
  only under '--skip-static' - so the boolean technique, which reads its answers by comparing pages,
  met a page carrying a fresh token on every answer with nothing learned about it.
  """
  def _token_target(self):
    def respond(handler, number):
      import random
      from urllib.parse import urlparse, parse_qs
      value = (parse_qs(urlparse(handler.path).query).get("addr") or [""])[0]
      token = "".join(random.choice("0123456789abcdef") for _ in range(32))
      state = "down" if "qqno" in value else "up"
      reply(handler, "<html><body><form><input type=\"hidden\" name=\"t\" value=\"" + token + "\"></form><p>The address you gave was checked.</p><b>" + state + "</b></body></html>")
    return Server(respond)

  def _run(self, *extra):
    with self._token_target() as server:
      return run_commix(["-u", server.url("/s.php?addr=1"), "--os=unix", "--skip-heuristics", "--skip-waf", "--flush-session"] + list(extra),
                        before=MARKED_QUESTIONS, timeout=120)

  def test_the_page_is_measured_where_the_boolean_technique_is_selected(self):
    output = self._run("--technique=b")
    self.assertIn("Target URL content is not stable", output)
    self.assertIn("appears to be injectable", output)

  def test_a_named_true_answer_needs_no_measuring(self):
    self.assertNotIn("Target URL content is not stable", self._run("--technique=b", "--string=up"))

  def test_a_run_without_the_boolean_technique_is_not_measured(self):
    self.assertNotIn("Target URL content is not stable", self._run("--technique=t", "--time-sec=1", "--skip-calc"))


class AProbeRefusedWithAnErrorOfItsOwnIsReadAgainstTheOrdinaryAnswer(unittest.TestCase):
  """
  A probe refused with a status that is not a block - a '500' - fell back to the ordinary request and
  said nothing more, whatever the refusal looked like. Where the ordinary request answers and the
  refusal is a page unlike it, that is the protection's page; where it reads like the target's own,
  it is not.
  """
  ORDINARY = "<html><body>" + ("the page this target answers with, " * 40) + "</body></html>"

  def _target(self, refusal):
    def respond(handler, number):
      from urllib.parse import urlparse, parse_qs
      probe = len(parse_qs(urlparse(handler.path).query)) > 1
      reply(handler, refusal if probe else self.ORDINARY, code=500 if probe else 200)
    return Server(respond)

  def _run(self, refusal):
    with self._target(refusal) as server:
      return run_commix(["-u", server.url("/s.php?addr=1"), "--technique=r", "--os=unix", "--skip-heuristics", "--flush-session"], timeout=120)

  def test_a_refusal_unlike_the_page_is_a_protection(self):
    output = self._run("Request rejected.")
    self.assertIn("It seems some kind of WAF/IPS is protecting the target", output)
    self.assertNotIn("Unable to establish a connection", output)
    self.assertIn("Setting GET parameter 'addr' for tests.", output)

  def test_a_refusal_that_reads_like_the_page_is_not(self):
    output = self._run(self.ORDINARY.replace("</body>", "<p>error</p></body>"))
    self.assertNotIn("It seems some kind of WAF/IPS is protecting the target", output)
    self.assertIn("Setting GET parameter 'addr' for tests.", output)


class AnInterruptedHeuristicStageIsTheOnlyOneTheAnswerIsAbout(unittest.TestCase):
  """
  Ctrl-C during the heuristic took both 'continue' and 'skip' to mean the rest of it: the interrupted
  probe was not asked again and the code-injection heuristic, the one place an evaluation sink is
  offered, was never run.
  """
  # The first command-injection probe is interrupted and the prompt answered with the given choice.
  INTERRUPT = (
    "from src.core.controller import controller as _controller\n"
    "from src.utils import common as _common, settings as _settings\n"
    "_command, _code, _read = _controller.command_injection_heuristic_basic, _controller.code_injections_heuristic_basic, _common.read_input\n"
    "_calls = []\n"
    "def _command_stage(*args, **kwargs):\n"
    "  if 'backticks' not in _settings.AUTO_TAMPER:\n"
    "    _calls.append(1)\n"
    "    print('COMMAND-STAGE-RUN')\n"
    "    if len(_calls) == 1:\n"
    "      raise KeyboardInterrupt()\n"
    "  return _command(*args, **kwargs)\n"
    "def _code_stage(*args, **kwargs):\n"
    "  print('CODE-STAGE-RUN')\n"
    "  return _code(*args, **kwargs)\n"
    "def _answer(message, default=None, check_batch=True):\n"
    "  if 'How do you want to proceed' in message:\n"
    "    return os.environ['INTERRUPT_CHOICE']\n"
    "  return _read(message, default, check_batch)\n"
    "_controller.command_injection_heuristic_basic, _controller.code_injections_heuristic_basic, _common.read_input = _command_stage, _code_stage, _answer\n"
  )

  def _run(self, choice):
    with Server(lambda handler, number: reply(handler, "<html><body>static</body></html>")) as server:
      return run_commix(["-u", server.url("/x.php?addr=1"), "--technique=r", "--os=unix", "--skip-waf", "--flush-session"],
                        before=self.INTERRUPT, timeout=120, extra_env={"INTERRUPT_CHOICE": choice})

  def test_continue_asks_the_interrupted_stage_again_and_goes_on(self):
    output = self._run("c")
    self.assertEqual(2, output.count("COMMAND-STAGE-RUN"))
    self.assertEqual(1, output.count("CODE-STAGE-RUN"))
    self.assertIn("might not be injectable", output)

  def test_skip_skips_the_interrupted_stage_alone(self):
    output = self._run("s")
    self.assertEqual(1, output.count("COMMAND-STAGE-RUN"))
    self.assertEqual(1, output.count("CODE-STAGE-RUN"))
    self.assertNotIn("might not be injectable", output)



class RequestThroughTheRunsOwnPath(unittest.TestCase):
  """
  One request sent the way every request of a run is, to a local target, with what it reads put back afterwards.
  """
  NAMES = ("TIMEOUT", "MAX_RETRIES", "INIT_TEST", "TIME_RELATED_ATTACK", "TOTAL_OF_REQUESTS", "FOLLOW_REDIRECT",
           "MULTI_TARGETS", "USER_APPLIED_RETRIES", "VALID_URL", "SCHEME", "VERBOSITY_LEVEL", "CONNECTION_ERROR_RETRIES",
           "KEEP_ALIVE", "ABORT_CODE", "REDIRECT_CODE", "WAF_ENABLED", "HTTP_ERROR_CODES_SUM", "VISIBLE_CONNECTION_ERRORS")
  OPTIONS = ("retries", "retry_on", "ignore_timeouts", "batch", "chunked", "proxy", "ignore_proxy", "tor", "cookie", "time_limit", "skip_waf")

  def setUp(self):
    from src.core.parse import cmdline as menu
    self.menu = menu
    self._settings = dict((name, getattr(settings, name, None)) for name in self.NAMES)
    self._options = dict((name, getattr(menu.options, name)) for name in self.OPTIONS)
    for name, value in (("retries", 2), ("retry_on", None), ("ignore_timeouts", False), ("batch", True), ("chunked", False), ("proxy", None),
                        ("ignore_proxy", False), ("tor", False), ("cookie", None), ("time_limit", None), ("skip_waf", True)):
      setattr(menu.options, name, value)
    settings.TIMEOUT, settings.MAX_RETRIES, settings.INIT_TEST, settings.TIME_RELATED_ATTACK = 0.3, 3, False, False
    settings.TOTAL_OF_REQUESTS, settings.FOLLOW_REDIRECT, settings.MULTI_TARGETS, settings.USER_APPLIED_RETRIES = 5, True, False, True
    settings.VALID_URL, settings.SCHEME, settings.VERBOSITY_LEVEL, settings.CONNECTION_ERROR_RETRIES = True, "http", 0, 0
    settings.KEEP_ALIVE, settings.ABORT_CODE, settings.REDIRECT_CODE, settings.WAF_ENABLED = False, [], "", False
    settings.HTTP_ERROR_CODES_SUM, settings.VISIBLE_CONNECTION_ERRORS = [], 0

  def tearDown(self):
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(self.menu.options, name, value)

  def _sent(self, respond, path="/x.php?addr=1"):
    import io, contextlib
    from src.core.requests import headers, requests, stability
    from src.thirdparty.six.moves import urllib as _urllib
    stability.clear_gave_up_on_timeout()
    with Server(respond) as server, contextlib.redirect_stdout(io.StringIO()) as said:
      request = _urllib.request.Request(server.url(path))
      headers.do_check(request)
      try:
        response = requests.get_request_response(request)
        answer = response if response is None or isinstance(response, bool) else (response.getcode(), response.read())
      except SystemExit:
        answer = "SystemExit"
    return answer, len(server.requests), said.getvalue()

  @staticmethod
  def _redirecting(handler, number):
    if handler.path.startswith("/login"):
      reply(handler, "login page")
    else:
      reply(handler, "moved", code=302, headers=(("Location", "/login"),))


class AnAbortCodeIsReadOnTheRedirectToo(RequestThroughTheRunsOwnPath):
  """
  '--abort-code' was read off the final answer only, so a session that had expired and was sent to the
  login page answered 200 there, and the run went on testing the login page.
  """
  def test_a_redirect_named_by_abort_code_ends_the_run(self):
    settings.ABORT_CODE = [302]
    answer, hits, said = self._sent(self._redirecting)
    self.assertEqual("SystemExit", answer)
    self.assertIn("Aborting due to detected HTTP code '302'", said)

  def test_a_redirect_not_named_leaves_the_answer_alone(self):
    settings.ABORT_CODE = [500]
    answer, hits, said = self._sent(self._redirecting)
    self.assertEqual(((200, b"login page"), 2), (answer, hits))


class ARedirectNotFollowedIsTheAnswer(RequestThroughTheRunsOwnPath):
  """
  A redirect the run was told not to follow ('--ignore-redirects', or the question answered no) was
  dropped as a failure: the connection test ended the run, and output written into its body was never read.
  """
  def test_the_redirect_and_its_body_come_back_as_the_answer(self):
    settings.FOLLOW_REDIRECT = False
    answer, hits, said = self._sent(self._redirecting)
    self.assertEqual(((302, b"moved"), 1), (answer, hits))

  def test_a_followed_redirect_is_still_followed(self):
    answer, hits, said = self._sent(self._redirecting)
    self.assertEqual(((200, b"login page"), 2), (answer, hits))


class TheTrafficIsWrittenDown(RequestThroughTheRunsOwnPath):
  """
  The same request with '-t' and '--har' given, each to a file of its own.
  """
  def setUp(self):
    super(TheTrafficIsWrittenDown, self).setUp()
    from src.utils import har
    self.har = har
    self.directory = tempfile.mkdtemp(prefix="commix-traffic-")
    self._recording = (self.menu.options.traffic_file, self.menu.options.har, list(har.ENTRIES))
    del har.ENTRIES[:]
    self.menu.options.traffic_file = os.path.join(self.directory, "traffic.txt")
    self.menu.options.har = os.path.join(self.directory, "run.har")

  def tearDown(self):
    self.menu.options.traffic_file, self.menu.options.har, entries = self._recording
    del self.har.ENTRIES[:]
    self.har.ENTRIES.extend(entries)
    shutil.rmtree(self.directory, ignore_errors=True)
    super(TheTrafficIsWrittenDown, self).tearDown()

  def _traffic(self):
    with open(self.menu.options.traffic_file, encoding="utf-8") as traffic:
      return traffic.read()

  def _recorded_codes(self):
    return [entry["response"]["status"] for entry in self.har.ENTRIES]


class TheAnswerARunStopsOnIsWrittenDown(TheTrafficIsWrittenDown):
  """
  The answer '--abort-code' stops the run on was the one left out of '-t' and the HAR - a run stopping
  at its first answer wrote no HAR at all.
  """
  def test_an_error_answer(self):
    settings.ABORT_CODE = [403]
    answer, hits, said = self._sent(lambda handler, number: reply(handler, "denied", code=403))
    self.assertEqual(("SystemExit", 1), (answer, hits))
    self.assertIn("Aborting due to detected HTTP code '403'", said)
    self.assertEqual(1, self._traffic().count("HTTP response [#6] (403):"))
    self.assertEqual([403], self._recorded_codes())

  def test_a_success_answer(self):
    settings.ABORT_CODE = [200]
    answer, hits, said = self._sent(lambda handler, number: reply(handler, "page"))
    self.assertEqual(("SystemExit", 1), (answer, hits))
    self.assertEqual(1, self._traffic().count("HTTP response [#6] (200):"))
    self.assertEqual([200], self._recorded_codes())

  def test_an_answer_reached_through_a_redirect_is_written_with_its_own_code(self):
    settings.ABORT_CODE = [302]
    answer, hits, said = self._sent(self._redirecting)
    self.assertEqual("SystemExit", answer)
    self.assertIn("Aborting due to detected HTTP code '302'", said)
    self.assertIn("HTTP response [#7] (200):", self._traffic())
    self.assertNotIn("HTTP response [#6] (302):", self._traffic())

  def test_an_answer_not_named_goes_on_as_before(self):
    settings.ABORT_CODE = [500]
    answer, hits, said = self._sent(lambda handler, number: reply(handler, "page"))
    self.assertEqual(((200, b"page"), 1), (answer, hits))
    self.assertEqual([200], self._recorded_codes())


class ARedirectFollowedIsWrittenDownAsItsOwnAnswer(TheTrafficIsWrittenDown):
  """
  A redirect the run followed was written nowhere: the request it answered was left open in '-t', the
  next one glued after it, and the HAR had no entry for it.
  """
  def test_the_hop_closes_the_request_it_answers(self):
    answer, hits, said = self._sent(self._redirecting)
    written = self._traffic()
    self.assertEqual(((200, b"login page"), 2), (answer, hits))
    self.assertLess(written.index("HTTP redirect [#6] (302):"), written.index("HTTP request [#7]:"))
    self.assertEqual(2, written.count("#" * 77))
    self.assertIn("Location: /login", written)
    self.assertEqual([302, 200], self._recorded_codes())

  def test_the_hop_is_shown_with_the_traffic(self):
    import io, email, contextlib
    from src.core.requests import headers
    from src.thirdparty.six.moves import urllib as _urllib
    self.menu.options.traffic_file, self.menu.options.har = None, None
    verbosity = settings.VERBOSITY_LEVEL
    settings.VERBOSITY_LEVEL = 3
    try:
      with contextlib.redirect_stdout(io.StringIO()) as said:
        headers.record_hop(_urllib.request.Request("http://h.example/a"), io.BytesIO(b"moved"), 301, "Moved", email.message_from_string("Location: /b\n\n"))
    finally:
      settings.VERBOSITY_LEVEL = verbosity
    self.assertIn("HTTP redirect [", said.getvalue())
    self.assertIn("(301):", said.getvalue())

  def test_nothing_is_read_where_nothing_is_kept(self):
    import email
    from src.core.requests import headers
    from src.thirdparty.six.moves import urllib as _urllib
    self.menu.options.traffic_file, self.menu.options.har = None, None
    reads = []
    class Unread(object):
      def read(self, *args):
        reads.append(args)
        return b""
    headers.record_hop(_urllib.request.Request("http://h.example/a"), Unread(), 302, "Found", email.message_from_string("Location: /b\n\n"))
    self.assertEqual([], reads)

  def test_the_body_stays_readable_after_it_is_written(self):
    import io, email
    from src.core.requests import headers
    from src.thirdparty.six.moves import urllib as _urllib
    class Answer(io.BytesIO):
      pass
    answer = Answer(b"moved")
    headers.record_hop(_urllib.request.Request("http://h.example/a"), answer, 302, "Found", email.message_from_string("Location: /b\n\n"))
    self.assertEqual(b"moved", answer.read())


class AnAbortCodeIsReadOnARequestSentOnItsOwn(TheTrafficIsWrittenDown):
  """
  The requests a caller times or reads itself (the timing samples, the login) were never checked against
  '--abort-code', so a run whose session expired there went on.
  """
  def _raw(self, respond):
    import io, contextlib
    from src.core.requests import headers
    from src.thirdparty.six.moves import urllib as _urllib
    with Server(respond) as server, contextlib.redirect_stdout(io.StringIO()) as said:
      try:
        answer = headers.send_raw(_urllib.request.Request(server.url("/x.php?addr=1")), policy=False).getcode()
      except SystemExit:
        answer = "SystemExit"
      except _urllib.error.HTTPError as err:
        answer = err.code
    return answer, len(server.requests), said.getvalue()

  def test_an_error_answer_it_names_ends_the_run_once_written_down(self):
    settings.ABORT_CODE = [403]
    answer, hits, said = self._raw(lambda handler, number: reply(handler, "denied", code=403))
    self.assertEqual(("SystemExit", 1), (answer, hits))
    self.assertIn("Aborting due to detected HTTP code '403'", said)
    self.assertEqual(1, self._traffic().count("HTTP response [#6] (403):"))
    self.assertEqual([403], self._recorded_codes())

  def test_a_success_answer_it_names_ends_the_run_too(self):
    settings.ABORT_CODE = [200]
    answer, hits, said = self._raw(lambda handler, number: reply(handler, "page"))
    self.assertEqual(("SystemExit", 1), (answer, hits))
    self.assertEqual([200], self._recorded_codes())

  def test_an_answer_not_named_is_handed_back(self):
    settings.ABORT_CODE = [500]
    self.assertEqual((403, 1), self._raw(lambda handler, number: reply(handler, "denied", code=403))[:2])
    self.assertEqual((200, 1), self._raw(lambda handler, number: reply(handler, "page"))[:2])


class ARequestIsWrittenDownAsItWasSent(TheTrafficIsWrittenDown):
  """
  '-t' and '-v 2' left out every line of a request seen once already, and every blank one: a multipart
  body lost the boundary of each part after the first, the values that repeated, and the line that
  ends the headers.
  """
  BODY = "--BB\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--BB\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n1\r\n--BB--\r\n"

  def _posted(self, body=None, content_type="multipart/form-data; boundary=BB"):
    import io, contextlib
    from src.core.requests import headers, requests, stability
    from src.thirdparty.six.moves import urllib as _urllib
    stability.clear_gave_up_on_timeout()
    with Server(lambda handler, number: reply(handler, "page")) as server, contextlib.redirect_stdout(io.StringIO()) as said:
      request = _urllib.request.Request(server.url("/x.php"), data=(body or self.BODY).encode("utf-8"))
      request.add_header("Content-Type", content_type)
      headers.do_check(request)
      requests.get_request_response(request).read()
    return server.requests[0]["body"].decode("utf-8"), said.getvalue()

  def test_the_body_is_written_line_for_line_after_the_headers(self):
    received, said = self._posted()
    self.assertEqual(self.BODY, received)
    written = self._traffic().split("HTTP response [#")[0]
    self.assertIn("Connection: close\n\n" + self.BODY.replace("\r\n", "\n"), written)

  def test_blank_lines_a_body_starts_with_are_kept(self):
    body = "\r\n\r\nx=1\r\nx=1"
    received, said = self._posted(body, "text/plain")
    self.assertEqual(body, received)
    self.assertIn("Connection: close\n\n\n\nx=1\nx=1", self._traffic())

  def test_it_is_shown_the_same_way(self):
    settings.VERBOSITY_LEVEL = 2
    received, said = self._posted()
    self.assertEqual(3, said.count("--BB"))
    self.assertEqual(2, said.count("form-data; name="))

  def test_a_request_without_a_body_has_no_blank_line(self):
    answer, hits, said = self._sent(lambda handler, number: reply(handler, "page"))
    written = self._traffic().split("HTTP response [#")[0]
    self.assertNotIn("\n\n", written.rstrip("\n"))
    self.assertIn("Host: 127.0.0.1", written)


class RetryOnReadsAnErrorPageToo(RequestThroughTheRunsOwnPath):
  """
  '--retry-on' was matched only on pages served as a success, so the interstitial it exists for - a
  "try again" page sent with a 403 or a 429 - was never asked for again.
  """
  @staticmethod
  def _once(code):
    return lambda handler, number: reply(handler, "slow down", code=code) if number == 0 else reply(handler, "fine")

  def test_an_error_page_it_names_is_asked_for_again(self):
    self.menu.options.retry_on = "slow down"
    answer, hits, said = self._sent(self._once(403))
    self.assertEqual(((200, b"fine"), 2), (answer, hits))
    self.assertIn("Forced retry of the request", said)

  def test_it_stops_where_the_retries_do(self):
    self.menu.options.retry_on = "slow down"
    answer, hits, said = self._sent(lambda handler, number: reply(handler, "slow down", code=403))
    self.assertEqual(3, hits)

  def test_an_error_page_it_does_not_name_is_not_asked_for_again(self):
    self.menu.options.retry_on = "something else"
    answer, hits, said = self._sent(self._once(403))
    self.assertEqual(1, hits)


class ARateLimitedRequestIsWaitedForAndPutAgain(RequestThroughTheRunsOwnPath):
  """
  A '429', or a '503' naming its own wait, was not asked again: the payload it answered was lost, and
  the request was read as a protection's block - the target was only asking to be paced.
  """
  def setUp(self):
    RequestThroughTheRunsOwnPath.setUp(self)
    self._pace = (settings.ADAPTIVE_DELAY, settings.RATE_LIMIT_DEFAULT_DELAY)
    settings.RATE_LIMIT_DEFAULT_DELAY = 0

  def tearDown(self):
    settings.ADAPTIVE_DELAY, settings.RATE_LIMIT_DEFAULT_DELAY = self._pace
    RequestThroughTheRunsOwnPath.tearDown(self)

  @staticmethod
  def _once(code, wait=None):
    headers = (("Retry-After", wait),) if wait is not None else ()
    return lambda handler, number: reply(handler, "slow down", code=code, headers=headers) if number == 0 else reply(handler, "fine")

  def test_a_429_is_waited_for_and_asked_again(self):
    answer, hits, said = self._sent(self._once(429))
    self.assertEqual(((200, b"fine"), 2), (answer, hits))

  def test_a_503_naming_its_wait_is_waited_for_as_long_as_it_says(self):
    import time
    settings.ADAPTIVE_DELAY = 0
    start = time.time()
    answer, hits, said = self._sent(self._once(503, "1"))
    self.assertEqual(((200, b"fine"), 2), (answer, hits))
    self.assertGreaterEqual(time.time() - start, 1.0)

  def test_it_stops_where_the_retries_do(self):
    answer, hits, said = self._sent(lambda handler, number: reply(handler, "slow down", code=429))
    self.assertEqual(3, hits)

class AConnectionErrorIsNamedTheSameWayEitherWay(RequestThroughTheRunsOwnPath):
  """
  A timeout through a kept-alive connection was named in the wrapper it was raised in - "<urlopen error
  timed out>" - where the same timeout without one read "timed out".
  """
  @staticmethod
  def _slow(handler, number):
    import time
    time.sleep(0.8)
    try:
      reply(handler, "late")
    except Exception:
      pass

  def _said(self, keep_alive):
    settings.KEEP_ALIVE = keep_alive
    return [_ for _ in self._sent(self._slow)[2].splitlines() if "retrying request" in _]

  def test_the_same_timeout_reads_the_same_through_a_pooled_connection(self):
    pooled, plain = self._said(True), self._said(False)
    self.assertTrue(pooled)
    self.assertEqual([ANSI.sub("", _).split("] ", 2)[-1] for _ in plain], [ANSI.sub("", _).split("] ", 2)[-1] for _ in pooled])
    self.assertNotIn("urlopen error", " ".join(pooled))


class OneFailureIsSaidOnce(RequestThroughTheRunsOwnPath):
  """
  A connection dropped on the first request was announced twice - "reconnecting (1/5)" and then
  "retrying request (1/3)" - which reads as two failures for the one that happened.
  """
  def test_a_dropped_first_request_is_said_once_and_sent_again(self):
    settings.TOTAL_OF_REQUESTS = 0
    def respond(handler, number):
      if number == 0:
        handler.close_connection = True
        handler.connection.close()
      else:
        reply(handler, "fine")
    answer, hits, said = self._sent(respond)
    self.assertEqual(((200, b"fine"), 2), (answer, hits))
    self.assertEqual(1, len([_ for _ in said.splitlines() if "reconnecting" in _ or "retrying request" in _]))


class DigestCredentialsAnswerWhateverRealmIsNamed(RequestThroughTheRunsOwnPath):
  """
  The realm was read once, off a request of its own, and only that realm was ever answered: where that
  one request went unanswered, every challenge after it was refused, and the run ended "Not authorized".
  """
  OPTIONS = RequestThroughTheRunsOwnPath.OPTIONS + ("auth_type", "auth_cred", "url")

  @staticmethod
  def _respond(handler, number):
    import hashlib
    # The address the run was given goes unanswered for now; the page under it does not.
    if handler.path == "/":
      handler.close_connection = True
      handler.connection.close()
      return
    fields = dict(re.findall(r'(\w+)="?([^",]+)"?', handler.headers.get("Authorization") or ""))
    md5 = lambda text: hashlib.md5(text.encode()).hexdigest()
    expected = md5(md5("tester:Realm Two:secret") + ":" + fields.get("nonce", "") + ":" + fields.get("nc", "") + ":" + fields.get("cnonce", "") + ":" + fields.get("qop", "") + ":" + md5(handler.command + ":" + fields.get("uri", "")))
    if fields.get("response") == expected:
      reply(handler, "welcome")
    else:
      reply(handler, "who are you", code=401, headers=(("WWW-Authenticate", 'Digest realm="Realm Two", nonce="n1", qop="auth"'),))

  def test_the_challenge_is_answered_though_nothing_was_learned_beforehand(self):
    import io, contextlib
    from src.core.requests import headers
    from src.thirdparty.six.moves import urllib as _urllib
    with Server(self._respond) as server, contextlib.redirect_stdout(io.StringIO()):
      self.menu.options.auth_type, self.menu.options.auth_cred, self.menu.options.url = "digest", "tester:secret", server.url("/")
      try:
        answer = headers.send_raw(_urllib.request.Request(server.url("/a.php"))).read()
      except _urllib.error.HTTPError as err:
        answer = err.code
    self.assertEqual(b"welcome", answer)


class AHostThatDoesNotResolveIsSaidToBeOne(unittest.TestCase):
  """
  The name was resolved only after the first request had been sent, so a host that does not exist was
  first reported as a dropped connection being reconnected.
  """
  def test_it_is_named_before_anything_is_sent(self):
    before = ("import socket\n_real = socket.getaddrinfo\n"
              "def _fake(host, *args, **kwargs):\n"
              "  if str(host).endswith('.test'):\n"
              "    raise socket.gaierror(8, 'nodename nor servname provided, or not known')\n"
              "  return _real(host, *args, **kwargs)\n"
              "socket.getaddrinfo = _fake\n")
    out = run_commix(["-u", "http://nowhere.test/a.php?addr=1", "--technique=c"], before=before, timeout=60)
    self.assertIn("Host 'nowhere.test' does not exist", out)
    self.assertNotIn("reconnecting", out)


class TheFirstRequestGoesTheWayEveryOtherDoes(unittest.TestCase):
  """
  The first request of a run, the one its ordinary page is read from, went out past the path every
  other request takes: a '--preprocess' script never saw it, it was not counted, and the HAR file did not have it.
  """
  def test_the_hook_and_the_har_file_see_every_request_the_target_does(self):
    work = tempfile.mkdtemp(prefix="commix-first-request-")
    try:
      hook, har = os.path.join(work, "hook.py"), os.path.join(work, "traffic.har")
      with open(hook, "w") as script:
        script.write("def preprocess(request):\n  request.add_header('X-Signed', 'yes')\n")
      with Server(lambda handler, number: reply(handler, "<html><body>static page</body></html>")) as server:
        run_commix(["-u", server.url("/a.php?addr=1"), "--technique=c", "--preprocess=" + hook, "--har=" + har], timeout=150)
        sent = list(server.requests)
      with open(har) as stored:
        entries = json.load(stored)["log"]["entries"]
    finally:
      shutil.rmtree(work, ignore_errors=True)
    self.assertTrue(sent)
    self.assertEqual([], [_["path"] for _ in sent if _["headers"].get("x-signed") != "yes"])
    self.assertEqual(len(sent), len(entries))


class AProtectionAlreadyLookedForIsNotLookedForAgain(unittest.TestCase):
  """
  Every run sent the protection check's probe again, and asked again whether to bypass what it found:
  the finding was written where the session would be before the session existed, so nothing was kept.
  """
  @staticmethod
  def _respond(blocking):
    def respond(handler, number):
      from src.thirdparty.six.moves import urllib as _urllib
      if blocking and settings.WAF_CHECK_PAYLOAD in _urllib.parse.unquote(handler.path):
        reply(handler, "<html><body>Request blocked.</body></html>")
      else:
        reply(handler, "<html><body>" + "An ordinary page with enough text to be told apart. " * 20 + "</body></html>")
    return respond

  def _twice(self, blocking):
    from src.thirdparty.six.moves import urllib as _urllib
    work = tempfile.mkdtemp(prefix="commix-resumed-")
    probes, outs = [], []
    try:
      with Server(self._respond(blocking)) as server:
        for extra in (["--flush-session"], []):
          before = len(server.requests)
          outs.append(run_commix(["-u", server.url("/a.php?addr=1"), "--technique=c"] + extra, timeout=150, output_dir=work))
          probes.append(len([_ for _ in server.requests[before:] if settings.WAF_CHECK_PAYLOAD in _urllib.parse.unquote(_["path"])]))
    finally:
      shutil.rmtree(work, ignore_errors=True)
    return probes, outs

  def test_a_protection_found_is_not_probed_for_or_asked_about_again(self):
    probes, outs = self._twice(blocking=True)
    self.assertEqual([1, 0], probes)
    self.assertEqual([1, 0], [_.count("try bypassing it?") for _ in outs])
    self.assertIn("Previous session heuristics detected", outs[1])

  def test_no_protection_found_is_not_probed_for_again(self):
    probes, outs = self._twice(blocking=False)
    self.assertEqual([1, 0], probes)


class AProxyListOutlivesADeadEntry(unittest.TestCase):
  """
  A proxy of '--proxy-file' that could not be reached ended the run, the other proxies of the list notwithstanding.
  """
  def test_the_next_proxy_carries_the_request(self):
    import socket
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    dead = closed.getsockname()[1]
    closed.close()
    before = ("import socket\n_real = socket.getaddrinfo\n"
              "def _fake(host, *args, **kwargs):\n"
              "  if str(host).endswith('.test'):\n"
              "    raise socket.gaierror(8, 'nodename nor servname provided, or not known')\n"
              "  return _real(host, *args, **kwargs)\n"
              "socket.getaddrinfo = _fake\n")
    work = tempfile.mkdtemp(prefix="commix-proxies-")
    try:
      with Server(lambda handler, number: reply(handler, "<html><body>static page</body></html>")) as server:
        proxies = os.path.join(work, "proxies.txt")
        with open(proxies, "w") as listed:
          listed.write("http://127.0.0.1:" + str(dead) + "\nhttp://127.0.0.1:" + str(server.port) + "\n")
        out = run_commix(["-u", "http://target.test/a.php?addr=1", "--technique=c", "--proxy-file=" + proxies], before=before, timeout=150)
        carried = len([_ for _ in server.requests if _["path"].startswith("http://target.test/")])
    finally:
      shutil.rmtree(work, ignore_errors=True)
    self.assertNotIn("Unable to connect", out)
    self.assertIn("Changing the proxy", out)
    self.assertTrue(carried)


def placed_target(timeline=None):
  """
  A target that answers the marked questions on 'addr' wherever it is carried - the address, the body
  or a cookie - and, at '/sid.php', keeps the answer for '/show.php' to give, as a second-order page.
  Each path asked is written to 'timeline' too, shared between targets to tell whose turn it was.
  """
  kept = {"answer": "up"}

  def respond(handler, number):
    from urllib.parse import urlparse, parse_qs, unquote
    entry = handler.server_requests[number]
    path = urlparse(handler.path).path
    if timeline is not None:
      timeline.append((server.port, path))
    values = [(parse_qs(urlparse(handler.path).query).get("addr") or [""])[0],
              (parse_qs(entry["body"].decode("latin-1")).get("addr") or [""])[0],
              unquote(entry["headers"].get("cookie", ""))]
    answer = "down" if any("qqno" in value for value in values) else "up"
    if path == "/show.php":
      reply(handler, "<html><body><b>" + kept["answer"] + "</b></body></html>")
    elif path == "/sid.php":
      kept["answer"] = answer
      reply(handler, "<html><body>saved</body></html>")
    else:
      reply(handler, "<html><body><b>" + answer + "</b></body></html>")

  server = Server(lambda handler, number: (setattr(handler, "server_requests", server.requests), respond(handler, number)))
  return server


def placed_requests(server, place):
  from urllib.parse import urlparse
  if place == "query":
    return [_ for _ in server.requests if "qq" in urlparse(_["path"]).query]
  if place == "body":
    return [_ for _ in server.requests if b"qq" in _["body"]]
  return [_ for _ in server.requests if "qq" in _["headers"].get("cookie", "")]


class TheSameNameInAnotherPlaceIsTestedOnItsOwn(unittest.TestCase):
  """
  A finding was looked up by its name and method alone, so the run's first finding stood in for the
  same name in the address, the body or a cookie: reported again as resumed and never tested.
  """
  ARGUMENTS = ["--technique=b", "--os=unix", "--skip-heuristics", "--skip-waf"]

  def test_the_body_and_the_address_are_each_tested_in_one_run(self):
    with placed_target() as server:
      output = run_commix(["-u", server.url("/s.php?addr=1"), "--data=addr=1", "--answers=keep testing=Y"] + self.ARGUMENTS,
                          before=MARKED_QUESTIONS, timeout=120)
      tested = (len(placed_requests(server, "query")), len(placed_requests(server, "body")))
    self.assertTrue(all(tested), tested)
    self.assertEqual(2, output.count("appears to be injectable"))
    # Each named by its own place, the address's not by the request's verb.
    self.assertIn("Parameter: addr (GET)", output)
    self.assertIn("Parameter: addr (POST)", output)

  def test_the_address_and_a_cookie_are_each_tested_in_one_run(self):
    with placed_target() as server:
      output = run_commix(["-u", server.url("/s.php?addr=1"), "--cookie=addr=1", "--level=2", "--answers=keep testing=Y"] + self.ARGUMENTS,
                          before=MARKED_QUESTIONS, timeout=120)
      tested = (len(placed_requests(server, "query")), len(placed_requests(server, "cookie")))
    self.assertTrue(all(tested), tested)
    self.assertEqual(2, output.count("appears to be injectable"))

  def test_a_finding_in_the_address_is_not_resumed_for_the_body_on_the_next_run(self):
    work = tempfile.mkdtemp(prefix="commix-synthetic-")
    try:
      with placed_target() as server:
        run_commix(["-u", server.url("/s.php?addr=1"), "--data=x=1", "-p", "addr"] + self.ARGUMENTS, before=MARKED_QUESTIONS, timeout=120, output_dir=work)
        del server.requests[:]
        output = run_commix(["-u", server.url("/s.php"), "--data=addr=1"] + self.ARGUMENTS, before=MARKED_QUESTIONS, timeout=120, output_dir=work)
        tested = len(placed_requests(server, "body"))
    finally:
      shutil.rmtree(work, ignore_errors=True)
    self.assertTrue(tested)
    self.assertIn("appears to be injectable", output)


  def test_a_resumed_cookie_finding_is_reported_as_a_cookie(self):
    work = tempfile.mkdtemp(prefix="commix-synthetic-")
    try:
      with placed_target() as server:
        arguments = ["-u", server.url("/s.php"), "--cookie=addr=1", "--level=2"] + self.ARGUMENTS
        run_commix(arguments, before=MARKED_QUESTIONS, timeout=120, output_dir=work)
        output = run_commix(arguments, before=MARKED_QUESTIONS, timeout=120, output_dir=work)
    finally:
      shutil.rmtree(work, ignore_errors=True)
    self.assertIn("Resumed the following injection point(s)", output)
    self.assertIn("Parameter: addr (Cookie)", output)
    self.assertNotIn("(HTTP Header)", output)


class AResumedFindingsOptionsStayWithItsTarget(unittest.TestCase):
  """
  A resumed finding puts back the '--second-url' it was made with. The next target of a bulk run was
  still read from that page - another host's - and was missed.
  """
  ARGUMENTS = ["--technique=b", "--os=unix", "--skip-heuristics", "--skip-waf"]

  def test_the_next_target_is_not_read_from_the_first_ones_second_order_page(self):
    work = tempfile.mkdtemp(prefix="commix-synthetic-")
    listing = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    try:
      timeline = []
      with placed_target(timeline) as first, placed_target(timeline) as second:
        run_commix(["-u", first.url("/sid.php?addr=1"), "--second-url=" + first.url("/show.php")] + self.ARGUMENTS,
                   before=MARKED_QUESTIONS, timeout=120, output_dir=work)
        listing.write(first.url("/sid.php?addr=1") + "\n" + second.url("/s.php?addr=1") + "\n")
        listing.close()
        del timeline[:]
        output = run_commix(["-m", listing.name] + self.ARGUMENTS, before=MARKED_QUESTIONS, timeout=120, output_dir=work)
        # The first target's own replay reads its page; only what is asked once the second one's turn has come counts.
        turn = [_[0] for _ in timeline].index(second.port) if second.port in [_[0] for _ in timeline] else len(timeline)
        read_from_first = len([_ for _ in timeline[turn:] if _ == (first.port, "/show.php")])
        tested_second = len(placed_requests(second, "query"))
    finally:
      os.unlink(listing.name)
      shutil.rmtree(work, ignore_errors=True)
    self.assertIn("put back for this run", output)
    self.assertEqual(0, read_from_first)
    self.assertTrue(tested_second)
    self.assertIn("appears to be injectable", output)


class EachTargetOfARunIsTestedAsTheOnlyOne(unittest.TestCase):
  """
  What the first target of a bulk run led to - code injection alone, no proxy - was held for the ones after it.
  """
  def _run(self, urls, *arguments, **kwargs):
    listing = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    try:
      listing.write("".join(_ + "\n" for _ in urls))
      listing.close()
      return run_commix(["-m", listing.name, "--technique=r"] + list(arguments), timeout=120, **kwargs)
    finally:
      os.unlink(listing.name)

  def test_command_injection_after_a_code_injection(self):
    php = AnEvalSinkTakesTheTimeModelBeforeItsTimeBasedTechnique.PHP_VERSION
    with Server(lambda h, n: reply(h, php if "phpinfo" in h.path else "<html>plain</html>")) as first, Server(lambda h, n: reply(h, "<html>plain</html>")) as second:
      first_said, second_said = self._run([first.url("/e.php?code=1"), second.url("/s.php?addr=1")]).split("URL - GET " + second.url())
    self.assertIn("classic code injection technique", first_said)
    self.assertIn("classic command injection technique", second_said)
    self.assertNotIn("classic code injection technique", second_said)

  def test_the_proxy_of_the_environment_after_a_target_on_this_computer(self):
    with Server(lambda h, n: reply(h, "gone", code=404)) as local, Server(lambda h, n: reply(h, "gone", code=404)) as proxy:
      self._run([local.url("/s.php?addr=1"), "http://other.invalid/s.php?addr=1"], extra_env={"http_proxy": proxy.url(), "HTTP_PROXY": proxy.url(), "no_proxy": "", "NO_PROXY": ""})
    self.assertTrue(local.requests)
    self.assertEqual({"http://other.invalid/s.php"}, set(_["path"].split("?")[0] for _ in proxy.requests))


class AReplayedRequestIsSentAsTheBytesItHolds(unittest.TestCase):
  """
  One byte that is not ASCII in a header of a '--safe-req' or '--second-req' file ended the run.
  """
  def test_in_either_file(self):
    for option in ("--safe-req", "--second-req"):
      with self.subTest(option=option), Server(lambda h, n: reply(h, "<html>plain</html>")) as server:
        stored = tempfile.NamedTemporaryFile("wb", suffix=".txt", delete=False)
        try:
          stored.write(b"GET /stored HTTP/1.1\nHost: 127.0.0.1:" + str(server.port).encode() + b"\nX-Name: caf\xe9 \xc3\xa9\n\n")
          stored.close()
          said = run_commix(["-u", server.url("/s.php?addr=1"), option + "=" + stored.name, "--technique=r", "--skip-waf"] + (["--safe-freq=1"] if option == "--safe-req" else []), timeout=120)
        finally:
          os.unlink(stored.name)
        self.assertIn("do not appear to be injectable", said)
        self.assertEqual({"caf\xe9 \xc3\xa9"}, set(_["headers"].get("x-name") for _ in server.requests if _["path"] == "/stored"))


class AnUnreachableTargetEndsTheRunWithAFailure(unittest.TestCase):
  """
  A target that takes the connection and never answers is reported, and the process exits with the
  failure code rather than 0 - also where '--ignore-timeouts' lets the first connection carry on
  past its error, which is the path that reports it as a connection that could not be established.
  """
  def _run(self, *options):
    import socket
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.2)
    held, stop = [], threading.Event()
    def hold():
      while not stop.is_set():
        try:
          held.append(listener.accept()[0])
        except (socket.timeout, OSError):
          pass
    thread = threading.Thread(target=hold)
    thread.daemon = True
    thread.start()
    work = tempfile.mkdtemp(prefix="commix-synthetic-")
    try:
      done = subprocess.run([sys.executable, "commix.py", "-u", "http://127.0.0.1:" + str(listener.getsockname()[1]) + "/s.php?addr=1",
                             "--batch", "--disable-coloring", "--retries=0", "--timeout=2", "--output-dir=" + work] + list(options),
                            cwd=ROOT, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
    finally:
      stop.set()
      thread.join()
      for connection in held:
        connection.close()
      listener.close()
      shutil.rmtree(work, ignore_errors=True)
    return done.returncode, ANSI.sub("", done.stdout.decode("utf-8", errors="replace"))

  def test_the_run_fails_and_says_so(self):
    code, output = self._run()
    self.assertNotEqual(0, code)
    self.assertEqual(1, output.count("[critical]"))

  def test_the_run_fails_with_ignore_timeouts_as_well(self):
    code, output = self._run("--ignore-timeouts")
    self.assertNotEqual(0, code)
    self.assertEqual(1, output.count("Unable to establish a connection"))
    self.assertEqual(1, output.count("[critical]"))


class AMinedNameIsJoinedWithTheDelimiterTheRunWasGiven(unittest.TestCase):
  """
  A target that reads its query split at ';' answers to a name nothing names; the mined name has to be
  joined to the address with ';' as well (the address carries one, which is what names the delimiter), or
  the target never sees it as a parameter of its own.
  """
  def _target(self, hidden):
    from urllib.parse import urlparse, parse_qs
    def respond(handler, number):
      names = set(parse_qs(urlparse(handler.path).query.replace(";", "&"), keep_blank_values=True))
      reply(handler, "<html><body>" + ("hello " * 5) + ("EXTRA " * 40 if hidden in names else "") + "</body></html>")
    return Server(respond)

  def _run(self, delimiter):
    with self._target("debug") as server:
      output = run_commix(["-u", server.url("/s.php?a=1" + delimiter + "b=2"), "--mine-params", "--param-del=" + delimiter, "--technique=r",
                           "--os=unix", "--skip-heuristics", "--skip-waf", "--flush-session"], timeout=180)
      return output, [_["path"] for _ in server.requests]

  def test_the_mined_name_is_carried_with_the_given_delimiter(self):
    output, paths = self._run(";")
    self.assertIn("The target answers to 'debug'", output)
    self.assertTrue([_ for _ in paths if ";debug=" in _], paths[-6:])
    self.assertFalse([_ for _ in paths if "&debug=" in _])

  def test_the_default_delimiter_is_unchanged(self):
    output, paths = self._run("&")
    self.assertIn("The target answers to 'debug'", output)
    self.assertTrue([_ for _ in paths if "&debug=" in _])


class TLSServer(Server):
  """
  A target on 127.0.0.1 that speaks TLS with the certificate it is given, and records what it is sent as 'Server' does.
  """
  def __init__(self, respond, certificate, key):
    super(TLSServer, self).__init__(respond)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER) if hasattr(ssl, "PROTOCOL_TLS_SERVER") else ssl.SSLContext(ssl.PROTOCOL_SSLv23)
    context.load_cert_chain(certificate, key)
    self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)

  def url(self, path="/"):
    return "https://127.0.0.1:" + str(self.port) + path


class TunnelProxy(object):
  """
  A proxy on 127.0.0.1 that answers CONNECT and nothing else, and keeps the request lines it was asked to tunnel.
  """
  def __init__(self):
    self.connects = []
    self._listener = socket.socket()
    self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    self._listener.bind(("127.0.0.1", 0))
    self._listener.listen(16)
    self.port = self._listener.getsockname()[1]
    self._open = True
    thread = threading.Thread(target=self._accept)
    thread.daemon = True
    thread.start()

  def _accept(self):
    while self._open:
      try:
        client, _ = self._listener.accept()
      except OSError:
        return
      thread = threading.Thread(target=self._tunnel, args=(client,))
      thread.daemon = True
      thread.start()

  def _tunnel(self, client):
    upstream = None
    try:
      head = b""
      while b"\r\n\r\n" not in head:
        chunk = client.recv(4096)
        if not chunk:
          return
        head += chunk
      line = head.split(b"\r\n")[0].decode("latin-1")
      self.connects.append(line)
      host, _, port = line.split(" ")[1].rpartition(":")
      upstream = socket.create_connection((host, int(port)), timeout=10)
      client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
      pair = [client, upstream]
      while True:
        ready, _, _ = select.select(pair, [], [], 30)
        if not ready:
          return
        for side in ready:
          data = side.recv(65536)
          if not data:
            return
          (upstream if side is client else client).sendall(data)
    except (OSError, ValueError):
      pass
    finally:
      client.close()
      if upstream is not None:
        upstream.close()

  def __enter__(self):
    return self

  def __exit__(self, *exc):
    self._open = False
    self._listener.close()

  def url(self):
    return "http://127.0.0.1:" + str(self.port)


@unittest.skipUnless(shutil.which("openssl"), "a self-signed certificate is made with the 'openssl' command")
class TheTunnelAProxyIsAskedForIsNotPartOfTheRequestWrittenDown(unittest.TestCase):
  """
  A target on HTTPS behind a proxy is reached by a CONNECT sent over the same connection the request goes out on, ahead of
  it - which '-t' and '-v 2' wrote into the request block as lines of the request itself.
  """
  @classmethod
  def setUpClass(cls):
    cls.directory = tempfile.mkdtemp(prefix="commix-tunnel-")
    cls.certificate, cls.key = os.path.join(cls.directory, "cert.pem"), os.path.join(cls.directory, "key.pem")
    subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key, "-out", cls.certificate,
                           "-days", "2", "-subj", "/CN=127.0.0.1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

  @classmethod
  def tearDownClass(cls):
    shutil.rmtree(cls.directory, ignore_errors=True)

  def _run(self):
    traffic = os.path.join(self.directory, "traffic.txt")
    if os.path.exists(traffic):
      os.remove(traffic)
    with TLSServer(lambda handler, number: reply(handler, "<html><body>static page</body></html>"), self.certificate, self.key) as server, TunnelProxy() as proxy:
      # Offline, so the check for a newer version is not one more request through the proxy.
      out = run_commix(["-u", server.url("/x.php?addr=1"), "--technique=c", "--skip-waf", "--offline", "--proxy=" + proxy.url(), "-t", traffic, "-v", "2"], timeout=180)
      sent, tunnelled = len(server.requests), list(proxy.connects)
    with open(traffic, encoding="utf-8") as written:
      return out, written.read(), sent, tunnelled

  def test_the_connect_is_not_a_line_of_the_request(self):
    out, written, sent, tunnelled = self._run()
    # Reached through the tunnel: otherwise there is no CONNECT to be shown, and nothing below is tested.
    self.assertTrue(sent)
    self.assertEqual(sent, len(tunnelled))
    self.assertTrue(all(_.startswith("CONNECT 127.0.0.1:") for _ in tunnelled))
    # The request itself is written down, and what the proxy was asked is not.
    self.assertIn("GET /x.php?addr=", written)
    self.assertIn("GET /x.php?addr=", out)
    self.assertEqual([], [_ for _ in written.splitlines() if "CONNECT" in _][:3])
    self.assertEqual([], [_ for _ in out.splitlines() if "CONNECT" in _][:3])
    self.assertEqual(sent, written.count("HTTP request [#"))


@unittest.skipUnless(shutil.which("openssl"), "a self-signed certificate is made with the 'openssl' command")
class ARedirectFromOneSchemeToTheOtherIsFollowed(unittest.TestCase):
  """
  The kind of connection was chosen from the scheme of the first request, so a redirect from HTTP to
  HTTPS handed a plain connection a TLS context (and the reverse) and the run ended without an answer.
  """
  @classmethod
  def setUpClass(cls):
    cls.directory = tempfile.mkdtemp(prefix="commix-scheme-")
    cls.certificate, cls.key = os.path.join(cls.directory, "cert.pem"), os.path.join(cls.directory, "key.pem")
    subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", cls.key, "-out", cls.certificate,
                           "-days", "2", "-subj", "/CN=127.0.0.1"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)

  @classmethod
  def tearDownClass(cls):
    shutil.rmtree(cls.directory, ignore_errors=True)

  def _page(self, handler, number):
    reply(handler, "<html><body>static page</body></html>")

  def _run(self, first_is_tls):
    holder = {}
    def redirect(handler, number):
      reply(handler, "", code=302, headers=[("Location", holder["target"].url("/x.php?addr=1"))])
    if first_is_tls:
      first, second = TLSServer(redirect, self.certificate, self.key), Server(self._page)
    else:
      first, second = Server(redirect), TLSServer(self._page, self.certificate, self.key)
    with first, second:
      holder["target"] = second
      out = run_commix(["-u", first.url("/go?addr=1"), "--technique=c", "--skip-waf", "--offline"], timeout=180)
      return out, len(second.requests)

  def test_from_http_to_https(self):
    out, reached = self._run(False)
    self.assertTrue(reached, out[-400:])
    self.assertNotIn("unexpected keyword argument", out)

  def test_from_https_to_http(self):
    out, reached = self._run(True)
    self.assertTrue(reached, out[-400:])
    self.assertNotIn("Cannot establish SSL connection", out)



# Run first in the commix process: a wait of five seconds or more is said rather than taken, so that
# a run which waits on the delay where it should not is seen, and is not slowed down by it.
DELAY_RECORDER = (
  "import time as _time\n"
  "_sleep = _time.sleep\n"
  "def _said(seconds):\n"
  "  if seconds >= 5:\n"
  "    print('waited on the delay: ' + str(seconds))\n"
  "    seconds = 0\n"
  "  _sleep(seconds)\n"
  "_time.sleep = _said\n")

# '--tor' with the Tor service stood down, so the requests go to the target directly.
TOR_STOOD_DOWN = (
  "import src.core.requests.tor as _tor\n"
  "_tor.set_proxy_settings = lambda *args, **kwargs: None\n"
  "_tor.do_check = lambda *args, **kwargs: None\n")

class TheDelayIsWaitedOnByTheTimeRelatedTechniquesAlone(unittest.TestCase):
  """
  The delay ('--time-sec', or the one '--tor' and '--unstable' raise) is what the time-related
  techniques measure. A results-based answer is in the page once the request returns, and waiting
  on the delay after each payload made every decision cost it - ten seconds apiece under '--tor'.
  """
  def _target(self):
    return Server(lambda handler, number: reply(handler, "<html><body>page</body></html>"))

  def test_a_delay_given_by_hand_is_not_waited_on_after_a_results_based_payload(self):
    with self._target() as server:
      out = run_commix(["-u", server.url("/p.php?addr=1"), "--technique=c", "--os=unix", "--skip-waf", "--time-sec=5"],
                       before=DELAY_RECORDER)
    self.assertIn("does not seem to be injectable", out)
    self.assertNotIn("waited on the delay", out)

  def test_the_delay_tor_raises_is_not_waited_on_after_a_results_based_payload(self):
    with self._target() as server:
      out = run_commix(["-u", server.url("/p.php?addr=1"), "--technique=c", "--os=unix", "--skip-waf", "--tor"],
                       before=DELAY_RECORDER + TOR_STOOD_DOWN)
    self.assertIn("because you provided the switch '--tor'", out)
    self.assertIn("does not seem to be injectable", out)
    self.assertNotIn("waited on the delay", out)

class TheDelayIsNotWaitedOnByAFindingsOwnChecks(unittest.TestCase):
  """
  The same, where something is found: the rounds that verify a results-based finding, and a
  file-based one's write and read, do not wait on the delay either, and read the same output.
  Opt-in: needs the commix-testbed container, with its address in COMMIX_TESTBED.
  """
  BASE = os.environ.get("COMMIX_TESTBED")

  def _run(self, technique):
    return run_commix(["-u", self.BASE + "/scenarios/regular/GET/classic.php?addr=127.0.0.1", "--host=www.commix-testbed.com",
                       "--technique=" + technique, "--time-sec=5", "--flush-session", "--os-cmd=echo DELAYCHECK"],
                      before=DELAY_RECORDER, timeout=420)

  @unittest.skipUnless(BASE, "needs the commix-testbed container - set COMMIX_TESTBED=http://localhost:8081")
  def test_a_results_based_finding_is_verified_without_waiting_on_the_delay(self):
    out = self._run("c")
    self.assertIn("appears to be injectable via results-based classic command injection technique", out)
    self.assertIn("DELAYCHECK", out)
    self.assertNotIn("waited on the delay", out)

  @unittest.skipUnless(BASE, "needs the commix-testbed container - set COMMIX_TESTBED=http://localhost:8081")
  def test_a_command_typed_at_the_shell_is_run_without_waiting_on_the_delay(self):
    out = run_commix(["-u", self.BASE + "/scenarios/regular/GET/classic.php?addr=127.0.0.1", "--host=www.commix-testbed.com",
                      "--technique=c", "--time-sec=5", "--flush-session", "--os-shell"],
                     before=DELAY_RECORDER, timeout=420, typed=b"echo SHELLCHECK\nquit\n")
    self.assertIn("Execution output: 'SHELLCHECK'", out)
    self.assertNotIn("waited on the delay", out)

  @unittest.skipUnless(BASE, "needs the commix-testbed container - set COMMIX_TESTBED=http://localhost:8081")
  def test_a_file_based_finding_is_written_and_read_without_waiting_on_the_delay(self):
    out = self._run("f")
    self.assertIn("appears to be injectable via file-based blind command injection technique", out)
    self.assertIn("DELAYCHECK", out)
    self.assertNotIn("waited on the delay", out)

class ATargetThatStopsAnsweringEndsTheRun(unittest.TestCase):
  """
  A target that answers the first requests and then none at all: each later request is given up on
  after the timeout, and without a limit on how many in a row, the run went on through every payload
  of the technique, one timeout at a time. Fifteen in a row are asked about, and a batch run stops.
  """
  def test_fifteen_unanswered_requests_in_a_row_end_the_run(self):
    stop = threading.Event()
    def respond(handler, number):
      if number >= 4:
        stop.wait(60)
        return
      reply(handler, "<html><body>page</body></html>")
    try:
      with Server(respond) as server:
        out = run_commix(["-u", server.url("/p.php?addr=1"), "--technique=c", "--os=unix", "--skip-waf", "--timeout=3", "--retries=0"],
                         timeout=150)
    finally:
      stop.set()
    self.assertNotIn("[synthetic test timeout]", out)
    self.assertIn("The target has not answered in time for 15 requests in a row.", out)
