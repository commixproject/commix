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

import inspect
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from tests._testutils import stage, tamper_modules
from src.utils import logs
from src.utils import settings
from src.utils import session_handler
from src.core.parse import cmdline as menu
from src.core.requests import requests
from src.core.controller import checks
from src.core.controller import controller
from src.core.controller import handler
from src.core.controller import injector
from src.thirdparty.six.moves import urllib as _urllib

FILE_BASED = settings.INJECTION_TECHNIQUE.FILE_BASED
TEMP_FILE_BASED = settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED
RESULTS_BASED = settings.INJECTION_TECHNIQUE.RESULTS_BASED
TIME_BASED = settings.INJECTION_TECHNIQUE.TIME_BASED
SHELLS = [_ for _ in ("/bin/sh", "/bin/dash", "/bin/bash", "/bin/ksh", "/bin/zsh") if os.path.exists(_)]

"""
The state the cleanup reads and writes, put back after each test, and what is said kept.
"""
class _Files(unittest.TestCase):
  NAMES = ("TARGET_OS", "WEB_ROOT", "DEFINED_WEBROOT", "CUSTOM_FILENAME", "GENERATED_FILENAME", "UNCONFIRMED_FILE_REMOVER", "VERBOSITY_LEVEL",
           "TIME_RELATED_ATTACK", "CHECKING_PARAMETER", "LOAD_SESSION", "PRINT_WITH_ECHO", "TECHNIQUE_NAMED_IN_TRACE", "USER_APPLIED_CMD",
           "PARAMETER_PLACE_STATE", "ACTIVE_PLACE_STATE", "TFB_DECIMAL", "WHITESPACES", "EXPLOITATION_PHASE", "CMD_SUB_PREFIX",
           "CMD_SUB_SUFFIX", "CONFIRMED_BOUNDARY", "RAW_PAYLOAD", "PAYLOAD_EDGES", "DETECTION_PHASE", "USER_APPLIED_WEB_ROOT",
           "CUSTOM_WEB_ROOT", "WEB_ROOT_CANDIDATES", "WEB_ROOT_SETTLED_ONCE", "DEFAULT_WEB_ROOT")

  def setUp(self):
    self._state = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._options, self._said_once = dict(vars(menu.options)), set(settings._PRINTED_ONCE_MESSAGES)
    self._held = (dict(settings.UNCONFIRMED_FILES), dict(settings.PENDING_FILE_CLEANUPS), settings.LEFTOVER_FILES[:],
                  settings.EMPTY_ADDRESSES_ASKED[:], dict(settings.TAMPER_SCRIPTS))
    for kept in (settings.UNCONFIRMED_FILES, settings.PENDING_FILE_CLEANUPS):
      kept.clear()
    del settings.LEFTOVER_FILES[:], settings.EMPTY_ADDRESSES_ASKED[:]
    settings.TARGET_OS, settings.VERBOSITY_LEVEL, settings.UNCONFIRMED_FILE_REMOVER = settings.OS.UNIX, 0, None
    settings.WEB_ROOT, settings.GENERATED_FILENAME = "/srv/a/", "ABCDEF.txt"
    settings.PRINT_WITH_ECHO = settings.TFB_DECIMAL = False
    settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
    menu.options.eval_sink = None
    self.said = []
    self._patch(settings, "print_data_to_stdout", lambda *a, **k: self.said.append(settings.strip_ansi_codes(str(a[0]))))

  def _patch(self, owner, name, value):
    patch = mock.patch.object(owner, name, value)
    patch.start()
    self.addCleanup(patch.stop)

  def tearDown(self):
    for name, value in self._state.items():
      setattr(settings, name, value)
    vars(menu.options).clear()
    vars(menu.options).update(self._options)
    settings._PRINTED_ONCE_MESSAGES.clear()
    settings._PRINTED_ONCE_MESSAGES.update(self._said_once)
    unconfirmed, pending, left, asked, tampers = self._held
    settings.UNCONFIRMED_FILES.clear()
    settings.UNCONFIRMED_FILES.update(unconfirmed)
    settings.PENDING_FILE_CLEANUPS.clear()
    settings.PENDING_FILE_CLEANUPS.update(pending)
    settings.LEFTOVER_FILES[:], settings.EMPTY_ADDRESSES_ASKED[:] = left, asked
    settings.TAMPER_SCRIPTS.update(tampers)

  def _heard(self, text):
    return [_ for _ in self.said if text in _]


class ThePayloadSentIsTheSameAtEveryVerbosity(_Files):
  """
  The line that shows a command cuts it at a '#', and so did the payload that was sent: with '-v' a
  command holding one never reached the file, and the marker already there was read as its output.
  """
  def _sent(self, command, technique, level, sink=None):
    settings.VERBOSITY_LEVEL, menu.options.eval_sink, menu.options.os_cmd = level, sink, None
    payloads = []
    def perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
      payloads.append(payload)
      return None, vuln_parameter, payload, prefix, suffix
    with mock.patch.object(requests, "perform_injection", perform_injection), mock.patch.object(session_handler, "mark_file_written", lambda *a: None):
      injector.results_based_injection(";", "TAG", command, "", "", " ", "GET", "http://t/a", "addr", "ABCDEF.txt", None, "", technique)
    return payloads

  def test_a_command_holding_a_comment_sign(self):
    from src.core.eval.grammars import php
    grammar, settings.EVAL_GRAMMAR = settings.EVAL_GRAMMAR, php
    try:
      for technique in (FILE_BASED, TEMP_FILE_BASED):
        for command in ("echo one#two", "grep -c '#' /etc/hosts", "rm /tmp/x.txt #", "id"):
          for sink in (None, "php"):
            quiet = self._sent(command, technique, 0, sink)
            self.assertEqual(1, len(quiet))
            self.assertIn(command.split("#")[-1].strip(" '"), quiet[0])
            for level in (1, 2, 3):
              self.assertEqual(quiet, self._sent(command, technique, level, sink), (technique, command, sink, level))
    finally:
      settings.EVAL_GRAMMAR = grammar

  def test_the_command_shown_is_still_cut(self):
    self._sent("rm /tmp/x.txt #", FILE_BASED, 1)
    self.assertTrue(self._heard("Executing the 'rm /tmp/x.txt' command"))


class ARetryKeepsTheWebRootTheUserGave(_Files):
  """
  A pass made again with a script applied works the document root out again, and dropped the one given
  with '--web-root' along with the ones it had found by itself.
  """
  def _reset(self):
    source = inspect.getsource(controller)
    start = source.index("      def _reset_web_root_detection():")
    scope = {"settings": settings, "menu": menu}
    exec(textwrap.dedent(source[start:source.index('      """', start)]), scope)
    scope["_reset_web_root_detection"]()

  def test_one_given_is_kept(self):
    settings.USER_APPLIED_WEB_ROOT, settings.DEFAULT_WEB_ROOT = True, ""
    settings.WEB_ROOT = menu.options.web_root = "/srv/www/"
    self._reset()
    self.assertEqual(("/srv/www/", "/srv/www/"), (settings.WEB_ROOT, menu.options.web_root))

  def test_one_worked_out_is_looked_for_again(self):
    settings.USER_APPLIED_WEB_ROOT, settings.DEFAULT_WEB_ROOT = False, ""
    settings.WEB_ROOT = menu.options.web_root = "/srv/www/"
    settings.CUSTOM_WEB_ROOT, settings.WEB_ROOT_CANDIDATES, settings.WEB_ROOT_SETTLED_ONCE = True, ["/x/"], True
    self._reset()
    self.assertEqual(("", False, False, [], False), (settings.WEB_ROOT, menu.options.web_root, settings.CUSTOM_WEB_ROOT, settings.WEB_ROOT_CANDIDATES, settings.WEB_ROOT_SETTLED_ONCE))


class _Page(object):
  def __init__(self, body):
    self.body = body

  def read(self, *args):
    return self.body


class ADeletedFileIsToldFromAPageAnsweringEveryAddress(_Files):
  """
  A target answering every address with a page answered for the deleted file too, which was then said to
  be still served, and named for removal by hand.
  """
  def setUp(self):
    _Files.setUp(self)
    self.asked = []
    settings.CUSTOM_FILENAME, settings.DEFINED_WEBROOT = "ABCDEF.txt", "http://t/x/ABCDEF.txt"

  def _served(self, answer):
    def respond(request):
      address = request.get_full_url()
      self.asked.append(address)
      page = answer(address)
      if isinstance(page, Exception):
        raise page
      return True if page is None else _Page(page)
    with mock.patch.object(requests, "get_request_response", respond):
      return checks.output_file_still_served()

  def test_every_address_answers_the_same(self):
    self.assertFalse(self._served(lambda address: b"<p>hello</p>"))
    self.assertEqual(2, len(self.asked))
    self.assertNotIn("ABCDEF", self.asked[1])

  def test_a_page_that_repeats_the_address(self):
    self.assertFalse(self._served(lambda address: b"nothing at " + address.encode()))

  def test_the_file_is_there_and_every_other_address_answers(self):
    self.assertTrue(self._served(lambda address: b"hi\n" if "ABCDEF" in address else b"<p>hello</p>"))

  def test_the_file_is_there_on_a_target_that_says_not_found(self):
    self.assertTrue(self._served(lambda address: b"hi\n" if "ABCDEF" in address else None))

  def test_the_file_is_gone_and_only_its_address_is_asked_for(self):
    self.assertFalse(self._served(lambda address: None))
    self.assertEqual(1, len(self.asked))

  def test_the_second_request_failing_settles_nothing(self):
    self.assertTrue(self._served(lambda address: b"hi\n" if "ABCDEF" in address else IOError("reset")))

  def test_an_empty_answer_settles_nothing(self):
    self.assertTrue(self._served(lambda address: b""))

  def test_an_address_that_does_not_carry_the_name(self):
    settings.DEFINED_WEBROOT = "http://t/show"
    self.assertTrue(self._served(lambda address: b"hi\n"))
    self.assertEqual(1, len(self.asked))

  def test_the_name_in_a_query(self):
    settings.CUSTOM_FILENAME, settings.DEFINED_WEBROOT = "/tmp/ABCDEF.txt", "http://t/show.php?f=ABCDEF.txt"
    self.assertFalse(self._served(lambda address: b"<p>hello</p>"))


class APayloadPrintedIntoTheFileIsNotACommandThatRan(_Files):
  """
  Behind a filter that lets a redirection through and nothing that ends a command, the page's own command
  prints the payload into the file, and the marker found in it was taken for the payload's own work.
  """
  def test_what_is_and_is_not_one(self):
    for page in ("PING 127.0.0.1printf QZWVXK\n", "127.0.0.1echo QZWVXK", "x printf\tQZWVXK", "printf 'QZWVXK'", "<pre>PING printf QZWVXK</pre>",
                 "PING 127.0.0.1printf{IFS}QZWVXK{IFS}", "x p@rintf IFS9 QZWVXK", "x \\p\\rintf\x0bQZWVXK", "127.0.0.1printf 127.0.0.1QZWVXK", "x pRiNtF QZWVXK"):
      self.assertTrue(checks.payload_only_printed(page, "QZWVXK"), page)
    for page in ("QZWVXK", "QZWVXKABCDEF\n", "<pre>QZWVXK</pre>", "", None, "printf ABCDEF", "an echo of what was printed: QZWVXK"):
      self.assertFalse(checks.payload_only_printed(page, "QZWVXK"), page)

  @unittest.skipUnless(SHELLS, "needs a POSIX shell")
  def test_every_tamper_script_both_ways(self):
    from src.core.techniques.file_based import fb_payloads
    scripts = dict((name, module) for name, module in tamper_modules().items() if hasattr(module, "tamper") and name != "xforwardedfor")
    folder = tempfile.mkdtemp(prefix="commix-printed-")
    written = {True: set(), False: set()}
    try:
      settings.WEB_ROOT = folder + "/"
      for name in [None] + sorted(scripts):
        for echo in (False, True):
          for printed in (True, False):
            stage("")
            settings.PRINT_WITH_ECHO, settings.TIME_RELATED_ATTACK, settings.EXPLOITATION_PHASE = echo, False, False
            value = "127.0.0.1" if printed else ""
            payload = settings.RAW_PAYLOAD = value + fb_payloads.decision("", "QZWVXK", "ABCDEF.txt")
            settings.PAYLOAD_EDGES = (value, "")
            if name:
              try:
                payload = scripts[name].tamper(payload)
              except Exception:
                continue
            # What a page that takes the characters out of its parameter makes of it, along with what it is given.
            shapes = [payload.replace(" ", gap) for gap in (" ", "${IFS}")]
            shapes += [re.sub(r"[;&|`$\n\r]", "", shape) for shape in shapes] if printed else []
            for shell, payload in [(shell, shape) for shell in SHELLS[:2] for shape in shapes]:
              held = os.path.join(folder, "ABCDEF.txt")
              if os.path.exists(held):
                os.unlink(held)
              subprocess.call([shell, "-c", ("echo PING " if printed else "") + payload], cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
              if not os.path.exists(held):
                continue
              with open(held, "rb") as page:
                page = page.read().decode("latin-1")
              if "QZWVXK" in page:
                written[printed].add(name)
                self.assertEqual(printed, checks.payload_only_printed(page, "QZWVXK"), (name, shell, page))
    finally:
      shutil.rmtree(folder)
    self.assertGreater(min(len(written[True]), len(written[False])), 20)


class WhatIsKnownOfAFileSentSomewhere(_Files):
  def _ask(self, answers):
    asked = []
    def page_at(address):
      asked.append(address)
      return answers
    with mock.patch.object(checks, "page_at", page_at):
      checks.unconfirmed_file_seen("ABCDEF.txt", "http://t/ABCDEF.txt")
    return asked

  def test_only_a_name_made_up_here_is_remembered(self):
    checks.remember_unconfirmed_file("README.txt")
    self.assertEqual({}, settings.UNCONFIRMED_FILES)
    checks.remember_unconfirmed_file("ABCDEF.txt")
    self.assertEqual({"/srv/a/ABCDEF.txt": settings.FILE_SENT}, settings.UNCONFIRMED_FILES)

  def test_a_path_a_shell_would_read_as_another_is_not(self):
    for root in ("/srv/my site/", "/srv/a;b/", "/srv/$HOME/", "/srv/a*/", "/srv/a'b/", "/srv/a\\b/", "/srv/a\n/"):
      settings.WEB_ROOT = root
      checks.remember_unconfirmed_file("ABCDEF.txt")
      checks.unconfirmed_file_seen("ABCDEF.txt", "http://t/ABCDEF.txt")
      self.assertEqual({}, settings.UNCONFIRMED_FILES, root)
    for system, root in ((settings.OS.UNIX, "/var/www/my-site_1.2/"), (settings.OS.UNIX, ""), (settings.OS.WINDOWS, "C:\\my www\\")):
      settings.TARGET_OS, settings.WEB_ROOT = system, root
      settings.UNCONFIRMED_FILES.clear()
      checks.remember_unconfirmed_file("ABCDEF.txt")
      self.assertEqual([root + "ABCDEF.txt"], list(settings.UNCONFIRMED_FILES))

  def test_the_name_made_up_is_kept_only_where_it_is_used(self):
    from src.utils import common
    for answer, kept in (("Y", True), ("N", False)):
      settings.CUSTOM_FILENAME = settings.GENERATED_FILENAME = ""
      answers = [answer, "README.txt"]
      with mock.patch.object(common, "read_input", lambda *a, **k: answers.pop(0)):
        name = injector.select_output_filename(FILE_BASED, "/tmp/", "GHIJKL")
      self.assertEqual(kept, name == settings.GENERATED_FILENAME)

  def test_a_file_is_seen_where_it_was_first_seen(self):
    checks.remember_unconfirmed_file("ABCDEF.txt")
    checks.unconfirmed_file_seen("ABCDEF.txt")
    settings.WEB_ROOT = "/srv/b/"
    checks.remember_unconfirmed_file("ABCDEF.txt")
    checks.unconfirmed_file_seen("ABCDEF.txt")
    self.assertEqual({"/srv/a/ABCDEF.txt": settings.FILE_SEEN, "/srv/b/ABCDEF.txt": settings.FILE_SENT}, settings.UNCONFIRMED_FILES)

  def test_an_empty_file(self):
    for answer, seen in ((None, True), (b"<p>hello</p>", True), (b"", False)):
      settings.UNCONFIRMED_FILES.clear()
      del settings.EMPTY_ADDRESSES_ASKED[:]
      checks.remember_unconfirmed_file("ABCDEF.txt")
      asked = self._ask(answer) + self._ask(answer)
      self.assertEqual(1, len(asked))
      self.assertNotIn("ABCDEF", asked[0])
      self.assertEqual(settings.FILE_SEEN if seen else settings.FILE_SENT, settings.UNCONFIRMED_FILES["/srv/a/ABCDEF.txt"], answer)

  def test_an_empty_file_whose_name_the_user_gave_is_not_claimed(self):
    settings.GENERATED_FILENAME = ""
    checks.remember_unconfirmed_file("ABCDEF.txt")
    self.assertEqual([], self._ask(None))
    self.assertEqual({}, settings.UNCONFIRMED_FILES)

  def test_a_parameter_that_only_writes_files_is_said_once(self):
    settings.CHECKING_PARAMETER = "GET parameter 'host'"
    checks.remember_unconfirmed_file("ABCDEF.txt")
    checks.name_seen_files()
    self.assertEqual([], self.said)
    checks.unconfirmed_file_seen("ABCDEF.txt")
    checks.name_seen_files()
    checks.name_seen_files()
    logs.name_files_left_behind()
    self.assertEqual(1, len(self.said))
    self.assertIn("GET parameter 'host' writes files on the target, although no command runs through it. The file '/srv/a/ABCDEF.txt' was left there.", self.said[0])


class WhatIsLeftIsNamed(_Files):
  def test_with_no_finding_nothing_is_claimed_but_a_file_that_was_seen(self):
    settings.UNCONFIRMED_FILES.update({"/srv/a/ABCDEF.txt": settings.FILE_SENT, "/srv/b/ABCDEF.txt": settings.FILE_SEEN})
    checks.finish_target()
    self.assertEqual(1, len(self._heard("ABCDEF.txt")))
    self.assertTrue(self._heard("[warning] Files left behind on the target: '/srv/b/ABCDEF.txt'."))
    self.assertEqual({}, settings.UNCONFIRMED_FILES)

  def test_what_a_finding_could_not_remove_may_be_there(self):
    settings.UNCONFIRMED_FILES["/srv/a/ABCDEF.txt"] = settings.FILE_SENT
    settings.UNCONFIRMED_FILE_REMOVER = lambda: None
    checks.finish_target()
    self.assertTrue(self._heard("may still be on the target, as their deletion could not be confirmed: '/srv/a/ABCDEF.txt'."))

  def test_a_long_list_is_cut(self):
    settings.UNCONFIRMED_FILES.update(("/srv/" + str(_) + "/ABCDEF.txt", settings.FILE_SENT) for _ in range(25))
    settings.UNCONFIRMED_FILE_REMOVER = lambda: None
    logs.name_files_left_behind()
    self.assertTrue(self._heard("'/srv/19/ABCDEF.txt' and 5 more."))
    self.assertFalse(self._heard("/srv/20/"))

  def test_one_wording_at_every_end(self):
    for end in (checks.finish_target, checks.run_pending_cleanups, logs.name_files_left_behind):
      settings.LEFTOVER_FILES[:] = ["/srv/a/ABCDEF.txt"]
      del self.said[:]
      end()
      self.assertEqual(1, len(self._heard("[warning] Files left behind on the target: '/srv/a/ABCDEF.txt'.")))

  def test_an_interrupted_run_removes_them_and_one_out_of_time_names_them(self):
    removed = []
    def remover():
      removed.extend(settings.UNCONFIRMED_FILES)
      checks.forget_unconfirmed_files(list(settings.UNCONFIRMED_FILES))
    for end, expected in ((checks.run_pending_cleanups, 1), (logs.name_files_left_behind, 0)):
      del removed[:], self.said[:]
      settings.UNCONFIRMED_FILES["/srv/a/ABCDEF.txt"] = settings.FILE_SENT
      settings.UNCONFIRMED_FILE_REMOVER = remover
      end()
      self.assertEqual((expected, 1 - expected), (len(removed), len(self._heard("may still be on the target"))))

  def test_a_second_interruption_still_names_them(self):
    def remover():
      raise KeyboardInterrupt()
    settings.UNCONFIRMED_FILES["/srv/a/ABCDEF.txt"], settings.UNCONFIRMED_FILE_REMOVER = settings.FILE_SENT, remover
    checks.run_pending_cleanups()
    self.assertTrue(self._heard("/srv/a/ABCDEF.txt"))

  def test_windows_is_sent_nothing(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    settings.UNCONFIRMED_FILES["C:\\www\\ABCDEF.txt"], settings.UNCONFIRMED_FILE_REMOVER = settings.FILE_SENT, lambda: self.fail("sent")
    checks.finish_target()
    self.assertTrue(self._heard("may still be on the target"))

  def test_nothing_of_one_target_is_kept_for_the_next(self):
    for name in ("UNCONFIRMED_FILES", "UNCONFIRMED_FILE_REMOVER", "EMPTY_ADDRESSES_ASKED"):
      self.assertNotIn(name, settings.RUN_WIDE_STATE)


@unittest.skipUnless(SHELLS, "needs a POSIX shell")
class AFindingRemovesTheFilesSentElsewhere(_Files):
  """
  A real shell behind the page: a file written to a directory that is not the one served stayed there with
  nothing said about it.
  """
  def setUp(self):
    _Files.setUp(self)
    self.lab = tempfile.mkdtemp(prefix="commix-left-")
    self.addCleanup(shutil.rmtree, self.lab)
    self.paths = []
    for name in ("one", "two"):
      os.mkdir(os.path.join(self.lab, name))
      self.paths.append(os.path.join(self.lab, name, "ABCDEF.txt"))
    self.own = os.path.join(self.lab, "GHIJKL.txt")
    self.other = os.path.join(self.lab, "one", "kept.txt")
    self.sent, self.blocked, self.shell = [], None, SHELLS[0]
    self._patch(requests, "perform_injection", self._perform)
    self._patch(checks, "time_related_timesec", lambda: 1)
    self._patch(checks, "time_related_shell", lambda exec_time, timesec: exec_time >= timesec)
    self._patch(checks, "output_file_still_served", lambda: False)
    for name, value in (("check_file_deleted", False), ("mark_file_deleted", None), ("mark_file_written", None)):
      self._patch(session_handler, name, lambda *a, value=value, **k: value)
    self._fill()

  def _fill(self):
    for path in self.paths + [self.own, self.other]:
      with open(path, "w") as held:
        held.write("x")
    settings.UNCONFIRMED_FILES.clear()
    settings.UNCONFIRMED_FILES.update((path, settings.FILE_SENT) for path in self.paths + [os.path.join(self.lab, "none", "ABCDEF.txt")])
    del self.sent[:], self.said[:], settings.LEFTOVER_FILES[:]
    settings.UNCONFIRMED_FILE_REMOVER = None

  # A 'sleep' that answers at once and leaves word of how long it was asked for.
  def _perform(self, prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
    self.sent.append(payload)
    slept = os.path.join(self.lab, "slept")
    if self.blocked and re.search(self.blocked, payload):
      return 0, vuln_parameter, payload, prefix, suffix
    out = subprocess.run([self.shell, "-c", "sleep() { echo $1 > " + slept + "; }\necho PING 127.0.0.1" + payload], cwd=self.lab, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    asked = 0
    if os.path.exists(slept):
      with open(slept) as held:
        asked = int(held.read().strip() or 0)
      os.unlink(slept)
    if settings.TIME_RELATED_ATTACK:
      return asked, vuln_parameter, payload, prefix, suffix
    self.page = out.stdout.decode()
    return None, vuln_parameter, payload, prefix, suffix

  def _there(self):
    return [path for path in self.paths + [self.own] if os.path.exists(path)]

  def _delete(self, technique, separator, confirmed=True):
    settings.WEB_ROOT = self.lab + "/"
    name = "GHIJKL.txt" if technique == FILE_BASED else self.own
    handler.delete_previous_shell(separator, "TAGTAG", "", "", " ", "GET", "http://t/a", "addr", name, None, "", technique, confirmed)

  def test_with_the_file_of_the_finding(self):
    for technique, requests_sent in ((TEMP_FILE_BASED, 3), (FILE_BASED, 3)):
      for separator in (";", "&", "&&", "|", "\n"):
        for self.shell in SHELLS:
          self._fill()
          self._delete(technique, separator)
          where = (technique, separator, self.shell)
          self.assertEqual([], self._there(), where)
          self.assertEqual({}, settings.UNCONFIRMED_FILES, where)
          self.assertEqual(requests_sent, len(self.sent), where)
          self.assertFalse(self._heard("could not") + self._heard("still"), where)
          self.assertTrue(os.path.exists(self.other), where)

  def test_not_with_a_boundary_that_was_not_confirmed(self):
    self._delete(FILE_BASED, ";", confirmed=False)
    self.assertEqual(self.paths, self._there())
    self.assertEqual(3, len(settings.UNCONFIRMED_FILES))

  def test_a_delete_that_does_not_take_forgets_nothing(self):
    self.blocked = r"\brm\b"
    for technique in (TEMP_FILE_BASED, FILE_BASED):
      for separator in (";", "&", "&&", "|", "\n"):
        self._fill()
        self._delete(technique, separator)
        self.assertEqual(3, len(settings.UNCONFIRMED_FILES), (technique, separator))
        self.assertEqual(3, len(self._there()))

  def test_one_of_them_left_is_not_the_file_of_the_finding(self):
    keep = self.paths[1]
    def perform_and_put_back(*args):
      answer = self._perform(*args)
      open(keep, "w").close()
      return answer
    with mock.patch.object(requests, "perform_injection", perform_and_put_back):
      self._delete(TEMP_FILE_BASED, ";")
    self.assertFalse(self._heard("GHIJKL.txt') is still"))
    self.assertIn(keep, settings.UNCONFIRMED_FILES)

  def _finding(self, technique, separator):
    settings.PARAMETER_PLACE_STATE = settings.ACTIVE_PLACE_STATE = None
    settings.TIME_RELATED_ATTACK = technique == TIME_BASED
    chosen = mock.Mock()
    chosen.injection = lambda separator, TAG, cmd, prefix, suffix, whitespace, *rest: self._perform(prefix, suffix, whitespace, separator + cmd, "", "GET", "")
    handler._register_unconfirmed_file_remover(chosen, separator, "TAGTAG", "", "", " ", 1, "GET", "http://t/a", "addr", None, "", technique)

  def test_without_a_file_of_its_own(self):
    for separator in (";", "&", "&&", "|", "||", "\n"):
      for self.shell in SHELLS:
        self._fill()
        self._finding(TIME_BASED, separator)
        checks.finish_target()
        self.assertEqual([self.own], self._there(), (separator, self.shell))
        self.assertEqual(3, len(self.sent))
        self.assertEqual([], self._heard("ABCDEF"))

  def test_read_off_the_page(self):
    from src.core.controller import execution
    def reader(*args, **kwargs):
      def execute_cmd(cmd):
        self._perform("", "", " ", ";" + cmd, "", "GET", "")
        return self.page.split("\n", 1)[1]
      return execute_cmd
    self._patch(execution, "make_simple_execute_cmd", reader)
    self._finding(TIME_BASED, ";")
    self._finding(RESULTS_BASED, ";")
    checks.finish_target()
    self.assertEqual([self.own], self._there())
    self.assertEqual(2, len(self.sent))
    self.assertEqual([], self._heard("ABCDEF"))
    # Its answer names exactly the ones that stayed.
    self._fill()
    self.blocked = r"\brm\b"
    self._finding(RESULTS_BASED, ";")
    checks.finish_target()
    self.assertTrue(self._heard("Files left behind on the target: '" + "', '".join(self.paths) + "'."))
    self.assertFalse(self._heard("none") + self._heard("may still"))
    # And a finding made later does not take its place.
    self._finding(RESULTS_BASED, ";")
    kept = settings.UNCONFIRMED_FILE_REMOVER
    self._finding(TIME_BASED, ";")
    self.assertIs(kept, settings.UNCONFIRMED_FILE_REMOVER)

  def test_an_answer_that_never_came_is_not_an_empty_list(self):
    from src.core.controller import execution
    self._patch(execution, "make_simple_execute_cmd", lambda *a, **k: lambda cmd: "")
    self.blocked = "."
    self._finding(RESULTS_BASED, ";")
    checks.finish_target()
    self.assertTrue(self._heard("may still be on the target"))

  def test_a_long_list_goes_in_parts(self):
    settings.UNCONFIRMED_FILES.update((os.path.join(self.lab, "none" + str(_), "ABCDEF.txt"), settings.FILE_SENT) for _ in range(40))
    self._finding(TIME_BASED, ";")
    checks.finish_target()
    self.assertEqual(9, len(self.sent))
    self.assertLess(max(_.count("ABCDEF") for _ in self.sent), 22)
    self.assertEqual([], self._heard("ABCDEF"))
    settings.UNCONFIRMED_FILES.update((os.path.join(self.lab, "none" + str(_), "ABCDEF.txt"), settings.FILE_SENT) for _ in range(40))
    del self.sent[:]
    self._delete(TEMP_FILE_BASED, ";")
    self.assertEqual(20, self.sent[0].count("ABCDEF"))
    self.assertEqual(20, len(settings.UNCONFIRMED_FILES))

  def test_a_path_a_shell_would_split_is_only_named(self):
    odd = os.path.join(self.lab, "my dir", "ABCDEF.txt")
    for remove in (lambda: self._delete(TEMP_FILE_BASED, ";"), lambda: self._delete(FILE_BASED, ";"), lambda: (self._finding(TIME_BASED, ";"), settings.UNCONFIRMED_FILE_REMOVER())):
      self._fill()
      settings.UNCONFIRMED_FILES[odd] = settings.FILE_SEEN
      remove()
      self.assertFalse([_ for _ in self.sent if "my dir" in _])
      self.assertEqual({odd: settings.FILE_SEEN}, settings.UNCONFIRMED_FILES)
    logs.name_files_left_behind()
    self.assertTrue(self._heard("Files left behind on the target: '" + odd + "'."))

  def test_through_an_evaluated_sink_every_file_is_asked_about(self):
    menu.options.eval_sink = "php"
    conditions = []
    payloads = mock.Mock()
    payloads.condition_check = lambda separator, condition, *rest: conditions.append(condition)
    with mock.patch.object(checks, "tempfile_based_payloads", lambda: payloads):
      checks.temp_file_left(";", "", "", " ", "GET", "http://t/a", "addr", "/a/x", "/b/x", known="/")
      payloads.condition_check = lambda separator, condition, *rest: conditions.append(condition) or "p"
      with mock.patch.object(requests, "perform_injection", lambda *a: (1,)):
        checks.temp_file_left(";", "", "", " ", "GET", "http://t/a", "addr", "/a/x", "/b/x", known="/")
    self.assertEqual(["-e /", "-e /", "-e /a/x /b/x"], conditions)


class AWithdrawnFindingRemovesNothing(_Files):
  def test_what_it_registered_goes_with_it(self):
    names = ("CONFIRMED_INJECTION_POINTS", "INJECTION_CHECKER", "IDENTIFIED_COMMAND_INJECTION", "TIME_BASED_STATE")
    was = dict((name, getattr(settings, name)) for name in names)
    try:
      settings.CHECKING_PARAMETER, settings.LOAD_SESSION = "GET parameter 'addr'", False
      settings.CONFIRMED_BOUNDARY = {settings.CHECKING_PARAMETER: ("", "", ";", " ")}
      settings.CONFIRMED_INJECTION_POINTS = [(TIME_BASED, "type", "addr", "", "GET", 1, None)]
      settings.UNCONFIRMED_FILE_REMOVER = lambda: None
      with mock.patch.object(checks, "_boolean_reasked", lambda *a: False), mock.patch.object(injector, "false_positive_check", lambda *a, **k: (0, "")), \
           mock.patch.object(session_handler, "discard_injection_points", lambda *a: None), mock.patch.object(checks, "tamper_scripts", lambda *a, **k: None), \
           mock.patch.object(settings, "AUTO_TAMPER", []):
        checks.final_false_positive_check("http://t/", "GET", "addr", 1, 0, (0, 0, None))
      self.assertEqual([], settings.CONFIRMED_INJECTION_POINTS)
      self.assertIsNone(settings.UNCONFIRMED_FILE_REMOVER)
    finally:
      for name, value in was.items():
        setattr(settings, name, value)


"""
A page running its parameter with a shell behind a filter, and serving the files in its directory or not.
"""
class _Target(object):
  def __init__(self, folder, base="echo PING ", served=True, shown=False, refused=None, until=None):
    self.folder, self.payloads = folder, []
    owner = self

    class Handler(BaseHTTPRequestHandler):
      def log_message(self, *args):
        pass

      def do_GET(self):
        parsed = _urllib.parse.urlparse(self.path)
        held = os.path.join(folder, os.path.basename(parsed.path))
        if parsed.path != "/page":
          found = served and os.path.isfile(held)
          self.send_response(200 if found else 404)
          self.end_headers()
          if found:
            with open(held, "rb") as page:
              self.wfile.write(page.read())
          return
        value = _urllib.parse.parse_qs(parsed.query).get("host", [""])[0]
        owner.payloads.append(value)
        # Past the first file written the page takes the separators out, so what follows is only printed.
        if until and [_ for _ in os.listdir(folder) if _.endswith(".txt")]:
          value = re.sub(until, "", value)
        out = b""
        if not (refused and re.search(refused, value)):
          out = subprocess.run([SHELLS[0], "-c", base + value], cwd=folder, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"<html><body><p>" + (out if shown else b"done") + b"</p></body></html>")

    self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=self.server.serve_forever, daemon=True).start()

  def run(self, *options):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
      done = subprocess.run([sys.executable, "commix.py", "-u", "http://127.0.0.1:" + str(self.server.server_address[1]) + "/page?host=127.0.0.1", "--batch", "--skip-waf",
                             "--offline", "--disable-coloring", "--time-sec=1", "--web-root=" + self.folder + "/", "--tmp-path=" + self.folder + "/tmp/",
                             "--output-dir=" + self.folder + "/out", "--os-cmd=echo one#two"] + list(options),
                            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
      return done.returncode, settings.strip_ansi_codes(done.stdout.decode("utf-8", "replace"))
    finally:
      self.server.shutdown()
      self.server.server_close()


@unittest.skipUnless(SHELLS, "needs a POSIX shell")
class ARunAgainstAPage(unittest.TestCase):
  SEPARATORS = r"[;&|`$\n\r]"

  def setUp(self):
    self.folder = os.path.realpath(tempfile.mkdtemp(prefix="commix-page-"))
    os.mkdir(os.path.join(self.folder, "tmp"))
    self.addCleanup(shutil.rmtree, self.folder)

  def _left(self):
    return [_ for _ in os.listdir(self.folder) if _.endswith(".txt")]

  def test_a_page_that_only_prints_the_payload(self):
    code, said = _Target(self.folder, refused=self.SEPARATORS).run("--technique=f")
    self.assertNotIn("Execution output", said)
    self.assertEqual(settings.EXIT_NOTHING_FOUND, code)
    self.assertEqual(1, len(self._left()))
    self.assertNotIn("false positive", said)
    self.assertNotIn("unexploitable", said)
    self.assertEqual(1, said.count("The file '" + os.path.join(self.folder, self._left()[0]) + "' was left there."))
    self.assertNotIn("Files left behind", said)

  def test_a_page_whose_command_prints_nothing(self):
    code, said = _Target(self.folder, base="true ", refused=self.SEPARATORS).run("--technique=f")
    self.assertEqual(settings.EXIT_NOTHING_FOUND, code)
    self.assertEqual(1, said.count("The file '" + os.path.join(self.folder, self._left()[0]) + "' was left there."))

  def test_a_page_that_ran_it_once_and_then_only_printed_it(self):
    _, said = _Target(self.folder, until=self.SEPARATORS).run("--technique=f")
    self.assertNotIn("Technique: File-based", said)
    self.assertNotIn("Execution output", said)

  def test_a_finding_is_read_and_its_file_removed_as_before(self):
    for level in ("-v0", "-v1"):
      target = _Target(self.folder)
      _, said = target.run("--technique=f", level, "--ignore-session")
      self.assertIn("Execution output: 'one#two'", said)
      self.assertEqual([], self._left())
      self.assertFalse([_ for _ in target.payloads if " -e " in _])

  def test_a_directory_that_is_not_served_is_left_clean(self):
    _, said = _Target(self.folder, served=False, shown=True).run("--technique=cf")
    self.assertIn("Execution output: 'one#two'", said)
    self.assertEqual([], self._left())
    self.assertEqual([], os.listdir(os.path.join(self.folder, "tmp")))
    self.assertNotIn("still be on the target", said)
    self.assertNotIn("left behind", said)

  def test_and_so_is_one_whose_temporary_directory_is_not_written_either(self):
    os.rmdir(os.path.join(self.folder, "tmp"))
    _, said = _Target(self.folder, served=False, shown=True).run("--technique=cf")
    self.assertIn("Execution output: 'one#two'", said)
    self.assertEqual([], self._left())
    self.assertNotIn("still be on the target", said)


class TheWindowsPayloadsAreUnchanged(_Files):
  def test_the_delete_names_one_file(self):
    from src.core.techniques.file_based import fb_injector
    settings.TARGET_OS, settings.WEB_ROOT = settings.OS.WINDOWS, "C:\\www\\"
    settings.UNCONFIRMED_FILES["C:\\old\\ABCDEF.txt"] = settings.FILE_SENT
    commands = []
    with mock.patch.object(fb_injector, "injection", lambda *a: commands.append(a[2])), mock.patch.object(checks, "output_file_still_served", lambda: False), \
         mock.patch.object(session_handler, "check_file_deleted", lambda *a: False), mock.patch.object(session_handler, "mark_file_deleted", lambda *a: None), \
         mock.patch.object(requests, "perform_injection", lambda *a: self.fail("sent")):
      handler.delete_previous_shell("&", "TAG", "", "", " ", "GET", "http://t/a", "addr", "X.txt", None, "", FILE_BASED, True)
      handler.delete_previous_shell("&", "TAG", "", "", " ", "GET", "http://t/a", "addr", "C:\\tmp\\X.txt", None, "", TEMP_FILE_BASED, True)
    self.assertEqual([settings.WIN_DEL + "C:\\www\\X.txt", settings.WIN_DEL + "C:\\tmp\\X.txt"], commands)


if __name__ == "__main__":
  unittest.main()

# eof
