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
import sqlite3
import tempfile
import unittest

from tests import _testutils
from src.core.parse import cmdline as menu
from src.utils import settings
from src.utils import session_handler
from src.core.controller import checks

class SessionFixture(unittest.TestCase):
  """
  A session file of its own per test, and the globals a stored finding is read back against.
  """
  URL = "http://t/a.php?addr=127.0.0.1"

  def setUp(self):
    self._dir = tempfile.mkdtemp(prefix="commix-session-")
    self._state = (settings.SESSION_FILE, settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_OPTIMIZED,
                   menu.options.data, menu.options.prefix, menu.options.ignore_session,
                   menu.options.flush_session, settings.REPLAY_NOTICES_SAID)
    self._out = settings.print_data_to_stdout
    self.said = []
    settings.print_data_to_stdout = self.said.append
    settings.SESSION_FILE = os.path.join(self._dir, "session.db")
    settings.TESTABLE_VALUE = "127.0.0.1"
    settings.TESTABLE_VALUE_OPTIMIZED = False
    settings.REPLAY_NOTICES_SAID = set()
    menu.options.data = None
    menu.options.prefix = None
    menu.options.ignore_session = False
    menu.options.flush_session = False

  def tearDown(self):
    # What a replayed finding set is put back, as the run does after each parameter.
    checks.put_back_replayed_state()
    (settings.SESSION_FILE, settings.TESTABLE_VALUE, settings.TESTABLE_VALUE_OPTIMIZED,
     menu.options.data, menu.options.prefix, menu.options.ignore_session,
     menu.options.flush_session, settings.REPLAY_NOTICES_SAID) = self._state
    settings.print_data_to_stdout = self._out
    shutil.rmtree(self._dir, ignore_errors=True)

  def stored_placeholder(self):
    return session_handler.check_stored_testable_value(self.URL, "addr", "GET")

class TheSessionKeepsOneRowPerThingItKnows(SessionFixture):
  """
  The value under test is stood in for by a placeholder made fresh every run, so the address a
  point is filed under differs from one run to the next for the very same point. Grouped on the
  whole of that address, the sweep that is meant to leave one row per point left every one of them,
  and the file grew by a row for every run that found the same point again.
  """
  def _rows(self, suffix):
    table = session_handler.table_name(self.URL) + suffix
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      return conn.execute("SELECT COUNT(*) FROM \"" + table + "\";").fetchone()[0]

  def _point(self, placeholder, payload, method="GET"):
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" (id INTEGER PRIMARY KEY, url VARCHAR, "
                   "technique VARCHAR, vuln_parameter VARCHAR, http_header VARCHAR, payload VARCHAR, http_request_method VARCHAR);")
      conn.execute("INSERT INTO \"" + table + "\" (url, technique, vuln_parameter, http_header, payload, http_request_method) "
                   "VALUES (?, ?, ?, ?, ?, ?);",
                   ("http://t/a.php?addr=" + placeholder + "INJECT_HERE",
                    "results-based command injection technique", "addr", "", payload, method))
      conn.commit()

  def test_the_same_point_found_again_does_not_add_a_row(self):
    for placeholder in ("YJY", "AHF", "EOH"):
      self._point(placeholder, "payload-" + placeholder)
    session_handler.clear(self.URL)
    self.assertEqual(1, self._rows("_ip"))

  def test_a_point_found_by_another_method_is_a_point_of_its_own(self):
    # The same address answers to GET and to POST, and a resume looks one up by the method it is made with.
    self._point("YJY", "payload-get", "GET")
    self._point("AHF", "payload-post", "POST")
    session_handler.clear(self.URL)
    self.assertEqual(2, self._rows("_ip"))

  def test_a_command_and_a_code_finding_on_one_parameter_are_both_kept(self):
    # Code injection is found through the same techniques as command injection, and a run that finds one ends by sweeping the session.
    self.addCleanup(setattr, settings, "EVAL_GRAMMAR", settings.EVAL_GRAMMAR)
    settings.EVAL_GRAMMAR = type("Grammar", (object,), {"NAME": "php"})
    for injection_type in (settings.INJECTION_TYPE.RESULTS_BASED_CI, settings.INJECTION_TYPE.RESULTS_BASED_CE):
      session_handler.import_injection_points(self.URL, "results-based", injection_type, "", ";", "", "addr", "", "", "QZTAGX", "",
                                              "p", "GET", 0, 1, 0, 0, "True")
    session_handler.clear(self.URL)
    self.assertEqual(2, self._rows("_ip"))

  def test_the_row_kept_is_the_one_a_resumed_run_would_have_used(self):
    # Read back in order with the last of them kept, so the newest is the one that was in use - and
    # the only one whose stored payload was built with the options this session was given.
    for placeholder in ("YJY", "AHF", "EOH"):
      self._point(placeholder, "payload-" + placeholder)
    session_handler.clear(self.URL)
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      self.assertEqual("payload-EOH", conn.execute("SELECT payload FROM \"" + table + "\";").fetchone()[0])

  def test_a_point_at_another_address_is_a_point_of_its_own(self):
    self._point("YJY", "payload-one")
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      conn.execute("INSERT INTO \"" + table + "\" (url, technique, vuln_parameter, http_header, payload) "
                   "VALUES (?, ?, ?, ?, ?);", ("http://t/b.php?addr=AHFINJECT_HERE",
                   "results-based command injection technique", "addr", "", "payload-two"))
      conn.commit()
    session_handler.clear(self.URL)
    self.assertEqual(2, self._rows("_ip"))

  def test_a_command_asked_again_replaces_its_answer_rather_than_joining_it(self):
    session_handler.store_cmd(self.URL, "id", "uid=33(www-data)", "addr")
    session_handler.store_cmd(self.URL, "id", "uid=33(www-data)", "addr")
    session_handler.store_cmd(self.URL, "id", "uid=0(root)", "addr")
    self.assertEqual(1, self._rows("_ir"))
    self.assertEqual("uid=0(root)", session_handler.export_stored_cmd(self.URL, "id", "addr"))

  def test_another_command_is_an_answer_of_its_own(self):
    session_handler.store_cmd(self.URL, "id", "uid=33(www-data)", "addr")
    session_handler.store_cmd(self.URL, "whoami", "www-data", "addr")
    self.assertEqual(2, self._rows("_ir"))
    self.assertEqual("www-data", session_handler.export_stored_cmd(self.URL, "whoami", "addr"))

class OnlyCredentialsThatAreAPairAreKept(SessionFixture):
  """
  What the store holds is a username and a password. A bearer token is neither half of one - it is
  a single value, with no colon in it to split on.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    self._auth = (menu.options.auth_cred, menu.options.auth_type, settings.LOAD_SESSION)
    settings.LOAD_SESSION = False

  def tearDown(self):
    (menu.options.auth_cred, menu.options.auth_type, settings.LOAD_SESSION) = self._auth
    SessionFixture.tearDown(self)

  def _stored(self):
    return session_handler.export_valid_credentials(self.URL, menu.options.auth_type)

  def test_a_bearer_token_is_left_alone(self):
    menu.options.auth_type, menu.options.auth_cred = "Bearer", "eyJhbGciOiJIUzI1NiJ9.e30.abc"
    self.assertFalse(session_handler.store_given_credentials(self.URL))
    self.assertIsNone(self._stored())

  def test_a_username_and_password_are_kept_as_the_pair_they_are(self):
    menu.options.auth_type, menu.options.auth_cred = "Basic", "admin:s3cr3t"
    self.assertTrue(session_handler.store_given_credentials(self.URL))
    self.assertEqual("admin:s3cr3t", self._stored())

  def test_a_password_carrying_a_colon_keeps_the_rest_of_it(self):
    menu.options.auth_type, menu.options.auth_cred = "Digest", "admin:a:b"
    self.assertTrue(session_handler.store_given_credentials(self.URL))
    self.assertEqual("admin:a:b", self._stored())

  def test_nothing_is_kept_from_a_session_that_is_being_read_back(self):
    menu.options.auth_type, menu.options.auth_cred = "Basic", "admin:s3cr3t"
    settings.LOAD_SESSION = True
    self.assertFalse(session_handler.store_given_credentials(self.URL))
    self.assertIsNone(self._stored())

class AStandInIsRememberedOnlyWhereItHeld(SessionFixture):
  """
  The parameter's own value is dropped on what the heuristic answered, and a technique may still
  need it back. What the session records has to be what the stored finding was made with.
  """
  def store(self, optimized, value):
    settings.TESTABLE_VALUE_OPTIMIZED = optimized
    settings.TESTABLE_VALUE = value
    session_handler.import_injection_points(
      self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", value, "", "TAG", False, value + ";echo TAG;", "GET", 0, 0, 0, 0, "1")

  def test_a_stand_in_the_finding_was_made_with_is_recorded(self):
    self.store(optimized=True, value="ABC")
    self.assertEqual("ABC", self.stored_placeholder())

  def test_a_finding_made_with_the_value_records_none(self):
    self.store(optimized=False, value="127.0.0.1")
    self.assertIsNone(self.stored_placeholder())

  def test_one_refused_afterwards_is_forgotten_rather_than_left_behind(self):
    self.store(optimized=True, value="ABC")
    # What the restore-and-retry path leaves: the value put back, the point found with it.
    self.store(optimized=False, value="127.0.0.1")
    self.assertIsNone(self.stored_placeholder())

  def test_the_probe_alone_records_nothing(self):
    from src.core.controller import controller
    self.assertNotIn("import_testable_value_status",
                     controller.probe_skip_testable_value_early.__code__.co_names)

class TheStoredDocumentRootIsComparedAsADirectory(SessionFixture):
  """
  The document root a finding was made with is stored with its trailing separator; given again
  without one, it named the same directory and still read as another, so the finding was dropped and
  detected afresh on every run.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    self._saved = (settings.USER_APPLIED_WEB_ROOT, menu.options.web_root, settings.TARGET_OS, settings.WEB_ROOT)
    settings.USER_APPLIED_WEB_ROOT = True
    settings.TARGET_OS = settings.OS.UNIX

  def tearDown(self):
    (settings.USER_APPLIED_WEB_ROOT, menu.options.web_root, settings.TARGET_OS, settings.WEB_ROOT) = self._saved
    SessionFixture.tearDown(self)

  def _row(self, web_root):
    return (self.URL, "file-based", settings.INJECTION_TYPE.BLIND, ";", "", "addr", "", "", "QZTAGX", "", "p", "", "GET",
            0, 1, 0, 0, settings.INJECTION_LEVEL, "", "", "", "unix", "", web_root, "")

  def test_the_same_root_without_its_trailing_separator_is_replayed(self):
    menu.options.web_root = "/var/www/html"
    session_handler.apply_stored_technique(self._row("/var/www/html/"))
    self.assertEqual("/var/www/html/", settings.WEB_ROOT)

  def test_another_root_still_forces_a_fresh_detection(self):
    menu.options.web_root = "/srv/www"
    self.assertRaises(session_handler.StoredWebRootConflict, session_handler.apply_stored_technique, self._row("/var/www/html/"))

class AReplayUsesWhatTheFindingWasMadeWith(SessionFixture):
  """
  A stand-in is put back into the request being replayed, and nothing else is.
  """
  def tagged(self, value):
    return "http://t/a.php?addr=" + value + settings.INJECT_TAG

  def test_a_stored_stand_in_is_put_back_into_the_body(self):
    session_handler.import_testable_value_status(self.URL, "addr", "GET", "ABC")
    menu.options.data = "addr=127.0.0.1" + settings.INJECT_TAG
    session_handler.reapply_testable_value(self.URL, "addr", "GET")
    self.assertEqual("addr=ABC" + settings.INJECT_TAG, menu.options.data)
    self.assertEqual("ABC", settings.TESTABLE_VALUE)
    self.assertTrue(settings.TESTABLE_VALUE_OPTIMIZED)

  def test_an_address_already_carrying_it_is_left_as_it_is(self):
    session_handler.import_testable_value_status(self.URL, "addr", "GET", "ABC")
    url = session_handler.reapply_testable_value(self.tagged("ABC"), "addr", "GET")
    self.assertEqual(self.tagged("ABC"), url)
    self.assertEqual("ABC", settings.TESTABLE_VALUE)

  def test_a_finding_made_with_the_value_is_not_rewritten_by_an_older_row(self):
    # A session file written before the stand-in was recorded with the finding can hold one the run
    # went on to refuse. The address says which value the stored finding was made with.
    session_handler.import_testable_value_status(self.URL, "addr", "GET", "ABC")
    url, prefix = session_handler.reapply_testable_value(self.tagged("127.0.0.1"), "addr", "GET", "127.0.0.1")
    self.assertEqual(self.tagged("127.0.0.1"), url)
    self.assertEqual("127.0.0.1", prefix)
    self.assertFalse(settings.TESTABLE_VALUE_OPTIMIZED)

  def test_nothing_is_done_where_no_stand_in_was_recorded(self):
    url, prefix = session_handler.reapply_testable_value(self.tagged("127.0.0.1"), "addr", "GET", "ZZZ")
    self.assertEqual(self.tagged("127.0.0.1"), url)
    self.assertEqual("ZZZ", prefix)

class AReplayedBodyKeepsItsOwnStructure(SessionFixture):
  """
  A JSON or XML body has no form delimiter in front of the value, so the stand-in took the place of
  everything up to the body's first character and a resumed finding sent a body that was no longer one.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    self._kinds = (settings.IS_JSON, settings.IS_XML, settings.TESTABLE_VALUE_STOOD_IN_FOR)

  def tearDown(self):
    settings.IS_JSON, settings.IS_XML, settings.TESTABLE_VALUE_STOOD_IN_FOR = self._kinds
    SessionFixture.tearDown(self)

  def test_a_json_body_keeps_what_comes_before_the_value(self):
    settings.IS_JSON = True
    session_handler.import_testable_value_status(self.URL, "addr", "POST", "ABC")
    menu.options.data = '{"addr":"127.0.0.1' + settings.INJECT_TAG + '","name":"x"}'
    session_handler.reapply_testable_value(self.URL, "addr", "POST")
    self.assertEqual('{"addr":"ABC' + settings.INJECT_TAG + '","name":"x"}', menu.options.data)
    self.assertEqual("127.0.0.1", settings.TESTABLE_VALUE_STOOD_IN_FOR)

  def test_an_xml_body_keeps_what_comes_before_the_value(self):
    settings.IS_XML = True
    session_handler.import_testable_value_status(self.URL, "addr", "POST", "ABC")
    menu.options.data = "<a><addr>127.0.0.1" + settings.INJECT_TAG + "</addr></a>"
    session_handler.reapply_testable_value(self.URL, "addr", "POST")
    self.assertEqual("<a><addr>ABC" + settings.INJECT_TAG + "</addr></a>", menu.options.data)

class AReplayedFindingIsWrittenOutWithTheValueTheRunWasGiven(SessionFixture):
  """
  The address a replay carries is the stored finding's own, holding the stand-in rather than the
  value - so what this run was given is kept as the stand-in takes its place. Without it a resumed
  finding goes out carrying three letters where the run that first found it wrote the value.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    self._stood_in_for = settings.TESTABLE_VALUE_STOOD_IN_FOR
    settings.TESTABLE_VALUE_STOOD_IN_FOR = ""

  def tearDown(self):
    settings.TESTABLE_VALUE_STOOD_IN_FOR = self._stood_in_for
    SessionFixture.tearDown(self)

  def test_the_value_is_kept_as_the_stand_in_takes_its_place(self):
    session_handler.import_testable_value_status(self.URL, "addr", "GET", "ABC")
    session_handler.reapply_testable_value("http://t/a.php?addr=ABC" + settings.INJECT_TAG, "addr", "GET")
    self.assertEqual("127.0.0.1", settings.TESTABLE_VALUE_STOOD_IN_FOR)
    self.assertEqual("127.0.0.1;echo TAG;", checks.payload_with_own_value("ABC;echo TAG;"))

  def test_nothing_is_kept_where_the_finding_was_made_with_the_value(self):
    session_handler.import_testable_value_status(self.URL, "addr", "GET", "ABC")
    session_handler.reapply_testable_value("http://t/a.php?addr=127.0.0.1" + settings.INJECT_TAG, "addr", "GET", "127.0.0.1")
    self.assertEqual("", settings.TESTABLE_VALUE_STOOD_IN_FOR)

class APrefixOfTheUsersOwnOutranksTheStandIn(SessionFixture):
  """
  '--prefix' names what goes in front of the payload. A stand-in for the parameter's value is not
  that, and replacing one with the other sends a payload nobody asked for.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    session_handler.import_testable_value_status(self.URL, "addr", "GET", "ABC")
    self.url = "http://t/a.php?addr=ABC" + settings.INJECT_TAG

  def test_the_value_it_stands_in_for_is_the_only_prefix_rewritten(self):
    url, prefix = session_handler.reapply_testable_value(self.url, "addr", "GET", "127.0.0.1")
    self.assertEqual("ABC", prefix)

  def test_a_prefix_naming_something_else_is_kept(self):
    url, prefix = session_handler.reapply_testable_value(self.url, "addr", "GET", "ZZZ")
    self.assertEqual("ZZZ", prefix)

  def test_a_boundary_prefix_is_kept(self):
    url, prefix = session_handler.reapply_testable_value(self.url, "addr", "GET", "\")")
    self.assertEqual("\")", prefix)

  def test_a_prefix_given_now_against_a_stored_one_is_said_out_loud(self):
    menu.options.prefix = "YYY"
    session_handler.reapply_testable_value(self.url, "addr", "GET", "ZZZ")
    self.assertTrue(any("prefix" in str(_) and "YYY" in str(_) for _ in self.said))

  def test_the_same_prefix_as_the_stored_one_is_said_nothing_about(self):
    menu.options.prefix = "ZZZ"
    session_handler.reapply_testable_value(self.url, "addr", "GET", "ZZZ")
    self.assertEqual([], self.said)

class AResumeNarrowsOnlyToTheTechniquesTheOptionTakes(SessionFixture):
  """
  A stored finding narrows the techniques a later run tests. One that code injection or the
  out-of-band channel made carries a letter '--technique' does not take, and narrowing to it left
  nothing to test at all - every other technique reported as not selected.
  """
  def store(self, technique):
    session_handler.import_injection_points(
      self.URL, technique, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")

  def test_a_finding_of_the_option_s_own_letters_narrows_the_run(self):
    self.store(settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    self.assertEqual("r", session_handler.applied_techniques(self.URL, "GET"))

  def test_a_code_injection_finding_alone_leaves_every_technique_selected(self):
    self.store(settings.INJECTION_TECHNIQUE.DYNAMIC_CODE)
    self.assertEqual("", session_handler.applied_techniques(self.URL, "GET"))

  def test_an_out_of_band_finding_alone_leaves_every_technique_selected(self):
    self.store(settings.INJECTION_TECHNIQUE.OOB)
    self.assertEqual("", session_handler.applied_techniques(self.URL, "GET"))

  def test_a_code_injection_finding_beside_others_keeps_the_results_based_letter_selected(self):
    self.store(settings.INJECTION_TECHNIQUE.DYNAMIC_CODE)
    self.store(settings.INJECTION_TECHNIQUE.TIME_BASED)
    self.store(settings.INJECTION_TECHNIQUE.FILE_BASED)
    self.assertEqual("frt", "".join(sorted(session_handler.applied_techniques(self.URL, "GET"))))

  def test_the_results_based_letter_is_not_named_twice(self):
    self.store(settings.INJECTION_TECHNIQUE.DYNAMIC_CODE)
    self.store(settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    self.store(settings.INJECTION_TECHNIQUE.FILE_BASED)
    letters = session_handler.applied_techniques(self.URL, "GET")
    self.assertEqual(len(letters), len(set(letters)))
    self.assertEqual("fr", "".join(sorted(letters)))

  def test_the_letters_the_option_takes_survive_beside_one_it_does_not(self):
    self.store(settings.INJECTION_TECHNIQUE.OOB)
    self.store(settings.INJECTION_TECHNIQUE.TIME_BASED)
    self.assertEqual("t", session_handler.applied_techniques(self.URL, "GET"))

class AReplayIsMadeOnTheAddressGivenNow(SessionFixture):
  """
  What the finding was made with is the marked parameter alone: the rest of the query is this run's own.
  """
  def test_a_value_written_into_the_query_last_time_is_not_replayed(self):
    tag = settings.INJECT_TAG
    merged = session_handler.current_with_stored_point("http://t/a.php?junk=OLD&addr=ABC" + tag, "http://t/a.php?junk=NEW&addr=127.0.0.1" + tag)
    self.assertEqual("http://t/a.php?junk=NEW&addr=ABC" + tag, merged)

  def test_the_address_a_resumed_run_starts_from_is_the_one_given_now(self):
    # check_stored_injection_points is where the stored address replaced the current one before
    # anything else got to read it.
    tag = settings.INJECT_TAG
    stored = "http://t/a.php?junk=OLD&addr=127.0.0.1" + tag
    session_handler.import_injection_points(
      stored, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")
    state = (settings.LOAD_SESSION, settings.TESTABLE_PARAMETERS_LIST, settings.MULTI_TARGETS)
    try:
      settings.TESTABLE_PARAMETERS_LIST = []
      url, parameter = session_handler.check_stored_injection_points("http://t/a.php?junk=NEW&addr=127.0.0.1" + tag, "addr", "GET")
    finally:
      settings.LOAD_SESSION, settings.TESTABLE_PARAMETERS_LIST, settings.MULTI_TARGETS = state
    self.assertEqual("addr", parameter)
    self.assertIn("junk=NEW", url)
    self.assertNotIn("junk=OLD", url)

  def test_the_stored_address_stands_where_the_current_one_has_no_such_parameter(self):
    stored = "http://t/a.php?addr=ABC" + settings.INJECT_TAG
    self.assertEqual(stored, session_handler.current_with_stored_point(stored, "http://t/a.php?x=1"))
    self.assertEqual(stored, session_handler.current_with_stored_point(stored, None))

  def test_a_finding_made_in_the_body_replays_on_the_address_given_now(self):
    # No marked parameter in the stored address - what its query held last time is simply stale.
    self.assertEqual("http://t/a.php?token=NEW",
                     session_handler.current_with_stored_point("http://t/a.php?token=OLD", "http://t/a.php?token=NEW"))

  def test_a_mark_the_stored_address_did_not_have_is_not_moved_into_it(self):
    tag = settings.INJECT_TAG
    stored = "http://t/a.php?token=OLD"
    self.assertEqual(stored, session_handler.current_with_stored_point(stored, "http://t/a.php?addr=1" + tag))

  def test_a_fragment_stays_where_it_was(self):
    tag = settings.INJECT_TAG
    self.assertEqual("http://t/a.php?junk=NEW&addr=1" + tag + "#f",
                     session_handler.current_with_stored_point("http://t/a.php?addr=1" + tag + "&junk=OLD", "http://t/a.php?junk=NEW&addr=2#f"))

class TheSessionKeysByTheSiteNotByHowItWasWritten(SessionFixture):
  def test_case_credentials_default_port_and_query_do_not_make_another_site(self):
    one = session_handler.table_name("http://h.example?a=1")
    for url in ("http://H.EXAMPLE/x", "http://u:p@h.example:80/x", "h.example/p"):
      self.assertEqual(one, session_handler.table_name(url), url)
    self.assertNotEqual(one, session_handler.table_name("http://h.example:8080/x"))

  def test_stored_credentials_are_found_whatever_the_type_was_spelled_and_the_newest_wins(self):
    url = self.URL
    session_handler.import_valid_credentials(url, "Basic", url, "admin", "old")
    session_handler.import_valid_credentials(url, "basic", url, "admin", "new")
    self.assertEqual("admin:new", session_handler.export_valid_credentials(url, "basic"))

class AFindingIsResumedOnlyForTheAddressItWasMadeOn(SessionFixture):
  """
  An address is matched letter for letter, up to its query: the same path in another case can be
  another script on the target, so a finding made for one is not replayed against the other.
  """
  URL = "http://t/App/run.php?addr=127.0.0.1"

  def setUp(self):
    SessionFixture.setUp(self)
    self._tech = (menu.options.tech, menu.options.eval_sink, menu.options.oob)
    menu.options.tech, menu.options.eval_sink, menu.options.oob = "", False, False
    self.addCleanup(self._restore)
    session_handler.import_injection_points(
      self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")

  def _restore(self):
    menu.options.tech, menu.options.eval_sink, menu.options.oob = self._tech

  def _resumed(self, url):
    return len(session_handler.load_stored_techniques(url, "addr", "GET"))

  def test_the_address_it_was_made_on_resumes_it_with_or_without_a_query(self):
    for url in (self.URL, "http://t/App/run.php?addr=other", "http://t/App/run.php"):
      self.assertEqual(1, self._resumed(url), url)

  def test_the_same_path_in_another_case_does_not(self):
    for url in ("http://t/app/run.php?addr=1", "http://t/APP/RUN.PHP?addr=1", "http://t/App/Run.php?addr=1"):
      self.assertEqual(0, self._resumed(url), url)

  def test_a_longer_or_a_shorter_path_does_not_either(self):
    for url in ("http://t/App/run.phpx?addr=1", "http://t/App/run.ph?addr=1", "http://t/App/run.php/x?addr=1"):
      self.assertEqual(0, self._resumed(url), url)

  def test_every_lookup_of_a_stored_finding_reads_the_address_the_same_way(self):
    for url, wanted in ((self.URL, True), ("http://t/app/run.php?addr=1", False)):
      self.assertEqual(wanted, bool(session_handler.applied_techniques(url, "GET", "addr")), url)

  def test_a_finding_is_taken_back_only_on_the_address_it_was_made_on(self):
    point = (settings.INJECTION_TECHNIQUE.RESULTS_BASED, "type", "addr", "payload", "GET", 1, "title")
    table = session_handler.table_name(self.URL) + "_ip"
    def rows():
      with sqlite3.connect(settings.SESSION_FILE) as conn:
        return conn.execute("SELECT COUNT(*) FROM \"" + table + "\";").fetchone()[0]
    session_handler.discard_injection_points("http://t/app/run.php?addr=1", "GET", [point])
    self.assertEqual(1, rows())
    session_handler.discard_injection_points(self.URL, "GET", [point])
    self.assertEqual(0, rows())

  def test_a_wildcard_character_in_a_path_is_only_itself(self):
    other = "http://t/a_b/run.php?addr=127.0.0.1"
    session_handler.import_injection_points(
      other, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")
    self.assertEqual(1, self._resumed(other))
    self.assertEqual(0, self._resumed("http://t/aXb/run.php?addr=1"))
    self.assertEqual(0, self._resumed("http://t/a%b/run.php?addr=1"))

class TheSessionFileIsTheOwnersAlone(SessionFixture):
  def test_a_session_file_is_not_readable_by_others(self):
    import stat
    session_handler._SECURED_SESSION_FILES.discard(settings.SESSION_FILE)
    session_handler.store_cmd(self.URL, "id", "uid=33(www-data)", "addr")
    self.assertEqual(0o600, stat.S_IMODE(os.stat(settings.SESSION_FILE).st_mode))

class ADiscardedFindingIsNotResumed(SessionFixture):
  """
  A finding is written to the session the moment it is found, and the final re-ask can take it back
  afterwards - after which the next run resumed what this one had rejected.
  """
  def _store(self, technique, parameter="addr", method="GET"):
    session_handler.import_injection_points(
      self.URL, technique, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, parameter, "", "", "TAG", False, "127.0.0.1;echo TAG;", method, 0, 0, 0, 0, "1")

  def _techniques(self):
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      return sorted(row[0] for row in conn.execute("SELECT technique FROM \"" + table + "\";"))

  def _point(self, technique, parameter="addr"):
    return (technique, "type", parameter, "payload", "GET", 1, "title")

  def test_only_the_discarded_row_goes(self):
    self._store(settings.INJECTION_TECHNIQUE.TIME_BASED)
    self._store(settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    session_handler.discard_injection_points(self.URL, "GET", [self._point(settings.INJECTION_TECHNIQUE.TIME_BASED)])
    self.assertEqual([settings.INJECTION_TECHNIQUE.RESULTS_BASED], self._techniques())

  def test_a_run_that_ignores_the_session_still_takes_back_what_it_wrote(self):
    menu.options.ignore_session = True
    self._store(settings.INJECTION_TECHNIQUE.TIME_BASED)
    session_handler.discard_injection_points(self.URL, "GET", [self._point(settings.INJECTION_TECHNIQUE.TIME_BASED)])
    self.assertEqual([], self._techniques())

  def test_another_parameter_and_another_method_are_left_alone(self):
    self._store(settings.INJECTION_TECHNIQUE.TIME_BASED, "addr")
    self._store(settings.INJECTION_TECHNIQUE.TIME_BASED, "other")
    self._store(settings.INJECTION_TECHNIQUE.TIME_BASED, "addr", "POST")
    session_handler.discard_injection_points(self.URL, "GET", [self._point(settings.INJECTION_TECHNIQUE.TIME_BASED, "addr")])
    self.assertEqual(2, len(self._techniques()))

  def test_the_stand_in_goes_with_the_last_finding_of_its_parameter(self):
    settings.TESTABLE_VALUE_OPTIMIZED, settings.TESTABLE_VALUE = True, "ABC"
    self._store(settings.INJECTION_TECHNIQUE.TIME_BASED)
    self.assertEqual("ABC", self.stored_placeholder())
    session_handler.discard_injection_points(self.URL, "GET", [self._point(settings.INJECTION_TECHNIQUE.TIME_BASED)])
    self.assertIsNone(self.stored_placeholder())

  def test_nothing_is_created_for_a_run_that_keeps_no_session(self):
    menu.options.ignore_session = True
    session_handler.discard_injection_points(self.URL, "GET", [self._point(settings.INJECTION_TECHNIQUE.TIME_BASED)])
    self.assertFalse(os.path.isfile(settings.SESSION_FILE))

class AStoredCookieThatIsPutBackIsSaid(SessionFixture):
  """
  The cookie and body a finding was made with are put back when the run is given none of its own -
  silently, so a cookie that had gone stale was a mystery and a login sat on the terminal unmarked.
  """
  LONG = "PHPSESSID=0123456789abcdefghijklmnopqrstuvwxyz0123456789"

  def setUp(self):
    SessionFixture.setUp(self)
    self._saved = (menu.options.cookie, settings.USER_APPLIED_COOKIE)
    menu.options.cookie = self.LONG
    session_handler.import_injection_points(
      self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")
    menu.options.cookie = None
    self.row = list(session_handler.load_stored_techniques(self.URL, "addr", "GET").values())[0]

  def tearDown(self):
    menu.options.cookie, settings.USER_APPLIED_COOKIE = self._saved
    SessionFixture.tearDown(self)

  def test_a_cookie_the_run_was_not_given_is_said_and_masked(self):
    settings.USER_APPLIED_COOKIE = None
    session_handler.apply_stored_technique(self.row)
    self.assertEqual(self.LONG, menu.options.cookie)
    said = " ".join(self.said)
    self.assertIn("from stored session", said)
    self.assertNotIn(self.LONG, said)
    self.assertIn("...", said)

  def test_a_cookie_the_run_was_given_is_not_announced_as_restored(self):
    settings.USER_APPLIED_COOKIE = self.LONG
    menu.options.cookie = self.LONG
    session_handler.apply_stored_technique(self.row)
    self.assertNotIn("from stored session", " ".join(self.said))

  def test_it_is_said_once_however_many_techniques_read_the_row(self):
    settings.USER_APPLIED_COOKIE = None
    session_handler.apply_stored_technique(self.row)
    session_handler.apply_stored_technique(self.row)
    self.assertEqual(1, len([_ for _ in self.said if "from stored session" in _]))

  def test_the_next_parameter_is_given_back_the_cookie_the_run_was_given(self):
    settings.USER_APPLIED_COOKIE = None
    tech, menu.options.tech = menu.options.tech, ""
    try:
      session_handler.check_stored_injection_points(self.URL, "addr", "GET")
      self.assertEqual(self.LONG, menu.options.cookie)
      session_handler.apply_stored_technique(self.row)
      checks.put_back_replayed_state()
    finally:
      menu.options.tech = tech
    self.assertIsNone(menu.options.cookie)

  def test_a_cookie_marked_for_injection_is_taken_back_with_its_switch(self):
    settings.USER_APPLIED_COOKIE = None
    menu.options.cookie = "id=1" + settings.INJECT_TAG
    session_handler.import_injection_points(
      self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")
    menu.options.cookie = None
    tech, menu.options.tech = menu.options.tech, ""
    injection, settings.COOKIE_INJECTION = settings.COOKIE_INJECTION, None
    try:
      session_handler.check_stored_injection_points(self.URL, "addr", "GET")
      self.assertTrue(settings.COOKIE_INJECTION)
      checks.put_back_replayed_state()
      self.assertEqual((None, None), (menu.options.cookie, settings.COOKIE_INJECTION))
    finally:
      menu.options.tech, settings.COOKIE_INJECTION = tech, injection

class AFindingIsReplayedWithTheValueAsItWasMade(SessionFixture):
  """
  A finding made with the value replaced was replayed with it kept, so the stored boundary no longer answered and the run started over.
  The session says which of the two it was, and a session written before it said so is left as it was.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    self._replace = settings.REPLACE_VALUE

  def tearDown(self):
    settings.REPLACE_VALUE = self._replace
    SessionFixture.tearDown(self)

  def _store(self, replaced, payload="127.0.0.1;echo TAG;"):
    settings.REPLACE_VALUE = replaced
    session_handler.import_injection_points(
      self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, payload, "GET", 0, 0, 0, 0, "1")

  def _row(self):
    return list(session_handler.load_stored_techniques(self.URL, "addr", "GET").values())[0]

  def _stored_flags(self):
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      table = session_handler.table_name(self.URL) + "_ip"
      return [_[0] for _ in conn.execute("SELECT value_replaced FROM \"" + table + "\" ORDER BY id;")]

  def test_a_finding_made_with_the_value_replaced_is_replayed_with_it_replaced(self):
    self._store(True)
    settings.REPLACE_VALUE = False
    session_handler.apply_stored_technique(self._row())
    self.assertTrue(settings.REPLACE_VALUE)

  def test_a_finding_made_behind_the_value_is_replayed_behind_it(self):
    self._store(False)
    # What an earlier parameter's replay left in force is not carried into this one.
    settings.REPLACE_VALUE = True
    session_handler.apply_stored_technique(self._row())
    self.assertFalse(settings.REPLACE_VALUE)

  def test_the_session_holds_one_for_replaced_and_empty_otherwise(self):
    self._store(True)
    self._store(False, payload="127.0.0.1|echo TAG;")
    self.assertEqual(["1", ""], self._stored_flags())

  def test_a_row_written_before_the_column_existed_leaves_the_setting_as_it_was(self):
    self._store(True)
    older = tuple(self._row())[:32]
    for before in (True, False):
      settings.REPLACE_VALUE = before
      session_handler.apply_stored_technique(older)
      self.assertEqual(before, settings.REPLACE_VALUE)

  def test_a_session_file_from_before_the_column_gets_it_when_written_to(self):
    self._store(True)
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      columns = [_[1] for _ in conn.execute("PRAGMA table_info(\"" + table + "\");") if _[1] not in ("id", "value_replaced")]
      conn.execute("DROP TABLE \"" + table + "\";")
      conn.execute("CREATE TABLE \"" + table + "\" (id INTEGER PRIMARY KEY, " + ", ".join(_ + " VARCHAR" for _ in columns) + ");")
    self._store(True)
    self.assertEqual(["1"], self._stored_flags())

  def test_the_same_finding_with_a_different_flag_is_a_row_of_its_own(self):
    self._store(True)
    self._store(True)
    self._store(False)
    self.assertEqual(["1", ""], self._stored_flags())

class AFindingIsReplayedWithTheTamperStateItWasMadeWith(SessionFixture):
  """
  A replay read the tamper state off the stored payload: a plain space read as '%20', and two
  backticks switched the backticks script on over a payload built with '$('. The session records the
  state the finding was made with, and a replay puts it back as it was; what it put back is undone
  before the next parameter, and a session from before the record is read as it always was.
  """
  PAYLOAD = "127.0.0.1|echo `echo X` $(echo Y)|tr a b"
  SETTINGS = ("WHITESPACES", "AUTO_TAMPER", "TAMPER_SCRIPTS", "MULTI_ENCODED_PAYLOAD", "CMD_SUB_PREFIX", "CMD_SUB_SUFFIX",
              "PRINT_WITH_ECHO", "STORED_TAMPER_STATE", "REPLAYED_STATE_PRIOR", "TARGET_OS", "REPLACE_VALUE", "WEB_ROOT",
              "INJECTION_LEVEL", "IGNORE_USER_DEFINED_POST_DATA", "HTTP_HEADER", "LOAD_SESSION",
              "TECHNIQUES_BEFORE_NARROWING", "TEMPFILE_BASED_STATE", "VALUE_ENCODING", "TESTABLE_VALUE_STOOD_IN_FOR")
  OPTIONS = ("tamper", "cookie", "tmp_path", "batch", "tech")

  def setUp(self):
    import copy
    SessionFixture.setUp(self)
    self._kept = dict((_, copy.deepcopy(getattr(settings, _))) for _ in self.SETTINGS)
    self._kept_options = dict((_, getattr(menu.options, _)) for _ in self.OPTIONS)
    menu.options.batch, menu.options.tamper, menu.options.cookie = True, None, None
    self._clean()

  def tearDown(self):
    for name, value in self._kept.items():
      setattr(settings, name, value)
    for name, value in self._kept_options.items():
      setattr(menu.options, name, value)
    SessionFixture.tearDown(self)

  def _clean(self):
    # A flag another test left set would make a script read as already in use.
    for name in settings.TAMPER_SCRIPTS:
      settings.TAMPER_SCRIPTS[name] = False
    settings.WHITESPACES, settings.AUTO_TAMPER, settings.MULTI_ENCODED_PAYLOAD = [settings.SINGLE_WHITESPACE], [], []
    settings.CMD_SUB_PREFIX, settings.CMD_SUB_SUFFIX = settings.NESTING_SUBSTITUTION
    settings.STORED_TAMPER_STATE, settings.REPLAYED_STATE_PRIOR = None, {}
    settings.TARGET_OS = settings.OS.UNIX

  def _store(self, whitespace=" ", auto=(), backticks=False, tamper=None, payload=None):
    menu.options.tamper = tamper
    settings.WHITESPACES, settings.AUTO_TAMPER = [whitespace], list(auto)
    if backticks:
      settings.CMD_SUB_PREFIX = settings.CMD_SUB_SUFFIX = settings.BACKTICK_SUBSTITUTION
    session_handler.import_injection_points(
      self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, payload or self.PAYLOAD, "GET", 0, 0, 0, 0, "1")
    self._clean()
    menu.options.tamper = None

  def _replay(self, row=None):
    row = row or list(session_handler.load_stored_techniques(self.URL, "addr", "GET").values())[0]
    settings.LOAD_SESSION = True
    session_handler.apply_stored_technique(row)
    checks.check_for_stored_tamper(row[10])

  def _scripts(self):
    own = [_ for _ in (menu.options.tamper or "").split(",") if _]
    return sorted(set(own) | set(settings.AUTO_TAMPER))

  def test_a_plain_space_and_dollar_paren_are_replayed_as_they_were(self):
    self._store()
    self._replay()
    self.assertEqual((settings.SINGLE_WHITESPACE, [], "$("), (settings.WHITESPACES[0], self._scripts(), settings.CMD_SUB_PREFIX))

  def test_backticks_left_in_force_without_the_script_are_replayed_without_it(self):
    self._store(backticks=True)
    self._replay()
    self.assertEqual((settings.SINGLE_WHITESPACE, [], "`"), (settings.WHITESPACES[0], self._scripts(), settings.CMD_SUB_PREFIX))

  def test_a_script_commix_reached_for_is_replayed_with_its_whitespace(self):
    self._store(whitespace="${IFS}", auto=("space2ifs",), payload=self.PAYLOAD.replace(" ", "${IFS}"))
    self._replay()
    self.assertEqual(("${IFS}", ["space2ifs"], "$("), (settings.WHITESPACES[0], self._scripts(), settings.CMD_SUB_PREFIX))

  def test_a_whitespace_left_over_before_the_replay_does_not_stand(self):
    self._store()
    settings.WHITESPACES = ["\t"]
    self._replay()
    self.assertEqual(settings.SINGLE_WHITESPACE, settings.WHITESPACES[0])

  def test_a_multiplied_whitespace_is_replayed_exactly(self):
    self._store(whitespace="\t" * 9, auto=("space2htab", "multiplespaces"), payload=self.PAYLOAD.replace(" ", "\t" * 9))
    self._replay()
    self.assertEqual("\t" * 9, settings.WHITESPACES[0])

  def test_the_users_own_script_is_replayed_with_the_space_it_was_found_with(self):
    self._store(tamper="backticks", backticks=True)
    self._replay()
    self.assertEqual((settings.SINGLE_WHITESPACE, ["backticks"], "`"), (settings.WHITESPACES[0], self._scripts(), settings.CMD_SUB_PREFIX))

  def test_a_row_from_before_the_record_is_read_off_the_payload_as_before(self):
    self._store()
    self._replay(tuple(list(session_handler.load_stored_techniques(self.URL, "addr", "GET").values())[0])[:33])
    self.assertEqual(("%20", "`"), (settings.WHITESPACES[0], settings.CMD_SUB_PREFIX))
    self.assertIn("backticks", settings.AUTO_TAMPER)

  def test_a_session_file_from_before_the_record_gets_it_when_written_to(self):
    self._store()
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      columns = [_[1] for _ in conn.execute("PRAGMA table_info(\"" + table + "\");") if _[1] not in ("id", "tamper_state")]
      conn.execute("DROP TABLE \"" + table + "\";")
      conn.execute("CREATE TABLE \"" + table + "\" (id INTEGER PRIMARY KEY, " + ", ".join(_ + " VARCHAR" for _ in columns) + ");")
    self._store(backticks=True)
    self._replay()
    self.assertEqual("`", settings.CMD_SUB_PREFIX)

  def test_the_same_finding_made_another_way_is_a_row_of_its_own(self):
    self._store()
    self._store()
    self._store(backticks=True)
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      table = session_handler.table_name(self.URL) + "_ip"
      self.assertEqual(2, conn.execute("SELECT COUNT(*) FROM \"" + table + "\";").fetchone()[0])

  def test_the_next_parameter_starts_from_what_the_run_had(self):
    self._store(whitespace="${IFS}", auto=("space2ifs",), tamper="nested", payload=self.PAYLOAD.replace(" ", "${IFS}"))
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      table = session_handler.table_name(self.URL) + "_ip"
      conn.execute("UPDATE \"" + table + "\" SET cookie = 'sess=abc', target_os = 'windows', tmp_path = '/tmp/x';")
    self._replay()
    from src.core.controller import controller
    controller.reset_parameter_state()
    self.assertEqual((settings.SINGLE_WHITESPACE, [], "$(", None, None, settings.OS.UNIX, None),
                     (settings.WHITESPACES[0], settings.AUTO_TAMPER, settings.CMD_SUB_PREFIX, menu.options.tamper,
                      menu.options.cookie, settings.TARGET_OS, settings.STORED_TAMPER_STATE))
    self.assertNotEqual("/tmp/x", menu.options.tmp_path)

  def test_what_the_run_learned_on_its_own_is_kept(self):
    self._store()
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      conn.execute("UPDATE \"" + session_handler.table_name(self.URL) + "_ip\" SET target_os = 'None';")
    self._replay()
    settings.TARGET_OS = settings.OS.WINDOWS
    checks.put_back_replayed_state()
    self.assertEqual(settings.OS.WINDOWS, settings.TARGET_OS)

  def test_the_record_written_with_a_finding_leaves_the_runs_own_snapshot_alone(self):
    # The snapshot a technique takes and puts back around a replay is another thing than this record.
    checks.restore_tamper_state(checks.tamper_state())
    self.assertTrue(json.loads(checks.finding_tamper_state()))

  def test_a_finding_made_without_post_data_stores_none_and_announces_none(self):
    menu.options.data = False
    self._store()
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      table = session_handler.table_name(self.URL) + "_ip"
      self.assertEqual("", conn.execute("SELECT data FROM \"" + table + "\";").fetchone()[0])
    self._replay()
    self.assertFalse([_ for _ in self.said if "POST data" in str(_)])

  def test_an_older_sessions_stored_false_is_read_as_no_post_data(self):
    self._store()
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      conn.execute("UPDATE \"" + session_handler.table_name(self.URL) + "_ip\" SET data = 'False';")
    self._replay()
    self.assertFalse([_ for _ in self.said if "POST data" in str(_)])
    self.assertIn(menu.options.data, (None, False))


class ASessionSetAsideGivesNoLevelEither(SessionFixture):
  """
  A cookie finding raises the level a later run on the same target starts at; a run told to set
  the session aside starts at the default, as it does for the target's system.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    self._place = (settings.HTTP_HEADER, settings.INJECTION_PLACE, settings.IS_JSON, settings.IS_XML)
    settings.HTTP_HEADER, settings.INJECTION_PLACE = settings.COOKIE.lower(), settings.COOKIE
    settings.IS_JSON = settings.IS_XML = False
    session_handler.import_injection_points(self.URL, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI, "", ";", True, "k",
                                            "", "", "TAGXYZ", False, "payload", "GET", 0, 0, 0, 0, "1")

  def tearDown(self):
    settings.HTTP_HEADER, settings.INJECTION_PLACE, settings.IS_JSON, settings.IS_XML = self._place
    SessionFixture.tearDown(self)

  def test_the_stored_level_is_read_back(self):
    self.assertEqual(settings.COOKIE_INJECTION_LEVEL, session_handler.applied_levels(self.URL, "GET"))

  def test_ignore_session_starts_at_the_default(self):
    menu.options.ignore_session = True
    self.assertEqual(settings.DEFAULT_INJECTION_LEVEL, session_handler.applied_levels(self.URL, "GET"))

  def test_flush_session_starts_at_the_default(self):
    menu.options.flush_session = True
    self.assertEqual(settings.DEFAULT_INJECTION_LEVEL, session_handler.applied_levels(self.URL, "GET"))


class AResumedTempfileFindingWritesWhereItWasFound(unittest.TestCase):
  """
  A tempfile-based finding made with '--tmp-path' is resumed in that directory: the stored one is
  put back while the finding is applied, so the output file is named after that, not before it.
  """
  class Stop(Exception):
    pass

  def setUp(self):
    from src.core.controller import handler
    from src.core.controller import injector
    self.handler, self.injector = handler, injector
    self._state = (settings.LOAD_SESSION, settings.STORED_TECHNIQUES, settings.TARGET_OS, menu.options.tmp_path,
                   session_handler.apply_stored_technique, session_handler.reapply_testable_value, injector.select_output_filename,
                   settings.TEMPFILE_BASED_STATE, handler._boundary_combinations)
    # One boundary, the one the finding was stored on.
    handler._boundary_combinations = lambda *args, **kwargs: iter([(" ", "", "", ";")])
    technique = settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED
    settings.LOAD_SESSION, settings.STORED_TECHNIQUES, settings.TARGET_OS = True, {technique: ("row",)}, settings.OS.UNIX
    menu.options.tmp_path = None
    self.named = []
    def applied(row, url):
      menu.options.tmp_path = "/var/stored/"
      return (url, technique, settings.INJECTION_TYPE.BLIND, ";", "", "a", "", "", "TAGXYZ", "", "", "GET", 0, 1, 0, 0, "1")
    session_handler.apply_stored_technique = applied
    session_handler.reapply_testable_value = lambda url, vuln_parameter, method, prefix: (url, prefix)
    def named(technique, tmp_path, TAG, prompt=True):
      self.named.append(tmp_path)
      raise self.Stop()
    injector.select_output_filename = named

  def tearDown(self):
    (settings.LOAD_SESSION, settings.STORED_TECHNIQUES, settings.TARGET_OS, menu.options.tmp_path,
     session_handler.apply_stored_technique, session_handler.reapply_testable_value, self.injector.select_output_filename,
     settings.TEMPFILE_BASED_STATE, self.handler._boundary_combinations) = self._state

  def test_the_stored_directory_names_the_file(self):
    with self.assertRaises(self.Stop):
      self.handler.do_time_related_process("http://t/a.php?a=1", 1, "", "GET", 0, settings.INJECTION_TYPE.BLIND,
                                           settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED, "/tmp/")
    self.assertEqual(["/var/stored/"], self.named)

if __name__ == "__main__":
  unittest.main()

class AStoredTechniqueNarrowsOnlyItsOwnParameter(SessionFixture):
  """
  A technique stored for one parameter narrowed every parameter of the URL: one with nothing stored
  was tested with only what another had been found through, and reported not injectable.
  """
  def _store(self, technique, parameter):
    session_handler.import_injection_points(
      self.URL, technique, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, parameter, "", "", "TAG", False, "127.0.0.1;echo TAG;", "GET", 0, 0, 0, 0, "1")

  def test_each_parameter_is_narrowed_to_its_own(self):
    self._store(settings.INJECTION_TECHNIQUE.RESULTS_BASED, "a")
    self._store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, "c")
    self.assertEqual("r", session_handler.applied_techniques(self.URL, "GET", "a"))
    self.assertEqual("b", session_handler.applied_techniques(self.URL, "GET", "c"))
    self.assertEqual("", session_handler.applied_techniques(self.URL, "GET", "b"))
    self.assertEqual("br", "".join(sorted(session_handler.applied_techniques(self.URL, "GET"))))

class AFindingIsResumedOnlyInThePlaceItWasMadeIn(SessionFixture):
  """
  The same name in the address, the body and a cookie is three parameters. Looked up by its name and
  method alone, a finding made in one place stood in for the others: they were reported as resumed and
  never tested, and the sweep at the end kept only one of two findings.
  """
  ADDRESS = "http://t/a.php?addr=127.0.0.1"

  def setUp(self):
    SessionFixture.setUp(self)
    self._saved = (getattr(settings, "INJECTION_PLACE", ""), settings.HTTP_HEADER, menu.options.cookie, settings.LOAD_SESSION)

  def tearDown(self):
    (settings.INJECTION_PLACE, settings.HTTP_HEADER, menu.options.cookie, settings.LOAD_SESSION) = self._saved
    SessionFixture.tearDown(self)

  def _store(self, place, technique=settings.INJECTION_TECHNIQUE.RESULTS_BASED):
    # Written the way each pass writes it: the marker where the parameter is carried.
    url, menu.options.data, menu.options.cookie, settings.HTTP_HEADER = self.ADDRESS, None, None, ""
    if place == settings.HTTPMETHOD.GET:
      url += "INJECT_HERE"
    elif place == settings.HTTPMETHOD.POST:
      menu.options.data = "addr=127.0.0.1INJECT_HERE"
    else:
      menu.options.cookie, settings.HTTP_HEADER = "addr=127.0.0.1INJECT_HERE", settings.COOKIE.lower()
    settings.INJECTION_PLACE = place
    session_handler.import_injection_points(
      url, technique, settings.INJECTION_TYPE.RESULTS_BASED_CI,
      "", ";", True, "addr", "", "", "TAG", False, "127.0.0.1;echo TAG;", "POST", 0, 0, 0, 0, "1")
    menu.options.data, menu.options.cookie, settings.HTTP_HEADER = None, None, ""

  def _resumed(self, place):
    return list(session_handler.load_stored_techniques(self.ADDRESS, "addr", "POST", place).values())

  def _rows(self):
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      return conn.execute("SELECT COUNT(*) FROM \"" + table + "\";").fetchone()[0]

  def test_a_finding_in_the_address_is_not_resumed_for_the_body_or_a_cookie(self):
    self._store(settings.HTTPMETHOD.GET)
    self.assertEqual([], self._resumed(settings.HTTPMETHOD.POST))
    self.assertEqual([], self._resumed(settings.COOKIE))
    self.assertEqual(1, len(self._resumed(settings.HTTPMETHOD.GET)))

  def test_a_finding_in_the_body_is_not_resumed_for_the_address(self):
    self._store(settings.HTTPMETHOD.POST)
    self.assertEqual([], self._resumed(settings.HTTPMETHOD.GET))
    self.assertEqual(1, len(self._resumed(settings.HTTPMETHOD.POST)))

  def test_a_cookie_finding_is_not_resumed_for_the_address(self):
    self._store(settings.COOKIE)
    self.assertEqual([], self._resumed(settings.HTTPMETHOD.GET))
    self.assertEqual(1, len(self._resumed(settings.COOKIE)))

  def test_the_parameter_in_another_place_is_left_to_be_tested(self):
    self._store(settings.COOKIE)
    url, parameter = session_handler.check_stored_injection_points(self.ADDRESS, "addr", "POST", settings.HTTPMETHOD.GET)
    self.assertIs(False, settings.LOAD_SESSION)
    self.assertEqual((self.ADDRESS, "addr"), (url, parameter))

  def test_a_technique_narrows_only_the_place_it_was_found_in(self):
    self._store(settings.HTTPMETHOD.GET, settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    self._store(settings.HTTPMETHOD.POST, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED)
    self.assertEqual("r", session_handler.applied_techniques(self.ADDRESS, "POST", "addr", settings.HTTPMETHOD.GET))
    self.assertEqual("b", session_handler.applied_techniques(self.ADDRESS, "POST", "addr", settings.HTTPMETHOD.POST))

  def test_the_sweep_keeps_the_finding_of_each_place(self):
    self._store(settings.HTTPMETHOD.GET)
    self._store(settings.HTTPMETHOD.POST)
    session_handler.clear(self.URL)
    self.assertEqual(2, self._rows())

  def test_a_discarded_finding_takes_back_only_its_own_place(self):
    self._store(settings.HTTPMETHOD.GET)
    self._store(settings.HTTPMETHOD.POST)
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    point = (settings.INJECTION_TECHNIQUE.RESULTS_BASED, "type", "addr", "payload", "POST", 1, "title")
    session_handler.discard_injection_points(self.ADDRESS, "POST", [point])
    self.assertEqual(1, self._rows())
    self.assertEqual(1, len(self._resumed(settings.HTTPMETHOD.POST)))

  def test_a_removed_output_file_is_marked_for_its_own_place_only(self):
    self._store(settings.HTTPMETHOD.GET, settings.INJECTION_TECHNIQUE.FILE_BASED)
    self._store(settings.HTTPMETHOD.POST, settings.INJECTION_TECHNIQUE.FILE_BASED)
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    session_handler.mark_file_deleted(self.ADDRESS, settings.INJECTION_TECHNIQUE.FILE_BASED, "addr", "POST")
    self.assertTrue(session_handler.check_file_deleted(self.ADDRESS, settings.INJECTION_TECHNIQUE.FILE_BASED, "addr", "POST"))
    settings.INJECTION_PLACE = settings.HTTPMETHOD.POST
    self.assertFalse(session_handler.check_file_deleted(self.ADDRESS, settings.INJECTION_TECHNIQUE.FILE_BASED, "addr", "POST"))

  def test_a_stand_in_is_kept_for_its_own_place(self):
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    session_handler.import_testable_value_status(self.URL, "addr", "POST", "ABC")
    settings.INJECTION_PLACE = settings.HTTPMETHOD.POST
    self.assertIsNone(session_handler.check_stored_testable_value(self.URL, "addr", "POST"))
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    self.assertEqual("ABC", session_handler.check_stored_testable_value(self.URL, "addr", "POST"))

  def test_a_command_answer_is_kept_for_its_own_place(self):
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    session_handler.store_cmd(self.URL, "id", "uid=33(www-data)", "addr")
    settings.INJECTION_PLACE = settings.HTTPMETHOD.POST
    self.assertIsNone(session_handler.export_stored_cmd(self.URL, "id", "addr"))
    settings.INJECTION_PLACE = settings.HTTPMETHOD.GET
    self.assertEqual("uid=33(www-data)", session_handler.export_stored_cmd(self.URL, "id", "addr"))

class AFindingStoredBeforeItsPlaceWasRecordedResumesItsOwnPlace(SessionFixture):
  """
  A session file written before the place was recorded is read by where each row carries the marker:
  a cookie or a header names itself, a parameter is the address's when the address holds the marker.
  """
  OLD_COLUMNS = ("(id INTEGER PRIMARY KEY, url VARCHAR, technique VARCHAR, injection_type VARCHAR, separator VARCHAR, "
                 "shell VARCHAR, vuln_parameter VARCHAR, prefix VARCHAR, suffix VARCHAR, TAG VARCHAR, interpreter VARCHAR, "
                 "payload VARCHAR, http_header VARCHAR, http_request_method VARCHAR, url_time_response INTEGER, "
                 "timesec INTEGER, exec_time INTEGER, output_length INTEGER, is_vulnerable VARCHAR, data VARCHAR, cookie VARCHAR)")

  def setUp(self):
    SessionFixture.setUp(self)
    table = session_handler.table_name(self.URL) + "_ip"
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      conn.execute("CREATE TABLE \"" + table + "\" " + self.OLD_COLUMNS + ";")
      for url, http_header, data, cookie in (("http://t/a.php?addr=127.0.0.1INJECT_HERE", "", "", ""),
                                             ("http://t/a.php", "", "addr=1INJECT_HERE", ""),
                                             ("http://t/a.php", "cookie", "", "addr=2INJECT_HERE")):
        conn.execute("INSERT INTO \"" + table + "\" (url, technique, injection_type, vuln_parameter, payload, http_header, "
                     "http_request_method, data, cookie) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);",
                     (url, settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI, "addr",
                      "payload", http_header, "POST", data, cookie))
      conn.commit()

  def _resumed(self, place):
    return [(row[0], row[18], row[19]) for row in session_handler.load_stored_techniques(self.URL, "addr", "POST", place).values()]

  def test_each_place_resumes_its_own_row(self):
    self.assertEqual([("http://t/a.php?addr=127.0.0.1INJECT_HERE", "", "")], self._resumed(settings.HTTPMETHOD.GET))
    self.assertEqual([("http://t/a.php", "addr=1INJECT_HERE", "")], self._resumed(settings.HTTPMETHOD.POST))
    self.assertEqual([("http://t/a.php", "", "addr=2INJECT_HERE")], self._resumed(settings.COOKIE))
    self.assertEqual([], self._resumed(settings.USER_AGENT))

class ACodeSinkIsResumedInTheLanguageItWasFoundIn(SessionFixture):
  """
  A code sink found through the heuristic's offer was stored without the language it was found in, so a
  later run without '--eval' passed over every stored finding and tested the parameter from the start.
  The language is stored with it and resumed where '--eval' names none, as the findings are.
  """
  def setUp(self):
    SessionFixture.setUp(self)
    import copy
    from src.core.controller import controller
    self.controller = controller
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._grammar = settings.EVAL_GRAMMAR.NAME
    self._options = (menu.options.eval_sink, menu.options.tech)
    menu.options.eval_sink, menu.options.tech = None, ""
    settings.EVAL_SINK_GIVEN, settings.EVAL_SINK_CAPTURED, settings.EVAL_SINK_RESUMED = None, False, None
    settings.VERBOSITY_LEVEL = 0

  def tearDown(self):
    menu.options.eval_sink, menu.options.tech = self._options
    for name, value in self._settings.items():
      setattr(settings, name, value)
    settings.set_eval_grammar(self._grammar)
    SessionFixture.tearDown(self)

  def store(self, technique, injection_type, language="python", parameter="addr"):
    # Found in the query, as the run says where it is testing before anything is stored.
    settings.INJECTION_PLACE, settings.HTTP_HEADER = settings.HTTPMETHOD.GET, ""
    settings.set_eval_grammar(language)
    session_handler.import_injection_points(
      self.URL + settings.INJECT_TAG, technique, injection_type,
      "", ";", True, parameter, "", "", "TAG", False, "payload", "GET", 0, 0, 0, 0, "1")

  def test_the_language_is_stored_with_a_code_sink(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    self.assertEqual("python", session_handler.stored_eval_language(self.URL, "addr", "GET", settings.HTTPMETHOD.GET))

  def test_a_command_injection_finding_stores_no_language(self):
    self.store(settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI)
    self.assertIsNone(session_handler.stored_eval_language(self.URL, "addr", "GET", settings.HTTPMETHOD.GET))

  def test_a_technique_this_run_does_not_test_resumes_no_language(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    menu.options.tech = "t"
    self.assertIsNone(session_handler.stored_eval_language(self.URL, "addr", "GET", settings.HTTPMETHOD.GET))
    menu.options.tech = "b"
    self.assertEqual("python", session_handler.stored_eval_language(self.URL, "addr", "GET", settings.HTTPMETHOD.GET))

  def test_a_run_without_eval_resumes_the_stored_finding_in_its_language(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    settings.set_eval_grammar("php")
    self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "addr", "GET", settings.HTTPMETHOD.GET)
    self.assertTrue(settings.LOAD_SESSION)
    self.assertEqual("python", settings.EVAL_GRAMMAR.NAME)
    self.assertIn(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.STORED_TECHNIQUES)
    # Kept through the parameter's own reset, which runs after the lookup.
    self.controller.reset_parameter_state()
    self.assertEqual("python", menu.options.eval_sink)

  def likely_resume(self):
    saved, menu.options.session_file = menu.options.session_file, settings.SESSION_FILE
    try:
      return session_handler.has_any_stored_technique(self.URL + settings.INJECT_TAG, "GET")
    finally:
      menu.options.session_file = saved

  def test_a_stored_code_sink_makes_a_run_without_eval_a_likely_resume(self):
    # Said before any parameter is looked at, so the page-stability sample a resume does not need is not taken.
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    self.assertTrue(self.likely_resume())

  def test_a_stored_code_sink_is_no_likely_resume_for_a_technique_this_run_skips(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    menu.options.tech = "t"
    self.assertFalse(self.likely_resume())

  def test_a_stored_command_finding_is_no_likely_resume_for_a_run_given_eval(self):
    self.store(settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TYPE.RESULTS_BASED_CI)
    menu.options.eval_sink = "php"
    self.assertFalse(self.likely_resume())

  def _given(self, language, answer):
    from unittest import mock
    menu.options.eval_sink = language
    with mock.patch("src.core.controller.controller.common.read_input", return_value=answer) as asked:
      self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "addr", "GET", settings.HTTPMETHOD.GET)
    self.controller.reset_parameter_state()
    return asked

  def test_an_eval_forced_over_the_stored_language_is_not_replaced(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    asked = self._given("ruby", "y")
    self.assertEqual(1, asked.call_count)
    self.assertEqual("ruby", menu.options.eval_sink)
    self.assertIsNone(settings.EVAL_SINK_RESUMED)
    # What was found in the other language is not resumed for it.
    self.assertEqual({}, settings.STORED_TECHNIQUES)

  def test_an_eval_not_forced_over_the_stored_language_gives_way_to_it(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    asked = self._given("ruby", "n")
    self.assertEqual(1, asked.call_count)
    self.assertIn("'python'", asked.call_args[0][0])
    self.assertEqual("python", menu.options.eval_sink)
    self.assertIn(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.STORED_TECHNIQUES)

  def test_an_eval_naming_the_stored_language_or_all_asks_nothing(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    for language in ("python", settings.EVAL_ALL_LANGUAGES):
      settings.EVAL_SINK_CAPTURED = False
      self.assertEqual(0, self._given(language, "n").call_count)
      self.assertEqual(language, menu.options.eval_sink)

  def test_the_next_parameter_is_tested_as_the_run_was_given(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "addr", "GET", settings.HTTPMETHOD.GET)
    self.controller.reset_parameter_state()
    self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "other", "GET", settings.HTTPMETHOD.GET)
    self.controller.reset_parameter_state()
    self.assertIsNone(menu.options.eval_sink)

  def both(self, command_technique=None):
    # One parameter reaching a shell and an evaluated language: a command and a code finding kept side by side.
    self.store(command_technique or settings.INJECTION_TECHNIQUE.TIME_BASED, settings.INJECTION_TYPE.BLIND)
    self.store(settings.INJECTION_TECHNIQUE.TIME_BASED, settings.INJECTION_TYPE.BLIND_CE)

  def resumed_type(self):
    row = settings.STORED_TECHNIQUES.get(settings.INJECTION_TECHNIQUE.TIME_BASED)
    return row[2] if row else None

  def test_a_run_without_eval_resumes_the_command_finding_kept_beside_a_code_one(self):
    self.both()
    self.assertEqual("python", session_handler.stored_eval_language(self.URL, "addr", "GET", settings.HTTPMETHOD.GET))
    self.assertIsNone(session_handler.stored_eval_language(self.URL, "addr", "GET", settings.HTTPMETHOD.GET, unless_command=True))
    self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "addr", "GET", settings.HTTPMETHOD.GET)
    self.assertIsNone(settings.EVAL_SINK_RESUMED)
    self.assertFalse(menu.options.eval_sink)
    self.assertEqual(settings.INJECTION_TYPE.BLIND, self.resumed_type())

  def test_a_run_given_eval_resumes_the_code_finding_kept_beside_a_command_one(self):
    self.both()
    self.assertEqual(0, self._given("python", "n").call_count)
    self.assertEqual(settings.INJECTION_TYPE.BLIND_CE, self.resumed_type())

  def test_a_command_finding_for_a_technique_this_run_skips_leaves_the_code_one(self):
    self.both(settings.INJECTION_TECHNIQUE.RESULTS_BASED)
    menu.options.tech = "t"
    self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "addr", "GET", settings.HTTPMETHOD.GET)
    self.assertEqual("python", settings.EVAL_SINK_RESUMED)
    self.assertEqual(settings.INJECTION_TYPE.BLIND_CE, self.resumed_type())

  def test_a_finding_stored_without_a_language_is_tested_again_as_before(self):
    self.store(settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TYPE.BLIND_CE)
    with sqlite3.connect(settings.SESSION_FILE) as conn:
      conn.execute("UPDATE \"" + session_handler.table_name(self.URL) + "_ip\" SET eval_language = '';")
      conn.commit()
    self.controller.check_for_stored_sessions(self.URL + settings.INJECT_TAG, "addr", "GET", settings.HTTPMETHOD.GET)
    self.assertFalse(settings.LOAD_SESSION)
    self.assertIsNone(menu.options.eval_sink)

class AnOutputFileWrittenAgainIsDeletedAgain(SessionFixture):
  """
  A deletion recorded by one run was trusted by the next even after that run wrote the file again,
  so a resumed finding, or one found again with '--ignore-session', left its output file on the
  target and said it was already gone.
  """
  ADDRESS = "http://t/a.php"
  BODIES = {"json": '{"addr":"127.0.0.1' + settings.INJECT_TAG + '","name":"x"}',
            "xml": "<root><addr>127.0.0.1" + settings.INJECT_TAG + "</addr><count>4</count></root>"}

  def setUp(self):
    SessionFixture.setUp(self)
    from unittest import mock
    from src.core.requests import requests
    self._saved = (getattr(settings, "INJECTION_PLACE", ""), settings.HTTP_HEADER, settings.IS_JSON, settings.IS_XML, settings.LEFTOVER_FILES[:])
    self.sent = []
    self.served = False
    def perform_injection(prefix, suffix, whitespace, payload, vuln_parameter, http_request_method, url):
      self.sent.append(payload)
      return None, vuln_parameter, payload, prefix, suffix
    for patch in (mock.patch.object(requests, "perform_injection", perform_injection),
                  mock.patch.object(checks, "output_file_still_served", lambda: self.served),
                  mock.patch.object(checks, "temp_file_left", lambda *args: self.served)):
      patch.start()
      self.addCleanup(patch.stop)

  def tearDown(self):
    (settings.INJECTION_PLACE, settings.HTTP_HEADER, settings.IS_JSON, settings.IS_XML, settings.LEFTOVER_FILES[:]) = self._saved
    SessionFixture.tearDown(self)

  def _found(self, kind, tag, technique=settings.INJECTION_TECHNIQUE.FILE_BASED):
    settings.IS_JSON, settings.IS_XML = kind == "json", kind == "xml"
    settings.INJECTION_PLACE, settings.HTTP_HEADER = settings.HTTPMETHOD.POST, ""
    menu.options.data = self.BODIES[kind]
    session_handler.import_injection_points(self.ADDRESS, technique, settings.INJECTION_TYPE.BLIND, "", ";", True, "addr",
                                            "", "", tag, False, "payload", "POST", 0, 0, 0, 0, "1")
    return tag + ".txt"

  def _command(self, name, technique=settings.INJECTION_TECHNIQUE.FILE_BASED):
    from src.core.techniques.file_based import fb_injector
    fb_injector.injection(";", name[:-4], "echo PAIRX", "", "", " ", "POST", self.ADDRESS, "addr", name, None, "", technique)

  def _cleanup(self, name, technique=settings.INJECTION_TECHNIQUE.FILE_BASED):
    from src.core.controller import handler
    sent, said = len(self.sent), len(self.said)
    handler.delete_previous_shell(";", name[:-4], "", "", " ", "POST", self.ADDRESS, "addr", name, None, "", technique)
    deleted = [_ for _ in self.sent[sent:] if name in _]
    already = any("already deleted" in str(_) for _ in self.said[said:])
    return len(deleted), already

  def _lifecycle(self, kind):
    name = self._found(kind, "ABCDEF")
    self.assertEqual((1, False), self._cleanup(name))
    # Resumed and given a command: the file is there again, so it is deleted again, every time.
    for _ in range(3):
      self._command(name)
      self.assertEqual((1, False), self._cleanup(name))
    # Resumed without a command: nothing wrote the file, so the recorded deletion still holds.
    self.assertEqual((0, True), self._cleanup(name))

  def test_a_resumed_json_finding_deletes_the_file_it_wrote_again(self):
    self._lifecycle("json")

  def test_a_resumed_xml_finding_deletes_the_file_it_wrote_again(self):
    self._lifecycle("xml")

  def test_a_finding_made_again_over_a_deleted_one_deletes_its_own_file(self):
    self.assertEqual((1, False), self._cleanup(self._found("json", "ABCDEF")))
    self.assertEqual((1, False), self._cleanup(self._found("json", "GHIJKL")))

  def test_a_delete_that_did_not_take_is_tried_again(self):
    name = self._found("xml", "ABCDEF")
    self._cleanup(name)
    self._command(name)
    self.served = True
    self.assertEqual((1, False), self._cleanup(name))
    self.served = False
    self.assertEqual((1, False), self._cleanup(name))
    self.assertTrue(session_handler.check_file_deleted(self.ADDRESS, settings.INJECTION_TECHNIQUE.FILE_BASED, "addr", "POST"))

  def test_a_tempfile_command_counts_as_writing_its_file(self):
    from unittest import mock
    from src.core.controller import injector
    technique = settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED
    name = self._found("json", "ABCDEF", technique)
    self.assertEqual((1, False), self._cleanup(name, technique))
    class Sent(Exception):
      pass
    def sent():
      raise Sent()
    # Stopped where the first request would go out: the file is written from there on.
    with mock.patch.object(checks, "time_related_attaks_msg", sent):
      with self.assertRaises(Sent):
        injector.time_related_injection(";", 10, "ABCDEF", "echo PAIRX", "", "", " ", 1, "POST", self.ADDRESS, "addr", name, None, "", 0, technique)
    self.assertEqual((1, False), self._cleanup(name, technique))

  def test_a_tempfile_command_read_through_the_page_counts_as_writing_its_file(self):
    from unittest import mock
    from src.core.techniques.tempfile_based import tfb_handler
    technique = settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED
    name = self._found("xml", "ABCDEF", technique)
    self.assertEqual((1, False), self._cleanup(name, technique))
    class Sent(Exception):
      pass
    def sent(*args):
      raise Sent()
    # Stopped where the oracle is calibrated, which writes the file before the command does.
    with mock.patch.object(tfb_handler, "_oracle_eligible", lambda separator: True), mock.patch.object(tfb_handler, "_channel_for", sent):
      with self.assertRaises(Sent):
        tfb_handler.oracle_extract(";", "", "", " ", "POST", self.ADDRESS, "addr", name, "ABCDEF", "echo PAIRX")
    self.assertEqual((1, False), self._cleanup(name, technique))

  def test_a_finding_of_a_technique_without_a_file_leaves_the_record_alone(self):
    self._found("json", "ABCDEF")
    session_handler.mark_file_deleted(self.ADDRESS, settings.INJECTION_TECHNIQUE.FILE_BASED, "addr", "POST")
    session_handler.mark_file_written(self.ADDRESS, settings.INJECTION_TECHNIQUE.RESULTS_BASED, "addr", "POST")
    self.assertTrue(session_handler.check_file_deleted(self.ADDRESS, settings.INJECTION_TECHNIQUE.FILE_BASED, "addr", "POST"))

class ACorruptSessionFileIsReplacedWhenFlushed(SessionFixture):
  """
  '--flush-session' only emptied the tables of the session file, so a file that was not a session at
  all could not be flushed: the run went on with it, failed at the first finding it stored, and told
  the user to flush the session - the switch that had just failed.
  """
  def test_a_corrupt_file_is_removed_and_a_new_one_works(self):
    with open(settings.SESSION_FILE, "wb") as f:
      f.write(os.urandom(4096))
    session_handler.flush()
    with session_handler._session_connection() as conn:
      conn.execute("CREATE TABLE t (a TEXT)")
      conn.commit()
    self.assertEqual(0o600, os.stat(settings.SESSION_FILE).st_mode & 0o777)
    self.assertIn("so it was removed and a new one is started", settings.strip_ansi_codes("".join(self.said)))

  def test_a_session_file_that_reads_is_flushed_and_kept(self):
    with session_handler._session_connection() as conn:
      conn.execute("CREATE TABLE t (a TEXT)")
      conn.commit()
    session_handler.flush()
    self.assertTrue(os.path.isfile(settings.SESSION_FILE))
    self.assertNotIn("removed", settings.strip_ansi_codes("".join(self.said)))
