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

import io
import sys
import unittest

from src.utils import settings
from src.core import options
from src.core.requests import tor
from src.core.requests import proxy
from src.core.parse import cmdline as menu

OPTIONS_STATE = ("url", "cdel", "pdel", "tor", "tor_port", "tor_type", "proxy", "ignore_proxy",
                 "check_tor", "failed_tries")

class _AValidatedRun(unittest.TestCase):
  """
  What the options say, read the way a run reads them before a target is contacted - with the Tor
  lookup stood down, since a test that reaches for a local service is a broken test.
  """
  def setUp(self):
    self._options = {name: getattr(menu.options, name, None) for name in OPTIONS_STATE}
    self._printed = []
    self._print = settings.print_data_to_stdout
    self._tor = (tor.set_proxy_settings, tor.do_check)
    # Read back further down for the inject tag, and a bare one is a run with nothing asked of it.
    self._argv = list(sys.argv)
    sys.argv = ["commix.py", "-u", "http://t/a.php?addr=1"]
    settings.print_data_to_stdout = lambda text: self._printed.append(str(text))
    tor.set_proxy_settings = lambda *args, **kwargs: None
    tor.do_check = lambda *args, **kwargs: None
    menu.options.url = "http://t/a.php?addr=1"
    menu.options.cdel = None
    menu.options.pdel = None
    menu.options.tor = False
    menu.options.tor_port = False
    menu.options.tor_type = None
    menu.options.proxy = None
    menu.options.ignore_proxy = False
    menu.options.check_tor = False
    menu.options.failed_tries = None

  def tearDown(self):
    settings.print_data_to_stdout = self._print
    tor.set_proxy_settings, tor.do_check = self._tor
    sys.argv = self._argv
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def refused(self):
    self.assertRaises(SystemExit, options.validate)
    return "".join(self._printed)

class ADelimiterIsOneCharacter(_AValidatedRun):
  """
  A longer one splits the cookie where nothing asked it to, and every parameter behind the first
  one is then reported as absent rather than as split wrong.
  """
  def test_a_longer_one_is_refused_by_name(self):
    menu.options.cdel = "||"
    self.assertIn("'--cookie-del'", self.refused())

  def test_one_character_is_what_it_asks_for(self):
    menu.options.cdel = ";"
    options.validate()
    self.assertEqual(";", menu.options.cdel)

  def test_an_escape_counts_as_the_character_it_stands_for(self):
    # Written as an escape where the shell would otherwise eat the character itself, so what
    # arrives is two characters standing for one.
    menu.options.cdel = "\\n"
    options.validate()
    self.assertEqual("\n", menu.options.cdel)

class AWaitTooShortToBelieveIsRaised(_AValidatedRun):
  """
  Under it, a target that is merely slow cannot be told from one that is not answering, and every
  technique reading that silence reports a parameter as not injectable for a reason that was never
  the target's. Raised rather than refused: the run was asked to go faster, not to go wrong.
  """
  def setUp(self):
    _AValidatedRun.setUp(self)
    self._timeout = menu.options.timeout

  def tearDown(self):
    menu.options.timeout = self._timeout
    _AValidatedRun.tearDown(self)

  def test_a_wait_under_the_floor_is_raised_to_it_and_said_so(self):
    menu.options.timeout = 1
    options.validate()
    self.assertEqual(settings.MIN_SAFE_TIMEOUT, menu.options.timeout)
    self.assertIn("'--timeout'", "".join(self._printed))

  def test_the_floor_is_carried_to_what_the_requests_are_made_with(self):
    menu.options.timeout = 1
    options.validate()
    self.assertEqual(settings.MIN_SAFE_TIMEOUT, settings.TIMEOUT)

  def test_a_wait_above_the_floor_is_left_as_it_was_given(self):
    menu.options.timeout = 12
    options.validate()
    self.assertEqual(12, menu.options.timeout)
    self.assertNotIn("'--timeout'", "".join(self._printed))

  def test_a_wait_of_less_than_nothing_is_still_the_users_to_correct(self):
    menu.options.timeout = -1
    self.assertIn("'--timeout'", self.refused())

class APaceCanBeAFractionOfASecond(unittest.TestCase):
  """
  Rounded down to whole seconds, a pace of less than one was a pace of none at all - and the only
  way left to ask for a fraction was to ask for a random one through '--jitter', which is the
  variation on a pace rather than the pace itself.
  """
  def test_the_pace_and_the_wait_are_both_read_as_fractions(self):
    for option in ("--delay", "--timeout"):
      self.assertEqual("float", menu.parser.get_option(option).type,
                       option + " cannot be given a fraction")

  def test_the_variation_on_a_pace_was_already_one(self):
    self.assertEqual("float", menu.parser.get_option("--jitter").type)

class ANumberThatCannotMeanWhatItSaysIsRefused(_AValidatedRun):
  """
  Left to run, a count of less than one reaches the loop it bounds and stops it before its first
  turn - and what is reported is a target that answered nothing rather than a value that could
  never have been asked for.
  """
  def test_a_count_of_none_is_refused_by_name(self):
    menu.options.failed_tries = 0
    self.assertIn("'--failed-tries'", self.refused())

  def test_a_negative_count_is_refused_too(self):
    menu.options.failed_tries = -1
    self.assertIn("'--failed-tries'", self.refused())

  def test_a_count_of_one_is_what_it_asks_for(self):
    menu.options.failed_tries = 1
    options.validate()
    self.assertEqual(1, menu.options.failed_tries)

class APortIsANumberInARange(_AValidatedRun):
  """
  The lookup is handed the value as a number, so one that is not a number reaches it as an error
  of a kind it does not answer for, and one past the range as a Tor that is not listening.
  """
  def test_a_value_that_is_not_a_number_is_refused_by_name(self):
    menu.options.tor, menu.options.tor_port = True, "abc"
    self.assertIn("'--tor-port'", self.refused())

  def test_a_value_past_the_range_is_refused_by_name(self):
    menu.options.tor, menu.options.tor_port = True, "99999"
    self.assertIn("'--tor-port'", self.refused())

  def test_a_port_is_handed_on_as_a_number(self):
    menu.options.tor, menu.options.tor_port = True, "9050"
    options.validate()
    self.assertEqual(9050, menu.options.tor_port)

  def test_it_is_refused_without_the_switch_that_reads_it(self):
    menu.options.tor_port = "9050"
    self.assertIn("'--tor-port'", self.refused())

class _AProfile(unittest.TestCase):
  """
  A profile written to a directory of its own, and read the way a run reads one.
  """
  def setUp(self):
    import tempfile
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda *args: None
    self.directory = tempfile.mkdtemp(prefix="commix-profile-")

  def tearDown(self):
    import shutil
    settings.print_data_to_stdout = self._print
    shutil.rmtree(self.directory, ignore_errors=True)

  def _write(self, name, data):
    import os
    path = os.path.join(self.directory, name)
    with open(path, "wb") as handle:
      handle.write(data)
    return path

  # A run of its own, so that what the command line is and which locale it runs under are its alone.
  def _probe(self, source, profile, env=None):
    import os, subprocess
    probe = self._write("probe.py", source.encode("utf-8"))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return subprocess.check_output([sys.executable, "-I", "-X", "utf8=0", probe, profile, root], env=env,
                                   stderr=subprocess.STDOUT).decode("utf-8", "replace")

class AValueGivenOnTheCommandLineOutranksTheProfile(_AProfile):
  """
  An option counted as given on the command line only where its value was not the default, so
  '--delay=0' or '-v 0' beside a profile naming another value ran with the profile's.
  """
  PROBE = ("import sys\n"
           "sys.path.insert(0, sys.argv[2])\n"
           "sys.argv = ['commix.py', '-c', sys.argv[1], '--delay=0', '-u', 'http://t/?a=1']\n"
           "from src.core.parse import cmdline\n"
           "print('DELAY', cmdline.options.delay)\n")

  def setUp(self):
    super(AValueGivenOnTheCommandLineOutranksTheProfile, self).setUp()
    self.profile = self._write("profile.ini", b"[Request]\ndelay = 2\ntimeout = 50\nretries = 7\n\n[General]\nverbose = 3\n")

  def _loaded(self, *args):
    from src.core.parse import configfile
    values = menu.parser.parse_args(list(args))[0]
    configfile.load(menu.parser, values, self.profile, configfile.given(menu.parser, args))
    return values

  def test_a_default_value_given_outright(self):
    values = self._loaded("--delay=0", "-v", "0", "--timeout=30", "--retries=3", "-u", "http://t/?a=1")
    self.assertEqual((0, 0, 30, 3), (values.delay, values.verbose, values.timeout, values.retries))

  def test_what_the_command_line_leaves_alone_comes_from_the_profile(self):
    values = self._loaded("-u", "http://t/?a=1")
    self.assertEqual((2, 3, 50, 7), (values.delay, values.verbose, values.timeout, values.retries))

  def test_only_the_options_named_count_as_given(self):
    from src.core.parse import configfile
    self.assertEqual(set(["delay", "url"]), configfile.given(menu.parser, ["--delay=0", "-u", "http://t/?a=1"]))

  def test_a_run_started_with_both(self):
    said = self._probe(self.PROBE, self.profile)
    self.assertEqual(["DELAY 0.0"], [_ for _ in said.splitlines() if _.startswith("DELAY")], said)

class AProfileIsReadAsTheUTF8ItIsWrittenIn(_AProfile):
  """
  A profile is written in UTF-8 and was read back in whatever the locale names, so a value beyond
  ASCII came back changed or ended the run, a file an editor had marked as UTF-8 was refused, and
  one in another encoding ended the run on a traceback.
  """
  PROBE = ("import sys, io, contextlib\n"
           "path = sys.argv[1]\n"
           "sys.path.insert(0, sys.argv[2])\n"
           "sys.argv = ['commix.py', '--batch']\n"
           "with contextlib.redirect_stdout(io.StringIO()):\n"
           "  from src.core.parse import cmdline, configfile\n"
           "  values = cmdline.parser.get_default_values()\n"
           "  configfile.load(cmdline.parser, values, path)\n"
           "print('COOKIE', ascii(values.cookie))\n")

  def _read(self, data):
    from src.core.parse import configfile
    values = menu.parser.get_default_values()
    configfile.load(menu.parser, values, self._write("read.ini", data))
    return values

  def test_a_value_beyond_ascii_under_an_ascii_locale(self):
    import os
    env = dict(os.environ, LC_ALL="C", LANG="C", PYTHONIOENCODING="utf-8")
    env.pop("PYTHONUTF8", None)
    profile = self._write("read.ini", u"[Request]\ncookie = s=caf\u00e9\n".encode("utf-8"))
    said = self._probe(self.PROBE, profile, env)
    self.assertEqual(["COOKIE 's=caf\\xe9'"], [_ for _ in said.splitlines() if _.startswith("COOKIE")], said)

  def test_a_file_marked_as_utf8(self):
    self.assertEqual(2, self._read(b"\xef\xbb\xbf[Request]\ndelay = 2\n").delay)

  def test_a_file_in_another_encoding_is_said_to_be_unreadable(self):
    said = []
    settings.print_data_to_stdout = said.append
    with self.assertRaises(SystemExit):
      self._read(u"[Request]\ncookie = s=caf\u00e9\n".encode("latin-1"))
    self.assertIn("Unable to read the configuration file", "".join(said))

if __name__ == '__main__':
  unittest.main()

# eof

class ATargetThatFailedIsSaidSo(unittest.TestCase):
  def setUp(self):
    self._out = settings.print_data_to_stdout
    self.said = []
    settings.print_data_to_stdout = self.said.append

  def tearDown(self):
    settings.print_data_to_stdout = self._out

  def _failed(self, error):
    from src.core import main
    try:
      raise error
    except BaseException:
      main.target_failed("http://t/a.php")

  def test_an_unexpected_error_is_named_with_its_target(self):
    self._failed(TypeError("boom"))
    self.assertEqual(1, len(self.said))
    self.assertIn("http://t/a.php", self.said[0])
    self.assertIn("TypeError", self.said[0])

  def test_a_target_skipped_on_purpose_says_nothing_more(self):
    self._failed(SystemExit(1))
    self._failed(settings.NextTargetException())
    self.assertEqual([], self.said)

class ATargetLineWithoutASchemeKeepsItsHost(unittest.TestCase):
  """
  A line of a targets list (or of piped output) names the host the payloads go to, so a line
  without a scheme is taken whole - never from its middle, which would be another host.
  """
  def setUp(self):
    self._scope = menu.options.scope
    menu.options.scope = None

  def tearDown(self):
    menu.options.scope = self._scope

  def _target(self, line):
    from src.core import main
    return main.parse_target_line(line + "\n")

  def test_a_host_with_a_hyphen_or_a_subdomain_is_kept_whole(self):
    for line in ("my-host.test/p?a=1", "evil-example.com/x.php?a=1", "www.site.test/page.php?id=1",
                 "xn--bcher-kva.test/p?a=1", "site.test?a=1"):
      self.assertEqual(line, self._target(line))

  def test_an_address_or_a_port_is_kept(self):
    for line in ("127.0.0.1:9/p?a=1", "10.0.0.1/p?a=1", "localhost:9/p?a=1", "site.test:8080/a-b/c.d.php?x=1&y=2"):
      self.assertEqual(line, self._target(line))

  def test_a_line_naming_no_target_is_dropped(self):
    for line in ("just some text", "host.test/nopath", "what?yes", "v1.2?x"):
      self.assertIsNone(self._target(line))

  def test_a_target_is_still_found_among_other_words(self):
    self.assertEqual("www.site.test/p?a=1", self._target("[200] www.site.test/p?a=1 [title]"))
    self.assertEqual("http://x.test/?a=1", self._target("GET http://x.test/?a=1 HTTP/1.1"))
    self.assertEqual("http://q.test/?a=1", self._target("\"http://q.test/?a=1\""))
    self.assertEqual("http://u.test/p?a=1&next=www.v.test/q?b=2", self._target("http://u.test/p?a=1&next=www.v.test/q?b=2"))

  def test_the_scope_still_applies(self):
    menu.options.scope = r"allowed\.test"
    self.assertIsNone(self._target("other.test/p?a=1"))
    self.assertEqual("allowed.test/p?a=1", self._target("allowed.test/p?a=1"))

class TheRequestFileIsReadAsWritten(unittest.TestCase):
  def _target(self, text):
    from src.core.parse import request as parser
    return parser._parse_request(text, "request.txt")

  def test_the_port_a_request_was_made_to_names_the_scheme(self):
    target = self._target("GET /a.php?x=1 HTTP/1.1\nHost: example.com:443\n\n")
    self.assertTrue(target["url"].startswith("https://"))

  def test_a_path_is_reached_at_the_host_even_where_its_query_names_that_host(self):
    for host in ("example.com", "example.com:8080"):
      target = self._target("GET /a.php?back=http://" + host + "/home&x=1 HTTP/1.1\nHost: " + host + "\n\n")
      self.assertEqual("http://" + host + "/a.php?back=http://" + host + "/home&x=1", target["url"])

  def test_a_line_naming_its_own_address_is_kept_as_written(self):
    target = self._target("GET http://other.example/a.php?x=1 HTTP/1.1\nHost: example.com\n\n")
    self.assertEqual("http://other.example/a.php?x=1", target["url"])

  def test_a_har_entry_naming_its_host_in_the_query_is_reached_there(self):
    import json
    from src.core.parse import request as parser
    entry = {"request": {"method": "GET", "url": "http://example.com/a.php?back=http://example.com/home&x=1", "headers": [], "queryString": []}}
    text = parser._split_requests(json.dumps({"log": {"entries": [entry]}}))[0]
    self.assertEqual("http://example.com/a.php?back=http://example.com/home&x=1", self._target(text)["url"])

  def test_a_scheme_named_without_credentials_is_not_an_error(self):
    target = self._target("GET /a.php?x=1 HTTP/1.1\nHost: example.com\nAuthorization: Basic\n\n")
    self.assertIsNone(target["auth_cred"])

  def test_a_number_is_sent_the_way_it_was_written(self):
    body = '{"a": 1.10, "b": [1e3, 2]}'
    target = self._target("POST /a.php HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n" + body)
    self.assertEqual(body, target["data"])

  def test_a_body_that_repeats_a_key_is_left_as_it_was_written(self):
    body = '{"a": 1, "a": 2}'
    target = self._target("POST /a.php HTTP/1.1\nHost: example.com\nContent-Type: application/json\n\n" + body)
    self.assertEqual(body, target["data"])

class AFileThatHoldsSecretsIsTheOwnersAlone(unittest.TestCase):
  def test_the_saved_options_are_not_readable_by_others(self):
    import os, stat, tempfile
    from src.core.parse import configfile
    from src.core.parse import cmdline
    path = os.path.join(tempfile.mkdtemp(prefix="commix-save-"), "saved.conf")
    out = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda *args: None
    try:
      configfile.save(menu.parser, menu.options, path)
    finally:
      settings.print_data_to_stdout = out
    self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
    # An existing, looser file is tightened as well.
    os.chmod(path, 0o644)
    settings.print_data_to_stdout = lambda *args: None
    try:
      configfile.save(menu.parser, menu.options, path)
    finally:
      settings.print_data_to_stdout = out
    self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))

class TheParameterDelimiterSplitsTheQueryAndTheBodyAlike(unittest.TestCase):
  """
  Named with '--param-del', the character splits every place it appears in - a query given beside
  a body included, whose second parameter was otherwise never one of its own.
  """
  def setUp(self):
    self._state = (menu.options.pdel, menu.options.data, settings.CRAWLING, settings.URL_PARAM_DELIMITER, settings.POST_DATA_PARAM_DELIMITER)

  def tearDown(self):
    (menu.options.pdel, menu.options.data, settings.CRAWLING, settings.URL_PARAM_DELIMITER, settings.POST_DATA_PARAM_DELIMITER) = self._state

  def _delimiters(self, url, data):
    from src.core import main
    menu.options.pdel, menu.options.data, settings.CRAWLING = ";", data, False
    settings.URL_PARAM_DELIMITER = settings.POST_DATA_PARAM_DELIMITER = "&"
    main.set_parameter_delimiters(url)
    return settings.URL_PARAM_DELIMITER, settings.POST_DATA_PARAM_DELIMITER

  def test_the_query_beside_a_body(self):
    self.assertEqual((";", "&"), self._delimiters("http://t/?a=1;b=2", "c=3"))

  def test_both(self):
    self.assertEqual((";", ";"), self._delimiters("http://t/?a=1;b=2", "c=3;d=4"))

  def test_the_query_alone(self):
    self.assertEqual((";", "&"), self._delimiters("http://t/?a=1;b=2", None))

  def test_where_it_is_not_found_nothing_changes(self):
    self.assertEqual(("&", ";"), self._delimiters("http://t/?a=1&b=2", "c=3;d=4"))

class TheTorCheckTrustsOnlyTheNetworksOwnWord(unittest.TestCase):
  """
  '--check-tor' asks the Tor project's own page whether the request came through Tor, and goes on
  only on a plain yes - a no, a page that is not the answer, or no answer at all ends the run.
  """
  def setUp(self):
    self._saved = (proxy.use_proxy, settings.print_data_to_stdout, menu.options.check_tor, menu.options.offline)
    self.printed, self.asked = [], []
    settings.print_data_to_stdout = lambda text: self.printed.append(str(text))
    menu.options.check_tor, menu.options.offline = True, False

  def tearDown(self):
    proxy.use_proxy, settings.print_data_to_stdout, menu.options.check_tor, menu.options.offline = self._saved

  def answer(self, body):
    def use_proxy(request):
      self.asked.append(request.get_full_url())
      if isinstance(body, Exception):
        raise body
      return io.BytesIO(body)
    proxy.use_proxy = use_proxy

  def refused(self):
    with self.assertRaises(SystemExit) as raised:
      tor.do_check()
    self.assertEqual(settings.EXIT_FAILURE, raised.exception.code)
    return "".join(self.printed)

  def test_a_yes_lets_the_run_go_on(self):
    self.answer(b'{"IsTor":true,"IP":"127.0.0.1"}')
    tor.do_check()
    self.assertEqual([settings.CHECK_TOR_API_PAGE], self.asked)
    self.assertNotIn("not properly set", "".join(self.printed))

  def test_a_no_ends_the_run(self):
    self.answer(b'{"IsTor":false,"IP":"127.0.0.1"}')
    self.assertIn("not properly set", self.refused())

  def test_a_page_that_is_not_the_answer_ends_the_run(self):
    self.answer(b"<html>proxy error</html>")
    self.assertIn("not properly set", self.refused())

  def test_no_answer_ends_the_run(self):
    self.answer(IOError("refused"))
    self.assertIn("not properly set", self.refused())

  def test_an_offline_run_asks_nothing(self):
    menu.options.offline = True
    self.answer(b'{"IsTor":true}')
    self.assertIn("while offline", self.refused())
    self.assertEqual([], self.asked)

  def test_nothing_is_asked_unless_the_switch_is_given(self):
    menu.options.check_tor = False
    self.answer(b'{"IsTor":false}')
    tor.do_check()
    self.assertEqual([], self.asked)


class TorRaisesTheDelayOnlyWhereNoneWasGiven(_AValidatedRun):
  """
  '--tor' doubles the delay only where no '--time-sec' was given, as the reference does: a value
  given by hand is the one that was meant. That nothing but a time-related technique waits on the
  delay is shown on a whole run, in the synthetic tests.
  """
  def setUp(self):
    super(TorRaisesTheDelayOnlyWhereNoneWasGiven, self).setUp()
    self._delay = (settings.TIMESEC, menu.options.timesec, settings.USER_APPLIED_TIMESEC)
    settings.TIMESEC = menu.options.timesec = 0

  def tearDown(self):
    settings.TIMESEC, menu.options.timesec, settings.USER_APPLIED_TIMESEC = self._delay
    super(TorRaisesTheDelayOnlyWhereNoneWasGiven, self).tearDown()

  def test_tor_raises_the_delay_when_none_was_given(self):
    menu.options.tor = True
    settings.USER_APPLIED_TIMESEC = False
    options.validate()
    self.assertEqual(settings.MIN_SAFE_TIMESEC * 2, settings.TIMESEC)
    self.assertTrue(any("'--tor'" in _ for _ in self._printed))

  def test_tor_keeps_a_delay_given_by_hand(self):
    menu.options.tor = True
    settings.USER_APPLIED_TIMESEC = True
    menu.options.timesec = settings.TIMESEC = 7
    options.validate()
    self.assertEqual(7, settings.TIMESEC)
    self.assertFalse(any("'--tor'" in _ for _ in self._printed))
