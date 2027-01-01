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

import sys
import os
import subprocess
import unittest

from src.utils import settings
from src.core.controller import checks
from src.core.parse import cmdline as menu

SETTINGS_STATE = ("TESTABLE_PARAMETERS_LIST", "SKIP_PARAMETERS_LIST", "RANDOMIZE_PARAMETERS_LIST", "RANDOM_POOL",
                  "RANDOM_POOL_READ", "ORIGINAL_PAGE", "TESTABLE_PARAMETERS", "METHODS_WITH_NON_LISTED_PARAMS",
                  "AUTO_TAMPER")
OPTIONS_STATE = ("test_parameter", "skip_parameter", "randomize", "param_exclude", "param_filter", "tamper",
                 "headers", "header", "cookie", "cdel")

class _OptionsRead(unittest.TestCase):
  """
  The list options, read the way a run reads them, with whatever they leave behind put back.
  """
  def setUp(self):
    self._settings = {name: settings.__dict__.get(name) for name in SETTINGS_STATE}
    self._options = {name: getattr(menu.options, name, None) for name in OPTIONS_STATE}
    self._printed = []
    self._print = settings.print_data_to_stdout
    settings.print_data_to_stdout = lambda text: self._printed.append(str(text))
    for name in OPTIONS_STATE:
      setattr(menu.options, name, None)
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], [], []
    settings.RANDOM_POOL, settings.RANDOM_POOL_READ = {}, False
    settings.METHODS_WITH_NON_LISTED_PARAMS = []
    settings.AUTO_TAMPER = []

  def tearDown(self):
    settings.print_data_to_stdout = self._print
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)

class AHeaderNamedByAnyOfItsNamesAsksForItsLevel(_OptionsRead):
  """
  '-p ua' and '-p user-agent' name the same header and are tested the same way, so each raises the
  level that header is tested at; a cookie's own parameter raises it to the cookie's.
  """
  def _level(self, test_parameter, cookie=None):
    from src.core import main
    menu.options.test_parameter, menu.options.cookie = test_parameter, cookie
    return main.level_named_by_test_parameter()

  def test_every_name_of_a_header_asks_for_the_header_level(self):
    for name in ("ua", "useragent", "user-agent", "ref", "referrer", "referer", "host"):
      self.assertEqual(settings.HTTP_HEADER_INJECTION_LEVEL, self._level(name), name)

  def test_a_parameter_of_the_cookie_asks_for_the_cookie_level(self):
    self.assertEqual(settings.COOKIE_INJECTION_LEVEL, self._level("c", cookie="a=1; c=2"))
    self.assertEqual(settings.COOKIE_INJECTION_LEVEL, self._level("cookie"))

  def test_a_query_parameter_asks_for_nothing(self):
    self.assertEqual(None, self._level("id", cookie="a=1; c=2"))

class AListIsSplitOnEveryOneOfItsSeparators(_OptionsRead):
  """
  A list given as 'a;b' or 'a|b' is two names, the way 'a,b' is - read as one, it named a parameter
  or a tamper script that does not exist.
  """
  def test_a_parameter_list(self):
    for given in ("a,b", "a;b", "a|b", "a; b"):
      menu.options.test_parameter = given
      checks.check_provided_parameters()
      self.assertEqual(["a", "b"], settings.TESTABLE_PARAMETERS_LIST, given)

  def test_a_skip_list(self):
    menu.options.skip_parameter = "a|b;c"
    checks.check_provided_parameters()
    self.assertEqual(["a", "b", "c"], settings.SKIP_PARAMETERS_LIST)

  def test_a_tamper_list(self):
    menu.options.tamper = "space2ifs|backticks"
    self.assertEqual(["space2ifs", "backticks"], checks.validate_tamper_scripts())

class AParameterIsNamedAsWrittenOrDecoded(_OptionsRead):
  """
  A name the URL carries encoded is asked for as it is written there or as it reads decoded.
  """
  def test_the_decoded_spelling_names_an_encoded_parameter(self):
    menu.options.test_parameter = "user[id]"
    checks.check_provided_parameters()
    self.assertTrue(checks.is_parameter_testable("user%5Bid%5D"))
    self.assertFalse(checks.is_parameter_testable("b"))

  def test_the_written_spelling_still_names_it(self):
    menu.options.test_parameter = "user%5Bid%5D"
    checks.check_provided_parameters()
    self.assertTrue(checks.is_parameter_testable("user%5Bid%5D"))
    self.assertTrue(checks.is_parameter_testable("user[id]"))

  def test_a_decoded_name_is_not_said_to_be_missing(self):
    menu.options.test_parameter = "user[id]"
    checks.check_provided_parameters()
    checks.testable_parameters("http://t/?user%5Bid%5D=1&b=2", ["user%5Bid%5D", "b"])
    self.assertTrue(settings.TESTABLE_PARAMETERS)
    self.assertEqual("", "".join(self._printed))

  def test_a_skipped_name_is_skipped_in_either_spelling(self):
    menu.options.skip_parameter = "user[id]"
    checks.check_provided_parameters()
    self.assertFalse(checks.is_parameter_testable("user%5Bid%5D"))
    self.assertTrue(checks.is_parameter_testable("b"))

class AParameterBothTestedAndSkippedIsRefused(_OptionsRead):
  """
  Asked both to test and to skip the same name, the run says so rather than test it, however the
  list was spaced.
  """
  def test_a_spaced_list(self):
    menu.options.test_parameter, menu.options.skip_parameter = "a, b", "b"
    self.assertRaises(SystemExit, checks.check_provided_parameters)
    self.assertIn("'--skip'", "".join(self._printed))

  def test_a_list_without_the_name(self):
    menu.options.test_parameter, menu.options.skip_parameter = "a, b", "c"
    checks.check_provided_parameters()
    self.assertEqual(["a", "b"], settings.TESTABLE_PARAMETERS_LIST)

class ARandomizedParameterIsDrawnFromTheValuesListedForIt(_OptionsRead):
  """
  '--randomize=id=1,2,3;sid' is two parameters, the first drawn from the values given for it; the
  values were read as names of their own, and the pool was invented instead.
  """
  def test_the_names_and_their_pool(self):
    menu.options.randomize = "id=1,2,3;sid"
    checks.check_provided_parameters()
    self.assertEqual(["id", "sid"], settings.RANDOMIZE_PARAMETERS_LIST)
    self.assertEqual(("1", "2", "3"), settings.RANDOM_POOL["id"])
    self.assertNotIn("sid", settings.RANDOM_POOL)

  def test_a_value_is_drawn_from_the_pool_and_not_from_the_page(self):
    from src.core.requests import headers
    menu.options.randomize = "id=1,2,3"
    settings.ORIGINAL_PAGE = "<select name='id'><option value='7'><option value='8'></select>"
    checks.check_provided_parameters()
    for _ in range(20):
      self.assertIn(headers.randomized_value("1", "id"), ("2", "3"))

  def test_a_plain_list_is_still_names(self):
    menu.options.randomize = "id,sid"
    checks.check_provided_parameters()
    self.assertEqual(["id", "sid"], settings.RANDOMIZE_PARAMETERS_LIST)
    self.assertEqual({}, settings.RANDOM_POOL)

class AnAnswerCanHoldACommaOfItsOwn(_OptionsRead):
  """
  In '--answers', an item without '=' belongs to the answer before it, so a question answered with a
  list gets the whole list rather than its first item.
  """
  def setUp(self):
    super(AnAnswerCanHoldACommaOfItsOwn, self).setUp()
    self._answers = settings.ANSWERS

  def tearDown(self):
    settings.ANSWERS = self._answers
    super(AnAnswerCanHoldACommaOfItsOwn, self).tearDown()

  def test_a_listed_answer_is_whole(self):
    from src.utils import common
    settings.ANSWERS = "custom directories=/a,/b,quit=N"
    self.assertEqual("/a,/b", common.predefined_answer("Use any additional custom directories? > "))
    self.assertEqual("N", common.predefined_answer("Do you want to quit? [y/N] "))

  def test_a_menu_choice_is_whole(self):
    settings.ANSWERS = "custom directories=/a,/b"
    self.assertEqual("/a,/b", checks.resolve_menu_choice("Use any additional custom directories?", "> ", "1"))

  def test_answers_with_no_list_are_unchanged(self):
    from src.utils import common
    settings.ANSWERS = "crack=N,dict=Y"
    self.assertEqual("Y", common.predefined_answer("Do you want to use a dict? [Y/n] "))

class _ACommandLine(unittest.TestCase):
  """
  A command line read the way a run reads it, before and by the parser.
  """
  def setUp(self):
    self._argv = list(sys.argv)

  def tearDown(self):
    sys.argv = self._argv

  def _parsed(self, *argv):
    sys.argv = ["commix.py"] + list(argv)
    settings.sys_argv_checks()
    return menu.parser.parse_args(sys.argv[1:])[0]

class ARepeatedListOptionKeepsEveryValue(_ACommandLine):
  """
  '--skip' and '--ignore-code' given twice keep both values, as '--tamper' does, and the options that
  only start with '--skip' are left alone.
  """
  def test_skip(self):
    self.assertEqual("a,b", self._parsed("--skip=a", "--skip", "b").skip_parameter)

  def test_ignore_code(self):
    self.assertEqual("401,403", self._parsed("--ignore-code=401", "--ignore-code=403").ignore_code)

  def test_tamper(self):
    self.assertEqual("space2ifs,backticks", self._parsed("--tamper=space2ifs", "--tamper=backticks").tamper)

  def test_an_option_that_starts_alike_is_its_own(self):
    options = self._parsed("--skip=a", "--skip-waf", "--skip=b")
    self.assertEqual("a,b", options.skip_parameter)
    self.assertTrue(options.skip_waf)

class ACommandLineIsReadAsItWasMeant(_ACommandLine):
  """
  An option written with a dash copied from a page was dropped without a word, and a target given
  as the first argument alone left nothing to test.
  """
  def test_a_unicode_dash(self):
    for dash in (u"\u2013\u2013", u"\u2014\u2014", u"\u2212\u2212", u"\u2010-"):
      self.assertTrue(self._parsed(dash + "batch").batch, repr(dash))

  def test_a_bare_url(self):
    self.assertEqual("http://t/?a=1", self._parsed("http://t/?a=1", "--batch").url)
    self.assertEqual("www.t.com/?a=1", self._parsed("www.t.com/?a=1").url)

  def test_a_bare_value_further_on_is_not_a_url(self):
    self.assertEqual(None, self._parsed("--batch", "http://t/?a=1").url)

class AHeaderThatHasAnOptionIsSentAsThatOption(_ACommandLine):
  """
  'Cookie', 'User-Agent', 'Referer' and 'Host' given with '-H' or '--headers' were left out of every
  request, since the headers are only added when no option of their own sends them - and nothing did.
  """
  HEADERS = "Cookie: hc=1\\nUser-Agent: HUA\\nReferer: http://href.test/\\nHost: hhost.test"

  def _carried(self, *argv):
    return menu.carry_named_headers(self._parsed("-u", "http://t.test/?a=1", *argv))

  def test_each_header_becomes_its_option(self):
    options = self._carried("--headers=" + self.HEADERS)
    self.assertEqual(("hc=1", "HUA", "http://href.test/", "hhost.test"), (options.cookie, options.agent, options.referer, options.host))

  def test_a_single_header_and_any_case(self):
    self.assertEqual("s=1*", self._carried("-H", "cookie:s=1*").cookie)
    self.assertEqual("x.test", self._carried("--header=HOST:  x.test ").host)

  def test_the_option_given_too_wins(self):
    options = self._carried("--headers=" + self.HEADERS, "--cookie=oc=1", "--user-agent=OUA", "--referer=http://oref.test/", "--host=ohost.test")
    self.assertEqual(("oc=1", "OUA", "http://oref.test/", "ohost.test"), (options.cookie, options.agent, options.referer, options.host))

  def test_a_browser_agent_switch_still_picks_the_agent(self):
    for switch in ("--random-agent", "--mobile"):
      self.assertEqual(settings.DEFAULT_USER_AGENT, self._carried("-H", "User-Agent: HUA", switch).agent, switch)

  def test_of_several_of_the_same_the_last_is_sent(self):
    options = self._carried("-H", "Cookie: first=1", "-H", "Cookie: last=2",
                            "-H", "User-Agent: firstua", "-H", "User-Agent: lastua",
                            "-H", "Referer: http://first/", "-H", "Referer: http://last/",
                            "-H", "Host: first.test", "-H", "Host: last.test")
    self.assertEqual(("last=2", "lastua", "http://last/", "last.test"), (options.cookie, options.agent, options.referer, options.host))

  def test_a_profile_header_comes_before_the_one_from_the_command_line(self):
    options = menu.carry_named_headers(menu.merge_extra_headers(
        self._parsed("-u", "http://t.test/?a=1", "-H", "Cookie: saved=1", "--headers=Cookie: typed=2"), from_config={"header"}))
    self.assertEqual("typed=2", options.cookie)

  def test_other_headers_and_empty_values_change_nothing(self):
    options = self._carried("--headers=X-Forwarded-For: 1.2.3.4\\nCookie: \\nAccept: */*")
    self.assertEqual((None, settings.DEFAULT_USER_AGENT, None, None), (options.cookie, options.agent, options.referer, options.host))

class EveryExtraHeaderGivenIsKept(_ACommandLine):
  """
  Of several '-H' only the last was sent, and none of them beside a '--headers'.
  """
  def _merged(self, *argv, **kwargs):
    options = menu.merge_extra_headers(self._parsed("-u", "http://t.test/?a=1", *argv), **kwargs)
    return (options.header, options.headers)

  def test_one_header_is_left_as_it_was_given(self):
    self.assertEqual(("X-A: 1", None), self._merged("-H", "X-A: 1"))
    self.assertEqual((None, "X-A: 1\\nX-B: 2"), self._merged("--headers=X-A: 1\\nX-B: 2"))

  def test_every_spelling_of_the_option_adds_to_the_list(self):
    self.assertEqual((None, "X-A: 1\\nX-B: 2\\nX-C: a=b\\nX-D: 4"), self._merged("-H", "X-A: 1", "--header=X-B: 2", "-HX-C: a=b", "--header", "X-D: 4"))

  def test_both_options_are_sent(self):
    for argv in (("-H", "X-A: 1", "--headers=X-B: 2"), ("--headers=X-B: 2", "-H", "X-A: 1")):
      self.assertEqual((None, "X-B: 2\\nX-A: 1"), self._merged(*argv))

  def test_the_command_line_comes_last_so_that_it_wins(self):
    argv = ("-H", "X-A: 1", "--headers=X-A: 2")
    self.assertEqual("X-A: 1\\nX-A: 2", self._merged(*argv, from_config={"header"})[1])
    self.assertEqual("X-A: 2\\nX-A: 1", self._merged(*argv, from_config={"headers"})[1])

  def test_headers_written_one_to_a_line_are_as_many(self):
    for line_break in ("\n", "\r\n", "\n\n"):
      self.assertEqual((None, "X-A: 1\\nX-B: 2"), self._merged("--headers=X-A: 1" + line_break + "X-B: 2" + line_break))
      self.assertEqual((None, "X-A: 1\\nX-B: 2"), self._merged("--header=X-A: 1" + line_break + "X-B: 2"))
    self.assertEqual(("X-A: 1", None), self._merged("--header=X-A: 1\n"))
    self.assertEqual(("X-A: a\x85b\x0bc", None), self._merged("--header=X-A: a\x85b\x0bc"))

  def test_a_line_break_is_no_part_of_the_others(self):
    options = menu.merge_extra_headers(self._parsed("--cookie=a=1\n", "--user-agent=foo\r\n", "--referer=http://r/\n", "--host=h\n"))
    self.assertEqual(("a=1", "foo", "http://r/", "h"), (options.cookie, options.agent, options.referer, options.host))

  def test_one_command_line_says_nothing_about_the_next(self):
    self._merged("-H", "X-A: 1", "-H", "X-B: 2")
    self.assertEqual(("X-C: 3", None), self._merged("-H", "X-C: 3"))

  def test_a_header_that_has_an_option_is_found_among_them(self):
    options = menu.carry_named_headers(menu.merge_extra_headers(self._parsed("-H", "Cookie: k=v", "-H", "X-A: 1")))
    self.assertEqual("k=v", options.cookie)

  def test_a_run_started_with_both_reads_both(self):
    script = "import sys; sys.argv = ['commix.py', '-u', 'http://t.test/?a=1', '-H', 'X-A: 1', '-H', 'X-B: 2', '--headers=X-C: 3']; from src.core.parse import cmdline; print(repr((cmdline.options.header, cmdline.options.headers)))"
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    said = subprocess.run([sys.executable, "-c", script], cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60).stdout.decode("utf-8", "replace")
    self.assertIn(repr((None, "X-C: 3\\nX-A: 1\\nX-B: 2")), said)

class AnAgentGivenBesideACapturedRequestIsTheOneSent(_ACommandLine):
  """
  A header given with '-H' replaces the captured one, and a switch does not draw another over it.
  """
  def test_the_switches_stand_aside(self):
    for file_option in ("-r", "-l"):
      for switch in ("--random-agent", "--mobile"):
        options = menu.carry_named_headers(self._parsed(file_option, "x.txt", "-H", "User-Agent: HUA", switch))
        self.assertEqual(("HUA", False, False), (options.agent, options.random_agent, options.mobile), (file_option, switch))

  def test_another_header_leaves_them_alone(self):
    self.assertTrue(menu.carry_named_headers(self._parsed("-r", "x.txt", "-H", "X-A: 1", "--random-agent")).random_agent)

  def test_whether_one_was_given_is_known_for_the_whole_run(self):
    self.assertIn("USER_APPLIED_AGENT", settings.RUN_WIDE_STATE)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for argv, given in ((["-l", "x.txt"], False), (["-l", "x.txt", "--user-agent=UA"], "UA")):
      script = "import sys; sys.argv = " + repr(["commix.py"] + argv) + "; from src.core.parse import cmdline; from src.utils import settings; print('given: ' + str(settings.USER_APPLIED_AGENT))"
      said = subprocess.run([sys.executable, "-c", script], cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, timeout=60).stdout.decode("utf-8", "replace")
      self.assertIn("given: " + str(given), said)

class TheTorHelpSaysWhatTheCodeDoes(unittest.TestCase):
  """
  The help for '--tor-type' and '--tor-port' names the defaults the code uses.
  """
  def test_the_default_type_and_ports(self):
    self.assertIn("SOCKS5 (default)", menu.parser.get_option("--tor-type").help)
    self.assertIn("9050", menu.parser.get_option("--tor-port").help)

if __name__ == '__main__':
  unittest.main()

# eof
