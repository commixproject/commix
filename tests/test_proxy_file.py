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
import sys
import time
import shutil
import tempfile
import unittest
import unittest.mock as mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.argv = ["commix.py"]

from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.requests import proxy


class AProxyListIsReadAWholeEntryAtATime(unittest.TestCase):
  """
  Entries were picked out of the middle of whatever was written, so a scheme or credentials the parser
  could not read were dropped and the rest used.
  """
  def entries(self, content):
    return proxy.parse_proxy_list(content)[0]

  def test_the_written_forms_are_read_as_before(self):
    cases = [
      ("http://1.2.3.4:8080\n", [("http", None, "1.2.3.4", "8080")]),
      ("https://1.2.3.4:8080\n", [("https", None, "1.2.3.4", "8080")]),
      ("socks4://1.2.3.4:1080\nsocks5://1.2.3.4:1081\n", [("socks4", None, "1.2.3.4", "1080"), ("socks5", None, "1.2.3.4", "1081")]),
      ("HTTP://1.2.3.4:8080\nSOCKS5://h:1\n", [("HTTP", None, "1.2.3.4", "8080"), ("SOCKS5", None, "h", "1")]),
      ("http://user:pass@1.2.3.4:8080\n", [("http", "user:pass", "1.2.3.4", "8080")]),
      ("user:pass@1.2.3.4:8080\n", [("http", "user:pass", "1.2.3.4", "8080")]),
      ("http://user:pa:ss@host:8080\n", [("http", "user:pa:ss", "host", "8080")]),
      ("http://user:@host:8080\n", [("http", "user:", "host", "8080")]),
      ("proxy.example.com:3128\n", [("http", None, "proxy.example.com", "3128")]),
      (u"\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444:80\n", [("http", None, u"\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444", "80")]),
      ("\n\n127.0.0.1:80   \r\n127.0.0.2:81\r\n", [("http", None, "127.0.0.1", "80"), ("http", None, "127.0.0.2", "81")]),
      ("a:1\tb:2 c:3,d:4;e:5|f:6", [("http", None, name, port) for name, port in zip("abcdef", "123456")]),
      ("http://h:80/\n", [("http", None, "h", "80")]),
      ("h:0080\nh:0080\n", [("http", None, "h", "0080"), ("http", None, "h", "0080")]),
      ("2.2.2.2:81 # the backup\n", [("http", None, "2.2.2.2", "81")]),
    ]
    for content, expected in cases:
      with self.subTest(content=content):
        self.assertEqual(expected, self.entries(content))
        self.assertEqual([], proxy.parse_proxy_list(content)[1])

  def test_a_token_that_is_more_than_an_entry_is_skipped_not_cut(self):
    for token in ("ftp://h:82", "httpfoo://h:80", "socksX://h:81", "u:p/x@h:80", "user@h:80", "u:p@x@h:80/y",
                  "1.2.3.4:8080:user:pass", "host:80:extra", "h:80abc", "http://h:80/path"):
      with self.subTest(token=token):
        self.assertEqual(([], [token]), proxy.parse_proxy_list(token + "\n"))

  def test_the_last_at_sign_ends_the_credentials(self):
    for token, cred in (("u:p@x@h:80", "u:p@x"), ("me@x.org:pw@h:80", "me@x.org:pw"), ("socks5://me@x.org:p@w@h:80", "me@x.org:p@w")):
      with self.subTest(token=token):
        entries, skipped = proxy.parse_proxy_list(token + "\n")
        self.assertEqual(([(cred, "h", "80")], []), ([entry[1:] for entry in entries], skipped))

  def test_credentials_are_percent_decoded(self):
    for written, cred in (("u:p%2Fw", "u:p/w"), ("u:p%40w", "u:p@w"), ("u:p%25w", "u:p%w"), ("u:p%2Cw", "u:p,w"), ("u:100%", "u:100%"), ("u:%zz", "u:%zz"), ("u:p+w", "u:p+w")):
      with self.subTest(written=written):
        self.assertEqual(cred, self.entries(written + "@h:80")[0][1])

  def test_an_address_before_credentials_on_one_line_is_its_own_entry(self):
    for separator in (",", ";", "|", " "):
      for address in ("127.0.0.1", "localhost"):
        with self.subTest(separator=separator, address=address):
          entries, skipped = proxy.parse_proxy_list(separator.join((address + ":1", "user:pw@127.0.0.1:2", "socks5://127.0.0.1:3", "a:b@h:4")))
          self.assertEqual([("http", None, address, "1"), ("http", "user:pw", "127.0.0.1", "2"), ("socks5", None, "127.0.0.1", "3"), ("http", "a:b", "h", "4")], entries)
          self.assertEqual([], skipped)

  def test_a_separator_in_a_password_is_kept_and_one_that_may_be_an_entry_is_named(self):
    for token, cred, named in (("user:p,w@h:1", "user:p,w", []), ("user:p;w|x@h:1", "user:p;w|x", []), ("px.example:1,u:p@h:2", "px.example:1,u:p", ["h:2"])):
      with self.subTest(token=token):
        unsure = []
        entries, skipped = proxy.parse_proxy_list(token, unsure)
        self.assertEqual(([cred], [], named), ([entry[1] for entry in entries], skipped, unsure))

  def test_an_at_sign_beside_a_separator_does_not_join_two_entries(self):
    self.assertEqual(([("http", "u2:p2", "h", "80")], ["u:p@x"]), proxy.parse_proxy_list("u:p@x,u2:p2@h:80"))
    self.assertEqual(([("http", "u:p", "g", "81")], ["user@h:80"]), proxy.parse_proxy_list("user@h:80,u:p@g:81"))

  def test_a_port_outside_its_range_is_skipped(self):
    entries, skipped = proxy.parse_proxy_list("h:1 h:65535 h:0 h:65536 h:99999 h:" + "9" * 5000)
    self.assertEqual([("http", None, "h", "1"), ("http", None, "h", "65535")], entries)
    self.assertEqual(["h:0", "h:65536", "h:99999", "h:" + "9" * 5000], skipped)

  def test_a_comment_line_is_not_read(self):
    self.assertEqual(([("http", None, "2.2.2.2", "81")], []), proxy.parse_proxy_list("# 1.1.1.1:80\n   # socks5://h:1\n2.2.2.2:81\n"))

  def test_a_byte_order_mark_is_not_part_of_the_first_entry(self):
    self.assertEqual([("http", "u:p", "h", "80")], self.entries(u"\ufeffhttp://u:p@h:80\n"))

  def test_each_entry_of_a_list_keeps_its_own_credentials(self):
    self.assertEqual([("http", "u:p", "h1", "80"), ("http", "u2:p2", "h2", "81")], self.entries("u:p@h1:80,u2:p2@h2:81\n"))

  def test_a_username_or_password_up_to_256_characters_is_kept_and_a_longer_one_skipped(self):
    for user, password in (("u" * 256, "p" * 256), ("u", ""), ("u" * 257, "p"), ("u", "p" * 257)):
      with self.subTest(user=len(user), password=len(password)):
        token = user + ":" + password + "@h:80"
        if len(user) <= 256 and len(password) <= 256:
          self.assertEqual(([("http", user + ":" + password, "h", "80")], []), proxy.parse_proxy_list(token))
        else:
          self.assertEqual(([], [token]), proxy.parse_proxy_list(token))

  def test_a_comma_separated_list_on_one_line_is_read_whole(self):
    entries = self.entries("127.0.0.1:9," * 5000)
    self.assertEqual(5000, len(entries))
    self.assertEqual(("http", None, "127.0.0.1", "9"), entries[-1])

  def test_a_file_with_no_entry_gives_none(self):
    self.assertEqual(([], ["nothing", "here", "host"]), proxy.parse_proxy_list("nothing here\nhost\n"))

  def test_a_long_unbroken_run_is_read_quickly(self):
    for shape in ("a:0", "a:", "a", "1", "a.", "http", "socks", "https:", "a:a", "127.0.0.1:9,", "a,", "a:,", "a:0,", "a:a@", "@", "a:@,", "127.0.0.1:9@", "a@a:", "a:1,a:a@"):
      with self.subTest(shape=shape):
        content = (shape * (256 * 1024 // len(shape) + 1))[:256 * 1024]
        start = time.perf_counter()
        proxy.parse_proxy_list(content)
        self.assertLess(time.perf_counter() - start, 2.0)


class LoadingAProxyFileSaysWhatWasSkipped(unittest.TestCase):
  """
  What could not be read as a proxy was left out without a word.
  """
  def setUp(self):
    self.folder = tempfile.mkdtemp()
    self.printed = []
    self._state = (getattr(menu.options, "proxy_file", None), getattr(menu.options, "proxy_cred", None),
                   list(settings.PROXY_LIST), settings.PROXY_LIST_CRED, settings.print_data_to_stdout)
    settings.print_data_to_stdout = self.printed.append
    settings.PROXY_LIST[:] = []
    menu.options.proxy_cred = None

  def tearDown(self):
    menu.options.proxy_file, menu.options.proxy_cred, proxy_list, settings.PROXY_LIST_CRED, settings.print_data_to_stdout = self._state
    settings.PROXY_LIST[:] = proxy_list
    shutil.rmtree(self.folder)

  def load(self, content):
    menu.options.proxy_file = os.path.join(self.folder, "proxies.txt")
    with open(menu.options.proxy_file, "w", encoding="utf-8") as handle:
      handle.write(content)
    with mock.patch.object(proxy, "apply_proxy_from_list"):
      proxy.load_proxy_list()

  def test_the_skipped_entries_are_named_in_one_warning(self):
    self.load("127.0.0.1:8080\nftp://h:82\nu:p/x@h:80\n")
    self.assertEqual([("http", None, "127.0.0.1", "8080")], settings.PROXY_LIST)
    warnings = [text for text in self.printed if "Skipped" in text]
    self.assertEqual(1, len(warnings))
    self.assertIn("Skipped 2 entries of the 'proxies.txt' file", warnings[0])
    self.assertIn("'ftp://h:82', '***@h:80'", warnings[0])

  def test_a_skipped_entry_is_shown_without_its_credentials(self):
    for entry, shown in (("http://alice:S3cret@bad", "http://***@bad"), ("http://bob:S3cret@127.0.0.1:99999", "http://***@127.0.0.1:99999"),
                         ("bob:S3@cret@h", "***@h"), ("S3cret@h:0", "***@h:0"), ("h:8080:bob:S3cret", "h:8080:***"), ("bob:S3cret", "bob:***"),
                         ("socks5://bob:S3cret", "socks5://bob:***"), ("bob:123456", "bob:***"), ("[::1]:8080", "[::1]:8080"),
                         ("ftp://h:82/x", "ftp://h:82/x"), ("h:99999", "h:99999"), ("host", "host"), ("bob:" + "S3cret" * 50 + "@h", "***@h"),
                         ("h" * 50, "h" * 40 + "...")):
      with self.subTest(entry=entry):
        self.printed[:] = []
        self.load("127.0.0.1:8080\n" + entry + "\n")
        warning = [text for text in self.printed if "Skipped" in text][0]
        self.assertIn("optional): '" + shown + "'.", warning)
        self.assertNotIn("S3", warning)

  def test_a_line_cut_up_by_a_space_does_not_give_the_password_away(self):
    self.load("127.0.0.1:8080\nhttp://alice:S3 cret@bad host:8080\n")
    self.assertIn("'http://alice:***', '***@bad'", [text for text in self.printed if "Skipped" in text][0])

  def test_a_slash_in_a_password_is_said_how_to_write(self):
    self.load("127.0.0.1:8080\nu:p/x@h:80\n")
    self.assertIn("is written as '%2F'", [text for text in self.printed if "Skipped" in text][0])
    self.printed[:] = []
    self.load("127.0.0.1:8080\nhttp://h:80/path\n")
    self.assertNotIn("%2F", [text for text in self.printed if "Skipped" in text][0])

  def test_credentials_that_may_be_an_entry_are_warned_about_without_being_shown(self):
    self.load("px.example:8080,user:S3cret@h:80\n")
    warnings = [text for text in self.printed if "one proxy per line" in text]
    self.assertEqual(1, len(warnings))
    self.assertIn("'h:80'", warnings[0])
    self.assertNotIn("S3cret", " ".join(self.printed))

  def test_a_clean_file_gives_no_warning(self):
    self.load("127.0.0.1:8080\n# 127.0.0.1:8081\n127.0.0.1:8082 # spare\n")
    self.assertEqual(2, len(settings.PROXY_LIST))
    self.assertEqual([], [text for text in self.printed if "Skipped" in text])

  def test_a_file_with_nothing_readable_still_stops_the_run(self):
    with self.assertRaises(SystemExit):
      self.load("ftp://h:82\n")
    self.assertTrue(any("Skipped 1 entry" in text for text in self.printed))
    self.assertTrue(any("No proxy was found" in text for text in self.printed))


if __name__ == "__main__":
  unittest.main()
