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
import shutil
import subprocess
import tempfile
import unittest

from src.core.parse import cmdline as menu
from src.utils import requirements
from src.utils import settings
from src.utils import update

SETTINGS_TEXT = "VERSION_NUM = \"4.2\"\nREVISION = \"{0}\"\n"

def _git(cwd, *args):
  return subprocess.check_output(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-c", "init.defaultBranch=master"] + list(args), cwd=cwd, stderr=subprocess.STDOUT).decode("utf-8", "replace").strip()

def _write(root, name, text):
  path = os.path.join(root, *name.split("/"))
  if not os.path.isdir(os.path.dirname(path)):
    os.makedirs(os.path.dirname(path))
  with open(path, "w") as f:
    f.write(text)

def _read(root, name):
  with open(os.path.join(root, *name.split("/"))) as f:
    return f.read()

class _UpdaterCase(unittest.TestCase):
  """
  An official repository and an install cloned from it, both in a directory of their own that is
  thrown away afterwards; the updater is pointed at them and never at the tree the tests run from.
  """
  def setUp(self):
    try:
      _git(None, "--version")
    except (OSError, subprocess.CalledProcessError):
      self.skipTest("git is not available")
    self.base = os.path.realpath(tempfile.mkdtemp())
    self.official = os.path.join(self.base, "official")
    self.install = os.path.join(self.base, "install")
    os.makedirs(self.official)
    _git(self.official, "init", "-q")
    _write(self.official, "src/utils/settings.py", SETTINGS_TEXT.format("1"))
    _write(self.official, "README.md", "first\n")
    _git(self.official, "add", "-A")
    _git(self.official, "commit", "-qm", "first")
    _git(self.base, "clone", "-q", self.official, self.install)
    self._saved = (update._install_path, settings.GIT_URL, settings.print_data_to_stdout, menu.options.offline, requirements.do_check, settings.VERBOSITY_LEVEL)
    update._install_path = lambda: self.install
    settings.GIT_URL = self.official
    menu.options.offline = False
    settings.VERBOSITY_LEVEL = 0
    self.said = []
    settings.print_data_to_stdout = self.said.append
    # Whatever happens, the updater only ever reaches the throwaway install.
    self.assertTrue(update._install_path().startswith(self.base + os.sep))

  def tearDown(self):
    update._install_path, settings.GIT_URL, settings.print_data_to_stdout, menu.options.offline, requirements.do_check, settings.VERBOSITY_LEVEL = self._saved
    shutil.rmtree(self.base, ignore_errors=True)

  def official_commit(self, name, text, revision=None):
    _write(self.official, name, text)
    if revision:
      _write(self.official, "src/utils/settings.py", SETTINGS_TEXT.format(revision))
    _git(self.official, "add", "-A")
    _git(self.official, "commit", "-qm", "upstream " + name)
    return _git(self.official, "rev-parse", "HEAD")

  def head(self):
    return _git(self.install, "rev-parse", "HEAD")

  def run_updater(self):
    with self.assertRaises(SystemExit) as raised:
      update.updater()
    return (raised.exception.code or 0), settings.strip_ansi_codes("\n".join(str(_) for _ in self.said))

class ANewerRevisionIsApplied(_UpdaterCase):
  def test_the_install_is_fast_forwarded_and_says_to_what(self):
    latest = self.official_commit("README.md", "second\n", revision="2")
    code, written = self.run_updater()
    self.assertEqual(0, code)
    self.assertEqual(latest, self.head())
    self.assertEqual("second\n", _read(self.install, "README.md"))
    self.assertIn("Updated to the latest revision '" + latest[:7] + "' (version 'v4.2.dev2').", written)

  def test_an_install_already_there_says_so_and_changes_nothing(self):
    before = self.head()
    code, written = self.run_updater()
    self.assertEqual(0, code)
    self.assertEqual(before, self.head())
    self.assertIn("Already at the latest revision '" + before[:7] + "'.", written)

  def test_an_install_with_commits_of_its_own_on_top_is_already_there(self):
    _write(self.install, "mine.txt", "x\n")
    _git(self.install, "add", "mine.txt")
    _git(self.install, "commit", "-qm", "mine")
    before = self.head()
    code, written = self.run_updater()
    self.assertEqual(0, code)
    self.assertEqual(before, self.head())
    self.assertIn("already contains the latest revision", written)

  def test_files_git_does_not_track_are_kept(self):
    _write(self.install, "notes/mine.txt", "keep me\n")
    latest = self.official_commit("README.md", "second\n")
    code, _ = self.run_updater()
    self.assertEqual(0, code)
    self.assertEqual(latest, self.head())
    self.assertEqual("keep me\n", _read(self.install, "notes/mine.txt"))

  def test_only_compiled_files_are_cleaned_up(self):
    _write(self.install, "src/stale.pyc", "x")
    os.makedirs(os.path.join(self.install, "empty_of_mine"))
    os.makedirs(os.path.join(self.install, ".git", "refs", "empty_of_git"))
    self.official_commit("README.md", "second\n")
    code, _ = self.run_updater()
    self.assertEqual(0, code)
    self.assertFalse(os.path.exists(os.path.join(self.install, "src", "stale.pyc")))
    self.assertTrue(os.path.isdir(os.path.join(self.install, "empty_of_mine")))
    self.assertTrue(os.path.isdir(os.path.join(self.install, ".git", "refs", "empty_of_git")))

class LocalChangesAreNeverLost(_UpdaterCase):
  def assert_refused_and_kept(self, before, written, code):
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertEqual(before, self.head())
    self.assertIn("nothing was changed", written)

  def test_a_modified_file_stops_the_update_and_is_kept(self):
    _write(self.install, "README.md", "my edit\n")
    self.official_commit("README.md", "second\n")
    before = self.head()
    code, written = self.run_updater()
    self.assert_refused_and_kept(before, written, code)
    self.assertEqual("my edit\n", _read(self.install, "README.md"))
    self.assertIn("1 file(s) tracked by git differ from the installed revision ('README.md')", written)

  def test_a_staged_change_stops_the_update_and_is_kept(self):
    _write(self.install, "README.md", "staged\n")
    _git(self.install, "add", "README.md")
    self.official_commit("other.txt", "x\n")
    before = self.head()
    code, written = self.run_updater()
    self.assert_refused_and_kept(before, written, code)
    self.assertEqual("staged\n", _read(self.install, "README.md"))
    self.assertIn("M  README.md", _git(self.install, "status", "--porcelain"))

  def test_a_deleted_file_stops_the_update_and_stays_deleted(self):
    os.remove(os.path.join(self.install, "README.md"))
    self.official_commit("other.txt", "x\n")
    before = self.head()
    code, written = self.run_updater()
    self.assert_refused_and_kept(before, written, code)
    self.assertFalse(os.path.exists(os.path.join(self.install, "README.md")))

  def test_an_untracked_file_the_update_would_overwrite_stops_it(self):
    _write(self.install, "doc/NEW.md", "mine\n")
    self.official_commit("doc/NEW.md", "theirs\n")
    before = self.head()
    code, written = self.run_updater()
    self.assert_refused_and_kept(before, written, code)
    self.assertEqual("mine\n", _read(self.install, "doc/NEW.md"))
    self.assertIn("'doc/NEW.md'", written)

  def test_commits_the_official_repository_does_not_have_stop_the_update(self):
    _write(self.install, "mine.txt", "x\n")
    _git(self.install, "add", "mine.txt")
    _git(self.install, "commit", "-qm", "mine")
    self.official_commit("README.md", "second\n")
    before = self.head()
    code, written = self.run_updater()
    self.assert_refused_and_kept(before, written, code)
    self.assertIn("has 1 commit(s) the official repository does not have", written)
    self.assertEqual("first\n", _read(self.install, "README.md"))

class AFailedUpdateSaysSoAndLeavesTheInstall(_UpdaterCase):
  def test_an_unreachable_repository(self):
    self.official_commit("README.md", "second\n")
    settings.GIT_URL = os.path.join(self.base, "missing")
    before = self.head()
    code, written = self.run_updater()
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertEqual(before, self.head())
    self.assertIn("The update could not be completed", written)
    self.assertIn("nothing was changed", written)

  def test_an_interrupted_fetch(self):
    self.official_commit("README.md", "second\n")
    real = update._git
    def interrupted(root, *args):
      if args[0] == "fetch":
        raise KeyboardInterrupt
      return real(root, *args)
    update._git = interrupted
    try:
      before = self.head()
      code, written = self.run_updater()
    finally:
      update._git = real
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertEqual(before, self.head())
    self.assertIn("interrupted while fetching; nothing was changed", written)

  def test_an_update_interrupted_before_it_changed_anything(self):
    self.official_commit("README.md", "second\n")
    real = update._git
    def interrupted(root, *args):
      if args[0] == "merge":
        raise KeyboardInterrupt
      return real(root, *args)
    update._git = interrupted
    try:
      before = self.head()
      code, written = self.run_updater()
    finally:
      update._git = real
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertEqual(before, self.head())
    self.assertIn("('interrupted'); nothing was changed", written)

  def test_an_update_stopped_part_way_names_the_way_back(self):
    self.official_commit("README.md", "second\n")
    real = update._git
    def stopped(root, *args):
      if args[0] == "merge":
        real(root, *args)
        _write(self.install, "README.md", "half\n")
        raise KeyboardInterrupt
      return real(root, *args)
    update._git = stopped
    try:
      before = self.head()
      code, written = self.run_updater()
    finally:
      update._git = real
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertIn("'git reset --keep " + before[:7] + "'", written)
    _write(self.install, "README.md", "second\n")
    # The file was just written back to what git holds; git is told so, or under load its cached timestamps call it changed.
    _git(self.install, "update-index", "-q", "--refresh")
    _git(self.install, "reset", "-q", "--keep", before[:7])
    self.assertEqual(before, self.head())
    self.assertEqual("first\n", _read(self.install, "README.md"))

  def test_no_git_command(self):
    requirements.do_check = lambda requirement: False
    code, written = self.run_updater()
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertIn("The 'git' command was not found.", written)

  def test_offline(self):
    menu.options.offline = True
    before = self.head()
    code, _ = self.run_updater()
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertEqual(before, self.head())

class ACopyThatIsNotAClone(_UpdaterCase):
  def setUp(self):
    _UpdaterCase.setUp(self)
    shutil.rmtree(os.path.join(self.install, ".git"))
    self._latest = update._latest_version
    self.listing = sorted(os.listdir(self.install))

  def tearDown(self):
    update._latest_version = self._latest
    _UpdaterCase.tearDown(self)

  def test_a_newer_version_is_named_and_nothing_is_replaced(self):
    # One major version above the running one, so the test does not age with each release.
    newer = str(int(settings.VERSION_NUM.split(".")[0]) + 1) + ".0"
    update._latest_version = lambda: (newer, "1")
    code, written = self.run_updater()
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertIn("A newer version ('v" + newer + ".dev1') is available", written)
    self.assertEqual(self.listing, sorted(os.listdir(self.install)))
    self.assertEqual("first\n", _read(self.install, "README.md"))

  def test_the_latest_version_says_so(self):
    update._latest_version = lambda: (settings.VERSION_NUM, settings.REVISION)
    code, written = self.run_updater()
    self.assertEqual(0, code)
    self.assertIn("Already at the latest version '" + settings.VERSION + "'.", written)

  def test_an_unreadable_latest_version(self):
    update._latest_version = lambda: None
    code, written = self.run_updater()
    self.assertEqual(settings.EXIT_FAILURE, code)
    self.assertIn("could not be read", written)

class TheStartOfRunCheckOnlySays(_UpdaterCase):
  def setUp(self):
    _UpdaterCase.setUp(self)
    self._latest = update._latest_version
    self._updater = update.updater
    self.applied = []
    update.updater = lambda: self.applied.append(True)

  def tearDown(self):
    update._latest_version = self._latest
    update.updater = self._updater
    _UpdaterCase.tearDown(self)

  def written(self):
    return settings.strip_ansi_codes("\n".join(str(_) for _ in self.said))

  def test_a_newer_version_is_named_and_not_applied(self):
    update._latest_version = lambda: ("4.10", "1")
    update.check_for_update()
    self.assertEqual([], self.applied)
    self.assertIn("A newer version of " + settings.APPLICATION + " ('v4.10') is available.", self.written())

  def test_the_same_version_says_nothing(self):
    update._latest_version = lambda: (settings.VERSION_NUM, "999")
    update.check_for_update()
    self.assertEqual("", self.written())

  def test_an_offline_run_is_not_checked(self):
    menu.options.offline = True
    asked = []
    update._latest_version = lambda: asked.append(True)
    update.check_for_update()
    self.assertEqual([], asked)

  def test_a_copy_that_is_not_a_clone_is_not_checked(self):
    shutil.rmtree(os.path.join(self.install, ".git"))
    asked = []
    update._latest_version = lambda: asked.append(True)
    update.check_for_update()
    self.assertEqual([], asked)

class VersionsCompareNumberByNumber(unittest.TestCase):
  def test_a_two_digit_part(self):
    self.assertGreater(update._comparable("4.10"), update._comparable("4.9"))
    self.assertGreater(update._comparable("4.2", "375"), update._comparable("4.2", "365"))
    self.assertEqual(update._comparable("4.2"), update._comparable("4.2"))

class TheUpdateCheckGoesThroughTheHttpProxy(unittest.TestCase):
  """
  The check for a newer version goes out through the run's HTTP proxy, as every other request does.
  """
  def setUp(self):
    self._state = (menu.options.proxy, menu.options.ignore_proxy, settings.PROXY_SCHEME)
    menu.options.proxy, menu.options.ignore_proxy, settings.PROXY_SCHEME = "127.0.0.1:18093", False, "http"

  def tearDown(self):
    (menu.options.proxy, menu.options.ignore_proxy, settings.PROXY_SCHEME) = self._state

  def test_the_proxy_handler_is_given(self):
    built = []
    class Opener(object):
      def open(self, request, timeout=None):
        raise IOError("stopped")
    saved = update._urllib.request.build_opener
    update._urllib.request.build_opener = lambda *handlers: built.extend(handlers) or Opener()
    try:
      update._latest_version()
    finally:
      update._urllib.request.build_opener = saved
    proxies = [getattr(_, "proxies", None) for _ in built if isinstance(_, update._urllib.request.ProxyHandler)]
    self.assertEqual([{"https": "127.0.0.1:18093"}], proxies)

  def test_the_proxy_credentials_are_carried(self):
    sent = []
    class Opener(object):
      def open(self, request, timeout=None):
        sent.append(request.get_header("Proxy-authorization"))
        raise IOError("stopped")
    saved, kept = update._urllib.request.build_opener, menu.options.proxy_cred
    update._urllib.request.build_opener = lambda *handlers: Opener()
    menu.options.proxy_cred = "user:secret"
    try:
      update._latest_version()
    finally:
      update._urllib.request.build_opener, menu.options.proxy_cred = saved, kept
    self.assertEqual(["Basic dXNlcjpzZWNyZXQ="], sent)

if __name__ == "__main__":
  unittest.main()
