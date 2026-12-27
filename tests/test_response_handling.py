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
import gzip
import zlib
import importlib
import os
import shutil
import tempfile
import subprocess
import unittest

from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.controller import checks
from src.core.requests import requests
from src.core.requests import stability

class AGzipPageCutInItsTrailerIsReadWhole(unittest.TestCase):
  """
  A gzip page whose last eight bytes (checksum and size) were cut off was dropped whole, so a target
  that always compresses was never read; and the compressed page kept as the WAF baseline made every
  plain page after it read as a block page.
  """
  PAGE = b"<html><body>" + b"18438526ce63 " * 40 + b"</body></html>"

  def setUp(self):
    self._state = (settings.PAGE_COMPRESSION, settings.WAF_CHECK_BASELINE, settings.print_data_to_stdout)
    settings.PAGE_COMPRESSION, settings.WAF_CHECK_BASELINE = True, "compressed bytes"
    settings.print_data_to_stdout = lambda *args: None

  def tearDown(self):
    settings.PAGE_COMPRESSION, settings.WAF_CHECK_BASELINE, settings.print_data_to_stdout = self._state

  def _compressed(self, name=None):
    written = io.BytesIO()
    with gzip.GzipFile(filename=name or "", mode="wb", fileobj=written) as page:
      page.write(self.PAGE)
    return written.getvalue()

  def test_a_page_whole_is_read_and_nothing_changes(self):
    self.assertEqual(self.PAGE, checks.decompress_page(self._compressed(), "gzip"))
    self.assertTrue(settings.PAGE_COMPRESSION)
    self.assertEqual("compressed bytes", settings.WAF_CHECK_BASELINE)

  def test_a_cut_in_the_trailer_still_gives_the_page(self):
    for name in (None, "page.html"):
      for cut in (8, 3):
        with self.subTest(name=name, cut=cut):
          settings.PAGE_COMPRESSION, settings.WAF_CHECK_BASELINE = True, "compressed bytes"
          self.assertEqual(self.PAGE, checks.decompress_page(self._compressed(name)[:-cut], "gzip"))
          self.assertFalse(settings.PAGE_COMPRESSION)
          self.assertEqual("", settings.WAF_CHECK_BASELINE)

  def test_a_cut_in_the_page_is_not_taken_for_the_page(self):
    body = self._compressed()
    body = body[:len(body) // 2]
    self.assertEqual(body, checks.decompress_page(body, "gzip"))
    self.assertFalse(settings.PAGE_COMPRESSION)
    self.assertEqual("", settings.WAF_CHECK_BASELINE)

class ADeflatePageIsReadInEitherForm(unittest.TestCase):
  """
  'deflate' names the zlib-wrapped form, and most servers send it; read as raw deflate alone, the
  page was kept as compressed bytes and read as a protection's block page.
  """
  PAGE = b"<html><body>18438526ce63</body></html>"

  def test_zlib_wrapped(self):
    self.assertEqual(self.PAGE, checks.decompress_page(zlib.compress(self.PAGE), "deflate"))

  def test_raw(self):
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    self.assertEqual(self.PAGE, checks.decompress_page(compressor.compress(self.PAGE) + compressor.flush(), "deflate"))

class AFileWrittenToTheTargetIsWrittenAsItIs(unittest.TestCase):
  """
  Carriage returns were turned into line feeds on the way, and on Windows a check that printed
  'False' was read as the file being there.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout)
    settings.INCOMPLETE_OUTPUT = False
    settings.print_data_to_stdout = lambda *args: None

  def tearDown(self):
    settings.TARGET_OS, settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout = self._state

  def test_a_carriage_return_is_written_as_one(self):
    self.assertEqual("a\\r\\nb", checks.escape_file_content("a\r\nb"))

  @unittest.skipUnless(os.path.exists("/bin/sh"), "the write command is run by a POSIX shell")
  def test_what_the_shell_writes_is_the_file_byte_for_byte(self):
    settings.TARGET_OS = settings.OS.UNIX
    content = 'lit \\n, \\\\, \\x41, c:\\dir\\new, \\0 \\a, tab\t, "q" $HOME `id` 100%\r\nend\n'
    directory = tempfile.mkdtemp()
    try:
      written = os.path.join(directory, "x.txt")
      subprocess.check_call(["/bin/sh", "-c", checks.write_content(checks.escape_file_content(content), written)])
      with open(written, "rb") as result:
        self.assertEqual(content.encode("utf-8"), result.read())
    finally:
      shutil.rmtree(directory, ignore_errors=True)

  def test_windows_saying_false_is_not_a_written_file(self):
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertFalse(checks.file_write_status("False", "C:\\x.txt", 4))
    self.assertTrue(checks.file_write_status("4", "C:\\x.txt", 4))

class AWrittenFileIsCheckedByItsSize(unittest.TestCase):
  """
  A write was reported done on the file being there at all: a read-only file left as it was, or one
  already in place, read as written. The size on the target is now read against the local one.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout)
    settings.INCOMPLETE_OUTPUT = False
    self.said = []
    settings.print_data_to_stdout = self.said.append
    settings.TARGET_OS = settings.OS.UNIX

  def tearDown(self):
    settings.TARGET_OS, settings.INCOMPLETE_OUTPUT, settings.print_data_to_stdout = self._state

  def _upload(self, answer):
    import tempfile, os
    handle, local = tempfile.mkstemp()
    os.write(handle, b"abc\r\n")
    os.close(handle)
    sent = []
    try:
      written = checks.upload_file(lambda cmd: sent.append(cmd) or answer(cmd), local, "/tmp/x.txt", "abc\\r\\n")
    finally:
      os.unlink(local)
    return written, sent

  def test_the_same_size_is_a_written_file(self):
    written, sent = self._upload(lambda cmd: "5")
    self.assertTrue(written)
    self.assertEqual(checks.remove_command_substitution(checks.check_file_size("/tmp/x.txt")), sent[-1])

  def test_another_size_is_a_file_not_written_as_it_is(self):
    written, _ = self._upload(lambda cmd: "4")
    self.assertFalse(written)
    self.assertTrue(any("'4'" in line and "'5'" in line for line in self.said))

  def test_no_size_is_no_file(self):
    self.assertFalse(self._upload(lambda cmd: "")[0])
    self.assertTrue(any("does not appear to exist" in line for line in self.said))

  def test_the_size_is_asked_through_the_path_helpers(self):
    self.assertIn('"/tmp/a b"', checks.check_file_size("/tmp/a b"))
    settings.TARGET_OS = settings.OS.WINDOWS
    self.assertIn(checks.win_powershell_path("C:\\a b.txt"), checks.check_file_size("C:\\a b.txt"))
    self.assertTrue(checks.file_write_status("5", "C:\\x.txt", 5))
    self.assertFalse(checks.file_write_status("", "C:\\x.txt", 5))

  def test_the_windows_size_is_asked_without_a_double_quote(self):
    # A cmd.exe target reads a command through a 'for /f' clause, which a double quote closes: the size never came back and every write read as missing.
    settings.TARGET_OS = settings.OS.WINDOWS
    cmd = checks.check_file_size("C:\\AppServ\\www\\a b.txt")
    self.assertNotIn(settings.DOUBLE_QUOTE, cmd)
    self.assertTrue(cmd.endswith(checks.win_powershell_path("C:\\AppServ\\www\\a b.txt") + ").Length"))

class TheTechnologyIsNotReadOffAnAddress(unittest.TestCase):
  """
  '/rest/127.0.0.1' named the technology '1' and kept 'X-Powered-By' from being read at all.
  """
  class _Response(object):
    def __init__(self, powered_by):
      self._headers = {settings.X_POWERED_BY: powered_by}
    def info(self):
      return self._headers

  def setUp(self):
    self._state = (settings.TARGET_APPLICATION, settings.TARGET_APPLICATION_VERSION, settings.print_data_to_stdout)
    settings.print_data_to_stdout = lambda *args: None

  def tearDown(self):
    settings.TARGET_APPLICATION, settings.TARGET_APPLICATION_VERSION, settings.print_data_to_stdout = self._state

  def test_an_address_in_the_path_names_nothing(self):
    requests.application_identification("http://t/rest/127.0.0.1" + settings.INJECT_TAG, self._Response("PHP/5.5.9"))
    self.assertEqual("PHP", settings.TARGET_APPLICATION)

  def test_a_script_extension_still_names_it(self):
    requests.application_identification("http://t/a.php", None)
    self.assertEqual("PHP", settings.TARGET_APPLICATION)

class TheTimingRewritesComeBeforeTheQuoting(unittest.TestCase):
  """
  Applied after a quoting script, 'sleep' was no longer there to be rewritten, and a target that
  filters it was reported not injectable.
  """
  def test_priorities(self):
    timing = [importlib.import_module(checks.tamper_module_path(_)).__priority__ for _ in ("sleep2usleep", "sleep2ping")]
    quoting = [importlib.import_module(checks.tamper_module_path(_)).__priority__ for _ in ("ansiquote", "ansiquoteoctal", "printfoctal")]
    self.assertGreater(min(timing), max(quoting))

class ASecondOrderPageIsNotReadForARequestThatNeverArrived(unittest.TestCase):
  """
  With '--second-url', the injected request timing out still fetched the second page, and the
  timeout came back as a measured delay.
  """
  def setUp(self):
    self._state = (settings.TIME_RELATED_ATTACK, settings.USER_DEFINED_POST_DATA, requests.get_request_response,
                   requests.second_order_response, stability.answered_with_http_error, stability.gave_up_on_timeout)
    # The request takes the value of the parameter it is written into along.
    self.addCleanup(setattr, settings, "TESTABLE_VALUE", settings.TESTABLE_VALUE)
    settings.TIME_RELATED_ATTACK, settings.USER_DEFINED_POST_DATA = True, ""
    self.second = []
    requests.get_request_response = lambda request, **_: False
    requests.second_order_response = lambda payload=None: self.second.append(payload) or "page"
    stability.answered_with_http_error = lambda: False
    stability.gave_up_on_timeout = lambda: True

  def tearDown(self):
    (settings.TIME_RELATED_ATTACK, settings.USER_DEFINED_POST_DATA, requests.get_request_response,
     requests.second_order_response, stability.answered_with_http_error, stability.gave_up_on_timeout) = self._state

  def test_a_timed_out_request_is_no_answer(self):
    from src.core.requests import headers
    check = headers.do_check
    headers.do_check = lambda request: None
    try:
      response, _ = requests.init_injection("x", "GET", "http://t/?a=1" + settings.INJECT_TAG)
    finally:
      headers.do_check = check
    self.assertIsNone(response)
    self.assertEqual([], self.second)

class APageIsReadNoFurtherThanItsCap(unittest.TestCase):
  """
  A plain body was read whole; a target streaming without end filled the memory of the machine
  testing it, the cap applying to compressed pages alone.
  """
  def test_the_read_is_bounded(self):
    from src.core.requests import headers
    import inspect
    source = inspect.getsource(headers)
    self.assertIn("response.read(settings.MAX_PAGE_SIZE + 1)", source)

if __name__ == "__main__":
  unittest.main()


class AnEmptyFileDownloadedIsAnnouncedOnce(unittest.TestCase):
  """
  A download whose encoded read came back empty fell back to the plain read, which announced the
  same file a second time.
  """
  def setUp(self):
    self._state = (settings.TARGET_OS, settings.TIME_RELATED_ATTACK, settings.print_data_to_stdout, menu.options.file_read)
    settings.TARGET_OS, settings.TIME_RELATED_ATTACK = settings.OS.UNIX, False
    self.said = []
    settings.print_data_to_stdout = self.said.append

  def tearDown(self):
    settings.TARGET_OS, settings.TIME_RELATED_ATTACK, settings.print_data_to_stdout, menu.options.file_read = self._state

  def test_the_fetch_is_said_once(self):
    directory = tempfile.mkdtemp()
    try:
      checks.shell_download(lambda cmd: "", "download /tmp/empty.txt " + os.path.join(directory, "empty.txt"), "")
    finally:
      shutil.rmtree(directory, ignore_errors=True)
    self.assertEqual(1, len([_ for _ in self.said if "Fetching the contents of the file '/tmp/empty.txt'" in str(_)]))
    self.assertTrue([_ for _ in self.said if "Retrieved no content" in str(_)])

