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
import copy
import socket
import unittest

from src.utils import settings
from src.core.parse import cmdline as menu
from src.core.requests import headers
from src.core.requests import requests
from src.core.requests import stability
from src.thirdparty.six.moves import urllib as _urllib

class TheSecondOrderPageIsReadOnlyForARequestTheTargetAnswered(unittest.TestCase):
  """
  With '--second-url', the page the result shows up on is fetched after the injected request only
  where the target answered that request - with a page or with an error status. A request given up
  on without an answer fetches nothing, and is read neither as the second page nor as a delay.
  """
  SECOND = "http://t/second"
  PAGE = object()
  SECOND_PAGE = object()

  def setUp(self):
    # Building and failing a request leaves what it learned in settings, which the other tests start from.
    self._everything = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                            if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, tuple, set)))
    self._state = (menu.options.second_url, menu.options.ignore_timeouts, menu.options.retry_on,
                   settings.print_data_to_stdout, headers.do_check, headers.check_http_traffic)
    menu.options.second_url, menu.options.ignore_timeouts, menu.options.retry_on = self.SECOND, True, None
    settings.SECOND_ORDER_REQUEST = None
    settings.USER_DEFINED_POST_DATA = ""
    settings.INIT_TEST = False
    settings.VERBOSITY_LEVEL = 0
    settings.print_data_to_stdout = lambda *args, **kwargs: None
    headers.do_check = lambda request, safe=False: None
    headers.check_http_traffic = self._transport
    self.sent, self.second = [], []
    self.answer = lambda request: self.PAGE

  def tearDown(self):
    (menu.options.second_url, menu.options.ignore_timeouts, menu.options.retry_on,
     settings.print_data_to_stdout, headers.do_check, headers.check_http_traffic) = self._state
    for name, value in self._everything.items():
      setattr(settings, name, value)
    stability.set_last_http_error(None)
    stability.clear_gave_up_on_timeout()
    stability.begin_request()

  # Stands in for the wire: each request starts clean, the way the real one does, and the second page always answers.
  def _transport(self, request):
    stability.set_last_http_error(None)
    stability.clear_gave_up_on_timeout()
    stability.begin_request()
    if request.get_full_url() == self.SECOND:
      self.second.append(request)
      return self.SECOND_PAGE
    self.sent.append(request)
    return self.answer(request)

  # No answer in time: what the connection handler does with it under '--ignore-timeouts'.
  def _timed_out(self, request):
    return requests.request_failed(socket.timeout("timed out"))

  # Answered with a '500': kept as the error status, with no response handed back.
  def _server_error(self, request):
    stability.set_last_http_error(_urllib.error.HTTPError(request.get_full_url(), 500, "Internal Server Error", {}, io.BytesIO(b"")))
    return None

  def _inject(self, time_related):
    settings.TIME_RELATED_ATTACK = time_related
    response, _ = requests.init_injection("x", settings.HTTPMETHOD.GET, "http://t/?a=1" + settings.INJECT_TAG)
    return response

  def test_a_timed_out_request_fetches_no_second_page_and_is_no_delay(self):
    self.answer = self._timed_out
    self.assertIsNone(self._inject(True))
    self.assertEqual([], self.second)
    # Given up on for lateness while a delay is the measurement, so it is not sent again.
    self.assertEqual(1, len(self.sent))

  def test_a_timed_out_request_is_not_read_as_the_second_page(self):
    self.answer = self._timed_out
    self.assertIs(False, self._inject(False))
    self.assertEqual([], self.second)

  def test_a_server_error_still_fetches_the_second_page_and_is_timed(self):
    self.answer = self._server_error
    self.assertIsInstance(self._inject(True), float)
    self.assertEqual(1, len(self.second))
    self.assertEqual(1, len(self.sent))

  def test_a_server_error_is_read_from_the_second_page(self):
    self.answer = self._server_error
    self.assertIs(self.SECOND_PAGE, self._inject(False))
    self.assertEqual(1, len(self.second))

  def test_an_answered_request_is_read_from_the_second_page(self):
    self.assertIs(self.SECOND_PAGE, self._inject(False))
    self.assertEqual(1, len(self.second))

  def test_an_answered_request_is_timed_with_the_second_page(self):
    self.assertIsInstance(self._inject(True), float)
    self.assertEqual(1, len(self.second))

class TheSecondOrderPageIsReadTheSameWayForAHeader(TheSecondOrderPageIsReadOnlyForARequestTheTargetAnswered):
  """
  The same, with the payload carried in a header (here the 'User-Agent') rather than a parameter.
  """
  def _inject(self, time_related):
    settings.TIME_RELATED_ATTACK = time_related
    return requests.user_agent_injection("http://t/?a=1", "x", settings.HTTPMETHOD.GET)

if __name__ == "__main__":
  unittest.main()
