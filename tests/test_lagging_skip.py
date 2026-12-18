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

import unittest

from src.utils import common
from src.utils import settings
from src.core.controller import checks
from src.core.controller import handler
from src.core.techniques.file_based import fb_handler
from src.core.techniques.tempfile_based import tfb_handler
from src.core.techniques.time_based import tb_handler

class ALaggingTargetSkippedRunsNothingInItsPlace(unittest.TestCase):
  """
  Asked about a target whose answers swing by seconds, 'skip' ends the time-based technique there:
  it returns False, clears the time-related flag it set on the way in, and runs no other flow in
  its place - neither its own nor the file-based one, which has a turn of its own under its own name.
  The question is reached through the real check, from a model where most answers stalled, since a
  minority of stalls is stripped as spikes and never asks it at all.
  """
  # Sixteen of thirty plain answers stalled by two seconds: too many to strip as spikes.
  STALLED = [2.002] * 16 + [0.002 + 0.0001 * _ for _ in range(14)]
  # Fourteen of thirty: few enough to strip, which leaves a steady model behind.
  SPIKED = [2.002] * 14 + [0.002 + 0.0001 * _ for _ in range(16)]

  def setUp(self):
    self._saved = (list(settings.RESPONSE_TIMES), settings.TIME_RELATED_ATTACK, settings.RESPONSE_DELAYS,
                   settings.ADJUST_TIME_DELAY_DISABLED, settings.ANSWERS, common.read_input,
                   handler.do_time_related_process, fb_handler.exploitation, fb_handler.fb_injection_handler,
                   tfb_handler.exploitation, tfb_handler.tfb_injection_handler)
    self._choices = getattr(settings, "LAGGING_CHOICES", None)
    settings.LAGGING_CHOICES = {}
    self.asked = []
    self.ran = []
    self.answer = "s"
    settings.ANSWERS = None
    settings.TIME_RELATED_ATTACK = False
    # Every prompt is recorded and given the answer the test chose.
    def answered(message, default=None, check_batch=True):
      self.asked.append(message)
      # An answer that does not end the question has it put again, forever.
      if len(self.asked) > 5:
        raise AssertionError("the same question was put " + str(len(self.asked)) + " times")
      return self.answer
    common.read_input = answered
    # Each flow that could run in its place says so rather than sending anything.
    def flow(name, result=False):
      return lambda *args, **kwargs: self.ran.append((name,) + args) or result
    handler.do_time_related_process = flow("time-related")
    fb_handler.exploitation = flow("file-based")
    fb_handler.fb_injection_handler = flow("file-based")
    tfb_handler.exploitation = flow("tempfile-based")
    tfb_handler.tfb_injection_handler = flow("tempfile-based")

  def tearDown(self):
    (times, settings.TIME_RELATED_ATTACK, settings.RESPONSE_DELAYS,
     settings.ADJUST_TIME_DELAY_DISABLED, settings.ANSWERS, common.read_input,
     handler.do_time_related_process, fb_handler.exploitation, fb_handler.fb_injection_handler,
     tfb_handler.exploitation, tfb_handler.tfb_injection_handler) = self._saved
    settings.RESPONSE_TIMES[:] = times
    settings.LAGGING_CHOICES = self._choices

  def exploit(self):
    return tb_handler.exploitation("http://t/a.php?x=1", 3, "f", "GET", 0,
                                   settings.INJECTION_TYPE.BLIND, settings.INJECTION_TECHNIQUE.TIME_BASED)

  def lagging_asked(self):
    return [_ for _ in self.asked if "Considerable lagging" in _]

  def test_a_majority_of_stalls_is_read_as_lagging(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    self.assertEqual(len(self.STALLED), len(checks.strip_time_outliers(settings.RESPONSE_TIMES)))
    self.assertTrue(checks.response_times_unsteady())

  def test_a_minority_of_stalls_is_stripped_and_nothing_is_asked(self):
    settings.RESPONSE_TIMES[:] = self.SPIKED
    self.assertFalse(checks.response_times_unsteady())
    self.exploit()
    self.assertEqual([], self.lagging_asked())
    self.assertEqual(["time-related"], [_[0] for _ in self.ran])

  def test_skip_returns_false_with_the_flag_cleared(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    result = self.exploit()
    self.assertEqual(1, len(self.lagging_asked()), "the lagging question was not put once")
    self.assertIs(False, result)
    self.assertFalse(settings.TIME_RELATED_ATTACK)

  def test_skip_runs_no_flow_in_its_place(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    self.exploit()
    self.assertEqual([], [_[0] for _ in self.ran], "skipping still ran " + repr([_[0] for _ in self.ran]))

  def test_skip_clears_a_flag_left_set_before_it(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    settings.TIME_RELATED_ATTACK = True
    self.assertIs(False, self.exploit())
    self.assertFalse(settings.TIME_RELATED_ATTACK)

  def test_continue_runs_the_time_based_flow_under_its_own_name(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    self.answer = "c"
    self.assertIs(False, self.exploit())
    self.assertEqual(["time-related"], [_[0] for _ in self.ran])
    # The technique handed on is the one the question was asked for.
    self.assertEqual(settings.INJECTION_TECHNIQUE.TIME_BASED, self.ran[0][7])
    self.assertFalse(settings.TIME_RELATED_ATTACK)

class TheLaggingAnswerHoldsForTheParameter(ALaggingTargetSkippedRunsNothingInItsPlace):
  """
  A parameter is tested in several passes - again with a tamper script, again with its value replaced -
  and the lagging question is the same in each of them, so it is asked once for the parameter, as the
  retry questions beside it are, and asked again for the next parameter.
  """
  def test_a_skip_holds_for_every_pass(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    self.assertIs(False, self.exploit())
    self.assertIs(False, self.exploit())
    self.assertEqual(1, len(self.lagging_asked()))
    self.assertEqual([], self.ran)

  def test_a_continue_holds_for_every_pass(self):
    settings.RESPONSE_TIMES[:] = self.STALLED
    self.answer = "c"
    self.exploit()
    self.exploit()
    self.assertEqual(1, len(self.lagging_asked()))
    self.assertEqual(["time-related", "time-related"], [_[0] for _ in self.ran])

  def test_the_next_parameter_is_asked_again(self):
    import copy
    from src.core.controller import controller
    from src.core.parse import cmdline as menu
    saved = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                 if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, tuple)))
    options = (menu.options.tech, menu.options.eval_sink)
    try:
      settings.RESPONSE_TIMES[:] = self.STALLED
      self.exploit()
      controller.reset_parameter_state()
      settings.RESPONSE_TIMES[:] = self.STALLED
      self.exploit()
      self.assertEqual(2, len(self.lagging_asked()))
    finally:
      for name, value in saved.items():
        setattr(settings, name, value)
      menu.options.tech, menu.options.eval_sink = options

if __name__ == "__main__":
  unittest.main()
