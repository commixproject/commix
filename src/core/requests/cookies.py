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

import os
import re
import time
from src.core.parse import cmdline as menu
from src.thirdparty.six.moves import urllib as _urllib
from src.utils import common
from src.utils import settings

"""
Read a cookies file, the way a browser or a helper tool leaves it behind.
"""
def _read_cookies_file(cookies_file):
  try:
    with open(cookies_file, encoding=settings.DEFAULT_CODEC, errors="replace") as file:
      return file.read()
  except IOError as err_msg:
    err_msg = "There was a problem reading the cookies file '" + cookies_file + "' (" + str(err_msg) + ")."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

"""
Turn the Netscape/wget cookie format into the value of a Cookie HTTP header. Every line holds seven
tab-separated fields, of which the last two are the name and the value that the target asked for.
"""
def _parse_netscape_format(content, url=None):
  cookies = []
  # Where the cookies are going: a cookie is sent to the site it was set for, and only before it expires.
  target = _urllib.parse.urlparse((menu.options.url if url is None else url) or "")
  # The name in a 'Host' header of the run's own stands for the site as well - the address may be only where it is reached.
  hosts = set(_ for _ in ((target.hostname or "").lower(), (menu.options.host or "").split(":")[0].lower()) if _)
  # The prefix marks a cookie the browser keeps from scripts, which says nothing about sending it.
  content = re.sub("(?im)^#httpOnly_", "", content)
  for line in content.splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
      continue
    fields = line.split("\t")
    if len(fields) == 7 and fields[5]:
      if fields[4].isdigit() and 0 < int(fields[4]) < time.time():
        continue
      domain = fields[0].lstrip(".").lower()
      subdomains = fields[1].strip().upper() == "TRUE"
      if hosts and domain and not any(_ == domain or (subdomains and _.endswith("." + domain)) for _ in hosts):
        continue
      cookie_path = fields[2]
      if hosts and cookie_path:
        request_path = target.path or "/"
        if request_path != cookie_path and not (request_path.startswith(cookie_path) and
                                                (cookie_path.endswith("/") or request_path[len(cookie_path):len(cookie_path) + 1] == "/")):
          continue
      if hosts and fields[3].upper() == "TRUE" and target.scheme != "https":
        continue
      cookies.append(fields[5] + "=" + fields[6])
  return (settings.COOKIE_PARAM_DELIMITER + settings.SINGLE_WHITESPACE).join(cookies)

"""
Two sets of cookies as one header, the second one's value standing where both name the same cookie.
"""
def merged(cookie, winning):
  pairs = lambda value: [_.strip() for _ in (value or "").split(settings.COOKIE_PARAM_DELIMITER) if _.strip()]
  name = lambda pair: pair.split("=", 1)[0].strip()
  named = [name(pair) for pair in pairs(winning)]
  return (settings.COOKIE_PARAM_DELIMITER + settings.SINGLE_WHITESPACE).join([_ for _ in pairs(cookie) if name(_) not in named] + pairs(winning)) or None

"""
Load the cookies of a Netscape/wget file, as given with the '--load-cookies' option.
"""
def load_cookies(url=None, strict=True):
  content = _read_cookies_file(menu.options.load_cookies)
  cookie = _parse_netscape_format(content, url)
  if not cookie:
    # Read again for one target of many, a file holding nothing for it is no reason to stop the run.
    if not strict:
      return None
    err_msg = "No valid cookies found in the '" + menu.options.load_cookies + "' file."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  if not strict:
    return cookie
  info_msg = "Loading cookies from the '" + os.path.split(menu.options.load_cookies)[1] + "' file. "
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  return cookie

"""
Read the cookies as they stand right now, from the file that something else keeps up to date. A
file that is not there yet is waited for, since whatever writes it may still be logging back in.
"""
def live_cookies():
  cookies_file = menu.options.live_cookies
  if not os.path.isfile(cookies_file) or os.path.getsize(cookies_file) == 0:
    warn_msg = "The live cookies file '" + cookies_file + "' is empty or does not exist. "
    warn_msg += "Waiting up to " + str(settings.LIVE_COOKIES_TIMEOUT) + " seconds for it."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    for _ in range(settings.LIVE_COOKIES_TIMEOUT):
      if os.path.isfile(cookies_file) and os.path.getsize(cookies_file) != 0:
        break
      time.sleep(1)
    else:
      err_msg = "No cookies were provided in the '" + cookies_file + "' file."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  content = _read_cookies_file(cookies_file).strip()
  # Either the header as it would be sent, or the tab-separated file a browser exports.
  if "\t" in content:
    return _parse_netscape_format(content)
  return re.sub(r"(?i)\A" + settings.COOKIE + r":\s*", "", content)

"""
Remember which cookies the server set, so a new value it gives them later is taken without asking.
"""
def taken_from_server(name_values, applied):
  for name_value in name_values:
    name, value = name_value.split("=", 1)
    settings.SERVER_SET_COOKIES.add(name)
    applied[name] = value

"""
Whether a cookie the user declared is one the run is going to test: renewed by the server, it would be
tested with the server's value rather than the one it was given.
"""
def cookie_under_test(name):
  from src.core.controller import checks
  try:
    level = max(settings.INJECTION_LEVEL, int(menu.options.level or 0))
  except (TypeError, ValueError):
    level = settings.INJECTION_LEVEL
  return bool(checks.parameter_named(name, settings.TESTABLE_PARAMETERS_LIST) or settings.COOKIE_INJECTION or name == settings.JWT_KID_COOKIE or
              settings.INJECTION_MARKER_LOCATION.COOKIE or level >= settings.COOKIE_INJECTION_LEVEL)

"""
Handle server-set cookies.
"""
def handle_server_cookies(response):

  """
  Mask the middle part of long cookie values to avoid leaking sensitive data in prompts.
  """
  def mask_cookie_value(cookie_str):
      return re.sub(
          r"(=[^=;]{10}[^=;])[^=;]+([^=;]{10})",
          r"\g<1>...\g<2>",
          cookie_str
      )

  applied = {}
  try:
    set_cookie_header = []
    declared_cookies = set(c.split('=')[0].strip() for c in menu.options.cookie.split(settings.COOKIE_PARAM_DELIMITER)) if menu.options.cookie else set()
    added_cookies = set()
    renewed = {}
    # The headers of a redirect are read as they are given; a response is asked for its own.
    if hasattr(response, "get_all"):
      set_cookie_values = response.get_all(settings.SET_COOKIE) or []
    else:
      set_cookie_values = [value for header, value in response.getheaders() if header.lower() == settings.SET_COOKIE.lower()]
    for value in set_cookie_values:
      first_pair = re.search(r'^\s*([^=;\s]+=[^;]*)', value)
      if first_pair:
        name_value = first_pair.group(1)
        cookie_name = name_value.split("=")[0]
        if cookie_name not in declared_cookies and cookie_name not in added_cookies:
          set_cookie_header.append(name_value)
          added_cookies.add(cookie_name)
        elif cookie_name in declared_cookies:
          renewed[cookie_name] = name_value.split("=", 1)[1]

    # A cookie the server hands out again with another value: its own is taken as it comes, one the
    # user declared only if they say so (it is theirs to keep), and the one that carries the payload never.
    held = dict((c.split("=", 1)[0].strip(), c.split("=", 1)[1] if "=" in c else "") for c in menu.options.cookie.split(settings.COOKIE_PARAM_DELIMITER)) if menu.options.cookie else {}
    renewed = dict((name, value) for name, value in renewed.items() if value != held.get(name) and
                   not any(_ in held.get(name, "") for _ in (settings.INJECT_TAG, settings.ASTERISK_MARKER, settings.CUSTOM_INJECTION_MARKER_CHAR)) and
                   (name in settings.SERVER_SET_COOKIES or not cookie_under_test(name)))
    if renewed and settings.CRAWLING is False:
      if any(name not in settings.SERVER_SET_COOKIES for name in renewed) and settings.RENEW_DECLARED_COOKIES is None:
        while True:
          message = "The server is setting new value(s) for cookie(s) you declared ('"
          message += mask_cookie_value(settings.COOKIE_PARAM_DELIMITER.join(name + "=" + value for name, value in renewed.items() if name not in settings.SERVER_SET_COOKIES))
          message += "'). Do you want to use them? [y/N] "
          renew_option = common.read_input(message, default="N", check_batch=True)
          if renew_option in settings.CHOICE_YES:
            settings.RENEW_DECLARED_COOKIES = True
            break
          elif renew_option in settings.CHOICE_NO:
            settings.RENEW_DECLARED_COOKIES = False
            break
          elif renew_option in settings.CHOICE_QUIT:
            raise SystemExit()
          else:
            common.invalid_option(renew_option)
            pass
      for name, value in renewed.items():
        if name in settings.SERVER_SET_COOKIES or settings.RENEW_DECLARED_COOKIES:
          menu.options.cookie = re.sub(r"(^|" + re.escape(settings.COOKIE_PARAM_DELIMITER) + r")(\s*)" + re.escape(name) + r"=[^" + re.escape(settings.COOKIE_PARAM_DELIMITER) + r"]*",
                                       lambda match: match.group(1) + match.group(2) + name + "=" + value, menu.options.cookie, count=1)
          applied[name] = value

    candidate = settings.COOKIE_PARAM_DELIMITER.join(str(value) for value in set_cookie_header)

    if candidate and settings.DECLARED_COOKIES is not False and settings.CRAWLING is False:
      settings.DECLARED_COOKIES = True
      if settings.CRAWLED_SKIPPED_URLS_NUM != 0:
        settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      if menu.options.cookie:
        user_cookies_set = set([c.split('=')[0] for c in menu.options.cookie.split(settings.COOKIE_PARAM_DELIMITER)])
        if user_cookies_set:
          while True:
            message = "You declared some cookie(s), "
            message += "but the server is setting additional ones ('"
            message += mask_cookie_value(candidate)
            message += "'). Do you want to merge them? [Y/n] "
            merge_option = common.read_input(message, default="Y", check_batch=True)
            if merge_option in settings.CHOICE_YES:
              menu.options.cookie += settings.COOKIE_PARAM_DELIMITER + candidate
              taken_from_server(set_cookie_header, applied)
              break
            elif merge_option in settings.CHOICE_NO:
              break
            elif merge_option in settings.CHOICE_QUIT:
              raise SystemExit()
            else:
              common.invalid_option(merge_option)
              pass
        else:
          menu.options.cookie += settings.COOKIE_PARAM_DELIMITER + candidate
          taken_from_server(set_cookie_header, applied)
        settings.DECLARED_COOKIES = False
      else:
        while True:
          message = "You have not declared any cookie(s), "
          message += "but the server wants to set its own ('"
          message += mask_cookie_value(candidate)
          message += "'). Do you want to use those? [Y/n] "
          set_cookies = common.read_input(message, default="Y", check_batch=True)
          if set_cookies in settings.CHOICE_YES:
            menu.options.cookie = candidate
            taken_from_server(set_cookie_header, applied)
            break
          elif set_cookies in settings.CHOICE_NO:
            settings.DECLARED_COOKIES = False
            break
          elif set_cookies in settings.CHOICE_QUIT:
            raise SystemExit()
          else:
            common.invalid_option(set_cookies)
            pass
  except (AttributeError, KeyError, TypeError):
    pass
  return applied

"""
Ignoring the Google analytics cookie parameter.
"""
def ignore_google_analytics_cookie(cookie):
  if re.search(settings.GOOGLE_ANALYTICS_COOKIE_REGEX, cookie):
    # Named by what comes before the first '=', so a value holding one of its own is still a value.
    name, separator, _ = cookie.partition("=")
    if separator:
      info_msg = "Ignoring the Google analytics cookie parameter '" + name + "'."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    return True

# eof
