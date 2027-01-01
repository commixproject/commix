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

import re
import os
import sys
import time
from src.thirdparty.six.moves import http_client as _http_client
# accept overly long result lines
_http_client._MAXLINE = 1 * 1024 * 1024
from socket import error as SocketError
from src.thirdparty.six.moves import urllib as _urllib
from src.core.parse import cmdline as menu
from src.utils import har
from src.utils import logs
from src.utils import purge
from src.utils import update
from src.utils import common
from src.utils import install
from src.utils import crawler
from src.utils import settings
from src.utils import session_handler
from src.thirdparty.colorama import init
from src.core import startup
from src.core import options
from src.core.requests import proxy
from src.core.requests import cookies
from src.core.requests import headers
from src.core.requests import requests
from src.core.requests import stability
from src.core.requests import mining
from src.core.requests import redirection
from src.core.requests import hooks
from src.core.controller import checks
from src.core.parse import request as parser
from src.core.controller import controller
from src.thirdparty.six.moves import reload_module as _reload_module

# Set default encoding
_reload_module(sys)

if settings.IS_WINDOWS:
  import codecs
  # Reference: https://github.com/nodejs/node/issues/12786#issuecomment-298652440
  codecs.register(lambda name: codecs.lookup("utf-8") if name == "cp65001" else None)
  # Use Colorama to make Termcolor work on Windows too :) - keep stripping if '--disable-coloring' set it.
  from src.utils import colors
  init(strip=(True if not colors.ENABLE_COLORING else None), convert=(False if not colors.ENABLE_COLORING else None))


"""
Define HTTP User-Agent header.
"""
def defined_http_headers(url):
  # Note that headers of the user's own are going onto every request.
  def extra_headers():
    # Said afresh for every target: one of an API description may carry headers and the next none.
    settings.EXTRA_HTTP_HEADERS = any((menu.options.header, menu.options.headers))
    if settings.EXTRA_HTTP_HEADERS:
      if settings.VERBOSITY_LEVEL != 0:
        debug_msg = "Setting extra HTTP headers."
        settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))  

  # Say which cookie is being sent, where the run is verbose enough to care.
  def cookie():
    if menu.options.cookie and settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Setting the HTTP " + settings.COOKIE + " header."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))  

  # Settle what the 'Referer' header carries, asking for one where the level calls for it.
  def referer(url):
    if menu.options.referer is None:
      if menu.options.level and int(menu.options.level) == settings.HTTP_HEADER_INJECTION_LEVEL:
        menu.options.referer = _urllib.parse.urljoin(url, _urllib.parse.urlparse(url).path)
    if menu.options.referer and settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Setting the HTTP " + settings.REFERER + " header."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg)) 

  # Settle what the 'Host' header carries, defaulting to the target's own.
  def host(url):
    if menu.options.host is None:
      menu.options.host = _urllib.parse.urlparse(url).netloc
    if menu.options.host and settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Setting the HTTP " + settings.HOST + " header."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg)) 

  # Settle what the 'User-Agent' header carries: the user's, a mobile one, or a random one.
  def user_agent():
    headers.user_agent()

  extra_headers()
  cookie()
  referer(url)
  host(url)
  user_agent()

"""
Examine the request
"""
def examine_request(request, url):
  # Retries when the connection timeouts.
  if settings.USER_APPLIED_RETRIES:
    settings.MAX_RETRIES = menu.options.retries
  elif settings.MULTI_TARGETS:
    # Spending every retry on one unreachable host would hold up all the others.
    settings.MAX_RETRIES = 1
  try:
    response = headers.check_http_traffic(request)
    if response is not None:
      return response
    else:
      try:
        return headers.resend(request)

      except ValueError:
        # Invalid format for the '--header' option.
        if settings.VERBOSITY_LEVEL < 2:
          settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
        err_msg = "Use '--header=\"HEADER_NAME: HEADER_VALUE\"'"
        err_msg += "to provide an extra HTTP header or"
        err_msg += " '--header=\"HEADER_NAME: " + settings.CUSTOM_INJECTION_MARKER_CHAR  + "\"' "
        err_msg += "if you want to try to exploit the provided HTTP header."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)

  except Exception as err_msg:
    # The verdict is the answer: a caller that reads 'False' is told the request was handled and
    # failed, where the dropped one left it reading no response at all as a response.
    return requests.request_failed(err_msg)

"""
Check internet connection before assessing the target.
"""
def check_internet(url):
  settings.CHECK_INTERNET = True
  # Asked of somewhere on the internet, not of the target: a target that answers says nothing about
  # the connection, and one that does not is exactly the case this is meant to tell apart.
  info_msg = "Checking for internet connection."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  
  if settings.VERBOSITY_LEVEL >= 2:
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
  try:
    request = _urllib.request.Request(settings.CHECK_INTERNET_ADDRESS, method=settings.HTTPMETHOD.GET)
    # Carries nothing of the target's: its 'Host' header names a host this one does not serve, and
    # the cookies and credentials that were given for it belong to it alone.
    request.add_header(settings.USER_AGENT, settings.DEFAULT_USER_AGENT)
    examine_request(request, settings.CHECK_INTERNET_ADDRESS)
  except (Exception, SystemExit):
    settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
    error_msg = "No internet connection detected."
    settings.print_data_to_stdout(settings.print_critical_msg(error_msg))
  finally:
    # Only the probe above is not the target's own first request, so the flag ends with it - left
    # set, the target's init test reads as the probe's and is never marked as having run.
    settings.CHECK_INTERNET = False

"""
A request built the way the run's own requests are, body and all - used for the first one to the
target, for the redirect probe, where a request carrying nothing is not evidence of where the
target sends the one that will be tested, and for the one the evasion is answered with. The markers
are taken out: one is not part of the value, and beside a JSON number it leaves a body that is no JSON.
"""
def build_request(url, http_request_method):
  url = checks.remove_tags(url)
  if settings.USER_DEFINED_POST_DATA:
    data = checks.remove_tags(settings.USER_DEFINED_POST_DATA)
    request = _urllib.request.Request(url, data.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER), method=http_request_method)
  else:
    request = _urllib.request.Request(url, method=http_request_method)
  headers.do_check(request)
  return request

"""
The init (URL) request.
"""
def init_request(url, http_request_method):

  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Setting the HTTP timeout."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  if menu.options.timeout:
    settings.TIMEOUT = menu.options.timeout

  if menu.options.proxy: 
    proxy.do_check()

  if menu.options.auth_cred and menu.options.auth_type and settings.VERBOSITY_LEVEL != 0 :
    debug_msg = "Setting the HTTP authentication type and credentials."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  from_http_error = None
  response = None
  redirect_url = None

  """
  Settled before anything is sent, so that the probe below carries what every request after it will
  - the user's own headers among them. A probe made without them says where the target sends some
  other request, not the one this run is going to make.
  """
  host_from_target = menu.options.host is None
  # A cookies file is read before any target is known in a run over many of them, and what it held
  # for the others then went along to the first one - read again for the one in hand.
  if menu.options.load_cookies and not menu.options.live_cookies and \
     (settings.MULTI_TARGETS or settings.CRAWLING or menu.options.requestfile or menu.options.logfile):
    menu.options.cookie = cookies.merged(cookies.load_cookies(url, strict=False), settings.USER_COOKIE)
  defined_http_headers(url)
  # Before anything is sent to it: a name that does not resolve is said to be one, not a dropped connection.
  checks.check_connection(url)

  try:
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Creating " + str(settings.SCHEME).upper() + " requests opener object."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    probe_handlers = [redirection.RedirectHandler()]
    if menu.options.ignore_proxy:
      probe_handlers.append(_urllib.request.ProxyHandler({}))
    elif menu.options.proxy:
      if not proxy.is_socks():
        probe_handlers.append(_urllib.request.ProxyHandler({settings.SCHEME: menu.options.proxy}))
    if menu.options.auth_cred and menu.options.auth_type and menu.options.auth_type.lower() == settings.AUTH_TYPE.DIGEST:
      # Whatever realm the target names is answered, so nothing has to be asked of it beforehand.
      digest_handler = _urllib.request.HTTPDigestAuthHandler(_urllib.request.HTTPPasswordMgrWithDefaultRealm())
      username, _sep, password = menu.options.auth_cred.partition(":")
      digest_handler.add_password(None, url, username, password)
      probe_handlers.append(digest_handler)
    probe_handlers.append(_urllib.request.HTTPSHandler(context=settings.unverified_context()))
    opener = _urllib.request.build_opener(*probe_handlers)
    # Install globally so later bare urlopen() calls respect it too.
    _urllib.request.install_opener(opener)
    # Sent the way the protection check's own probe is, with the markers taken out: a marker is not
    # part of the value, and left in it changes what the target answers - which the check then reads
    # as a protection answering in place of the page.
    probe_request = build_request(url, http_request_method)
    # Through the path every request takes, so it is counted, paced, handed to the hooks and logged like
    # the rest - while the first connection is still what the run is testing.
    init_test = settings.INIT_TEST
    response = headers.check_http_traffic(probe_request)
    settings.INIT_TEST = init_test
    if response is None:
      response = headers.resend(probe_request)
    # What an ordinary request is answered with, kept for the protection check further on - which
    # reads an obvious attack's answer against this one rather than against its status code. Read
    # through the same helper every other reader of a page goes through, so the body stays
    # available to whatever reads this response next.
    if response:
      requests.capture_original_page(response)
      settings.WAF_CHECK_BASELINE = settings.ORIGINAL_PAGE
      if response.geturl() != checks.remove_tags(url):
        redirect_url = response.geturl()

  except _urllib.error.HTTPError as e:
    from_http_error = True
    redirect_url = e.geturl()

  except Exception as err_msg:
    requests.request_failed(err_msg)

  if redirect_url and redirect_url != url and settings.FOLLOW_REDIRECT:
    redirect_url = redirection.do_check(url, redirect_url)
    if redirect_url is not None and settings.FOLLOW_REDIRECT:
      leaving, origin = _urllib.parse.urlparse(redirect_url), _urllib.parse.urlparse(url)
      # Only on the target's own host, over no weaker a scheme and in scope: the run's cookie, credentials and headers go wherever the target is.
      if from_http_error and leaving.netloc.lower() == origin.netloc.lower() and not (origin.scheme == "https" and leaving.scheme != "https") and checks.in_scope(redirect_url):
        url = redirect_url

  # The header names where we started, and a redirect has moved us since.
  if host_from_target:
    menu.options.host = _urllib.parse.urlparse(url).netloc

  # Build the real request (full data) now that the final URL is known.
  request = build_request(url, http_request_method)

  # Check the internet connection (--check-internet switch).
  if menu.options.check_internet:
    check_internet(url)

  settings.CUSTOM_INJECTION_MARKER = checks.custom_injection_marker_character(url, http_request_method)

  return request, url
  
"""
Get the URL response.
"""
def url_response(url, http_request_method):
  if settings.CHECK_INTERNET:
    settings.CHECK_INTERNET = False
  if settings.INIT_TEST is True:
    info_msg = "Testing connection to the target URL. "
    settings.print_data_to_stdout(settings.print_bold_info_msg(info_msg))

  # Check if http / https
  url = checks.check_http_s(url)
  # Before the connection below rather than after it: the retry budget this target is given is read
  # against this count, and the last target's traffic would have spent all of it before a request.
  if settings.MULTI_TARGETS or settings.CRAWLING:
    # initiate total of requests
    settings.TOTAL_OF_REQUESTS = 0
  request, url = init_request(url, http_request_method)
  # Set early so WAF detection can persist the finding.
  settings.TARGET_URL = _urllib.parse.urlparse(url).hostname
  settings.TARGET_NETLOC = _urllib.parse.urlparse(url).netloc
  settings.INIT_CONNECTION_TIME = None
  settings.INIT_CONNECTION_FETCH_TIME = None
  settings.INIT_CONNECTION_URL = None

  conn_request, conn_url = request, url
  do_waf = not menu.options.skip_waf
  evasion_state = checks.waf_evasion_state()
  # A protection an earlier run against this target already looked for is not looked for again.
  if do_waf and session_handler.restore_waf_status(url, session_handler.compute_expected_session_file(url)):
    do_waf = False
    if settings.WAF_ENABLED and checks.waf_evasion_consent():
      checks.apply_waf_transport_evasion()
      conn_request = request = build_request(url, http_request_method)
  if do_waf:
    settings.COOKIE_INJECTION = None
    conn_request, conn_url = checks.check_waf(url, http_request_method)

  _conn_start = time.time()
  settings.WAF_PROBE_IN_FLIGHT = do_waf
  try:
    response = examine_request(conn_request, conn_url)
  finally:
    settings.WAF_PROBE_IN_FLIGHT = False
  if do_waf:
    # A refusal served as a 200 never reaches the branch below, which is about a status code: it is
    # told apart by how little the page resembles the one an ordinary request was answered with.
    checks.detect_waf_in_page(response)
    # The probe being blocked is the detection doing its job, not the target being unreachable:
    # answer the protection and reconnect with the request that was asked for.
    # Any refusal of the probe, not only a block-like status: the ordinary request still decides whether the target answers.
    if response is False and not settings.TARGET_UNUSABLE:
      # What the probe was refused with, read against the ordinary answer once there is one.
      probe_error = stability.last_http_error()
      # Asked before the request is sent again, and whether or not there is a body to frame as
      # chunks: what the request says about itself is read before anything it carries is.
      if settings.WAF_ENABLED:
        checks.waf_evasion_consent()
        checks.apply_waf_transport_evasion()
      # Built again rather than sent again: what the evasion settles - the headers the request
      # names itself with, and whether its body goes as chunks - is put on a request as it is
      # built, and this one was built before any of it was known.
      request = build_request(url, http_request_method)
      _conn_start = time.time()
      response = examine_request(request, url)
      if response is not False and response is not None and checks.detect_waf_in_refusal(probe_error):
        checks.waf_evasion_consent()
        checks.apply_waf_transport_evasion()
  # Found unusable rather than merely unanswered, so the phases behind this are not spent on it.
  if settings.TARGET_UNUSABLE:
    return False, url
  # Only here, where a protection that refused the ordinary request too has been answered: what still comes back with an error status is the target's page.
  if response is False:
    response = requests.ordinary_error_page(stability.last_http_error()) or False
    if response is not False:
      checks.withdraw_waf_evasion(evasion_state)
  # What the target answered the connection with, kept for the run to settle once its session is open.
  settings.UNAUTHORIZED_RESPONSE = None
  unauthorized = stability.last_http_error()
  if unauthorized is not None and not settings.CRAWLING and not menu.options.auth_cred and not settings.PERFORM_CRACKING and \
     str(getattr(unauthorized, "code", "")) == settings.UNAUTHORIZED_ERROR and int(settings.UNAUTHORIZED_ERROR) not in settings.IGNORE_CODE:
    settings.UNAUTHORIZED_RESPONSE = unauthorized
  if response is not False and response is not None:
    _conn_end = time.time()
    settings.INIT_CONNECTION_TIME = _conn_end - _conn_start
    settings.INIT_CONNECTION_FETCH_TIME = _conn_end
    settings.INIT_CONNECTION_URL = conn_url
  return response, url

"""
Initialize injection-related settings and state.
"""
def init_injection(url):
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Initializing the knowledge base."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  # Ensure redirection is followed (unless ignored) and core injection paths are enabled
  settings.FOLLOW_REDIRECT = not menu.options.ignore_redirects
  settings.SKIP_CODE_INJECTIONS = False
  settings.SKIP_COMMAND_INJECTIONS = False

  # Reset injection checker and technique flags
  logs.name_files_left_behind()
  settings.CONFIRMED_INJECTION_POINTS = []
  settings.PENDING_POST_DETECTION_ACTIONS = []
  settings.ORACLE_STATES = {}
  settings.OS_CMD_DONE = False
  settings.PENDING_OS_SHELL_ENTRY = None
  settings.LOGS_NOTIFICATION_SHOWN = False
  settings.INJECTION_CHECKER = False
  settings.RESULTS_BASED_STATE = False
  settings.EVAL_BASED_STATE = False
  settings.TIME_BASED_STATE = False
  settings.FILE_BASED_STATE = False
  settings.TEMPFILE_BASED_STATE = False
  settings.OOB_STATE = False
  settings.TIME_RELATED_ATTACK = False

  # Reset custom and temporary settings
  settings.TESTED_PARAMETERS_LIST = []
  settings.METHODS_WITH_NON_LISTED_PARAMS = []
  settings.SKIP_NON_CUSTOM_PARAMS = None
  settings.CUSTOM_INJECTION_MARKER = None
  settings.CUSTOM_FILENAME = ""
  settings.CONFIRMED_BOUNDARY = {}

  # A whitespace chosen by a tamper suits the target it was chosen for, not the next one: start
  # from the default and let the tampers in use pick again, for this target's operating system.
  # The literal constant is what every whitespace tamper's own reclaim check compares against - a
  # URL-quoted one ('%20') never equals it, and so is never reclaimed, leaving it stuck underneath
  # whatever a tamper appends instead.
  settings.WHITESPACES = [settings.SINGLE_WHITESPACE]
  if menu.options.tamper:
    checks.perform_payload_modification(payload="")

  # A response-time model measures one target's latency, and says nothing about the next one's.
  # The same goes for what was concluded from it: the lagging verdict, the concurrency baseline and
  # the delay already reported as safe.
  del settings.RESPONSE_TIMES[:]
  del settings.PROBE_RESPONSE_TIMES[:]
  settings.URL_TIME_RESPONSE = 0
  settings.BASELINE_TARGET = None
  settings.LAGGING_CHECKED = False
  settings.LAGGING_DETECTED = False
  settings.CONCURRENT_BASELINE = False
  settings.REPORTED_MIN_SAFE_TIMESEC = None
  settings.IDENTIFIED_COMMAND_INJECTION = False
  settings.IDENTIFIED_TARGET_OS = False
  # An operating system worked out for one target is not the next one's - unless the user named it.
  if not menu.options.os:
    settings.TARGET_OS = settings.OS.UNIX
    settings.CHECK_BOTH_OS = False

  # Reset web-root state
  settings.WEB_ROOT = ""
  settings.DEFAULT_WEB_ROOT = ""
  settings.CUSTOM_WEB_ROOT = False
  settings.WEB_ROOT_CANDIDATES = []
  settings.WEB_ROOT_SETTLED_ONCE = False
  settings.WEB_ROOT_IS_GUESS = False
  settings.WEB_ROOT_PROBE = None
  settings.WRITABLE_DIR_ATTEMPT_SAID = False
  settings.WEB_ROOT_CATEGORY_LABEL = ""
  settings.JWT_CHECKED = False
  settings.JWT_KID_COOKIE = None
  settings.JWT_KID_HEADER = None
  if not settings.USER_APPLIED_WEB_ROOT:
    menu.options.web_root = False

  # Discovered auth (not CLI-supplied) shouldn't carry over to the next target.
  if not settings.USER_APPLIED_AUTH_CRED:
    menu.options.auth_cred = None
  if not settings.USER_APPLIED_AUTH_TYPE:
    menu.options.auth_type = None
  settings.REQUIRED_AUTHENTICATION = False

  # A level a stored session named belongs to the target it was read for: it outlives the target,
  # so left set it settles the next one before that target's own session is ever consulted.
  if not menu.options.level:
    settings.USER_APPLIED_LEVEL = False

"""
Validate and normalize a target line, returning the cleaned URL or None.
"""
def parse_target_line(line):
  # Without a scheme, the whole word is the target: a host name (or address, with an optional port), any path and the query.
  match = re.search(r"(?<![\w.\-])(https?://[^\s'\"]+|(?:(?:[\w\-]+\.)+[a-z][\w\-]*|\d{1,3}(?:\.\d{1,3}){3}|[\w\-]+(?=:\d))(?::\d+)?(?:/[^\s'\"?]*)?\?[^\s'\"]+)", line, re.I)
  if match:
    target = match.group(0)
    target = target.replace(settings.SINGLE_WHITESPACE, _urllib.parse.quote_plus(settings.SINGLE_WHITESPACE)).strip()
    target = target.rstrip()
    return target if checks.in_scope(target) else None
  return None

"""
Using 'stdin' for parsing targets. A generator, so a target is yielded as soon as its line
arrives - this lets a chained/piped upstream tool's output start being tested immediately,
instead of commix blocking until that tool finishes and closes its end of the pipe.
"""
def stdin_parsing_target(os_checks_num):
  if os_checks_num == 0:
    info_msg = "Using 'stdin' for parsing targets list."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  menu.options.batch = True
  settings.MULTI_TARGETS = True
  for url in iter(sys.stdin.readline, ""):
    target = parse_target_line(url)
    if target:
      yield target

"""
Yield (item, is_last) without requiring the iterable's length, supporting both lists and lazy generators.
"""
def with_is_last(iterable):
  it = iter(iterable)
  try:
    prev = next(it)
  except StopIteration:
    return
  for item in it:
    yield prev, False
    prev = item
  yield prev, True

"""
Check if an injection point has already been detected against target.
"""
def check_for_injected_url(url):
  return _urllib.parse.urlparse(url).netloc in settings.CRAWLED_URLS_INJECTED

"""
Ask whether to skip further tests against a host where an injection point was already found.
"""
def prompt_skip_vulnerable_host(target_url):
  if settings.SKIP_VULNERABLE_HOST is None:
    message = "An injection point has already been detected against '" + _urllib.parse.urlparse(target_url).netloc + "'. "
    message += "Do you want to skip further tests involving it? [Y/n] "
    common.prompt_yes_no_setting(message, "SKIP_VULNERABLE_HOST", default="Y")

"""
A target that failed for a reason of its own is said so and skipped, not read as one with nothing found.
A target skipped on purpose, or one that ended its own run, is already accounted for.
"""
def target_failed(url):
  error = sys.exc_info()[1]
  if isinstance(error, (SystemExit, settings.NextTargetException)):
    return
  err_msg = "Unexpected error while testing '" + str(url) + "' (" + type(error).__name__ + ": " + str(error) + "), skipping to the next target."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))

"""
Test, one after the other, every request parsed from a request / proxy log file.
"""
def scan_parsed_targets(os_checks_num):
  # The scan reads these where the single-target flow leaves them, at module level.
  global response, url, filename
  targets = settings.MULTI_REQUEST_TARGETS
  filename = None
  for target_num, target in enumerate(targets, start=1):
    # What the last target turned out to be is dropped before this one is applied, so it starts
    # from what the user asked for.
    settings.reset_target_state(menu.options)
    parser.apply_target(target)
    url = menu.options.url
    http_request_method = checks.check_http_method(url)
    settings.print_data_to_stdout(settings.print_message("[" + str(target_num) + "/" + str(len(targets)) + "] URL - " + http_request_method + " " + url))
    if check_for_injected_url(url):
      prompt_skip_vulnerable_host(url)
      if settings.SKIP_VULNERABLE_HOST:
        info_msg = "Skipping URL '" + url + "'."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        continue
      settings.SKIP_VULNERABLE_HOST = None
    if os_checks_num == 0:
      settings.INIT_TEST = True
    # Reset the injection level
    if settings.INJECTION_LEVEL > settings.HTTP_HEADER_INJECTION_LEVEL:
      settings.INJECTION_LEVEL = 1
    # Skip upfront detection-only probes below when a stored technique already exists.
    settings.LIKELY_RESUME = session_handler.has_any_stored_technique(url, http_request_method)
    init_injection(url)
    try:
      response, url = url_response(url, http_request_method)
      if response is not False:
        filename = logs.logs_filename_creation(url)
        session_handler.restore_waf_status(url)
        session_handler.restore_target_os(url)
        session_handler.restore_target_arch(url)
        main(filename, url, http_request_method)
      else:
        err_msg = "Unable to establish a connection with the target URL."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    except KeyboardInterrupt:
      checks.handle_early_interrupt(filename, url)
    except (Exception, SystemExit):
      target_failed(url)

"""
Check if value is inside boundaries
"""
def check_value_inside_boundaries(url, http_request_method):
  url = checks.value_inside_boundaries(url, http_request_method)
  settings.USER_DEFINED_POST_DATA = checks.value_inside_boundaries(settings.USER_DEFINED_POST_DATA, http_request_method)
  return url

"""
The main function.
"""
def main(filename, url, http_request_method):
  try:
    # Both are per-target: what was enumerated on one target says nothing about the next, and file
    # access is already taken back here. Left set, enumeration would run for the first target only.
    settings.FILE_ACCESS_DONE = False
    settings.REGISTRY_ACCESS_DONE = False
    settings.ENUMERATION_DONE = False

    if menu.options.alert:
      if menu.options.alert.startswith('-'):
        err_msg = "Value for option '--alert' must be valid operating system command(s)."
        settings.print_data_to_stdout(settings.print_error_msg(err_msg))
      else:
        settings.ALERT = True

    if menu.options.offline:
      settings.CHECK_FOR_UPDATES_ON_START = False

    # Ignore the mathematic calculation part (Detection phase).
    if menu.options.skip_calc:
      settings.SKIP_CALC = True

    # Confirm the time-based technique with a plain, uncomputed delay (Detection phase).
    if menu.options.skip_subst:
      settings.SKIP_SUBST = True

    # Target URL reload.
    if menu.options.url_reload and menu.options.data:
      settings.URL_RELOAD = True
    elif menu.options.url_reload:
      warn_msg = "The '--url-reload' switch has no effect without the '--data' option."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

    if menu.options.flush_session:
      session_handler.flush()
    session_handler.store_waf_status(url)

    url = check_value_inside_boundaries(url, http_request_method)

    if menu.options.level is not None and menu.options.level is not False:
      settings.INJECTION_LEVEL = int(menu.options.level)
      if settings.INJECTION_LEVEL not in (settings.DEFAULT_INJECTION_LEVEL, settings.COOKIE_INJECTION_LEVEL, settings.HTTP_HEADER_INJECTION_LEVEL):
        err_msg = "The value for option '--level' must be an integer value from range [1, 3]."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
    else:
      settings.INJECTION_LEVEL = settings.DEFAULT_INJECTION_LEVEL

    if menu.options.level and settings.INJECTION_LEVEL >= settings.DEFAULT_INJECTION_LEVEL:
        settings.USER_APPLIED_LEVEL = settings.INJECTION_LEVEL

    # -p naming a header/cookie needs a higher level than the default - bump it automatically.
    if not menu.options.level and menu.options.test_parameter:
      level = level_named_by_test_parameter()
      if level:
        settings.INJECTION_LEVEL = settings.USER_APPLIED_LEVEL = level

    # A marker placed in a header or a cookie picks the injection point out the same way '-p' does,
    # so it calls for the same level - and without it the place is tested with boundaries that
    # cannot break out of anything, which reads as a header that is not injectable.
    if not menu.options.level and settings.CUSTOM_INJECTION_MARKER:
      if settings.INJECTION_MARKER_LOCATION.HTTP_HEADERS or settings.INJECTION_MARKER_LOCATION.CUSTOM_HTTP_HEADERS:
        settings.INJECTION_LEVEL = settings.USER_APPLIED_LEVEL = settings.HTTP_HEADER_INJECTION_LEVEL
      elif settings.INJECTION_MARKER_LOCATION.COOKIE:
        settings.INJECTION_LEVEL = settings.USER_APPLIED_LEVEL = settings.COOKIE_INJECTION_LEVEL

    if not settings.USER_APPLIED_LEVEL :
      settings.INJECTION_LEVEL = settings.USER_APPLIED_LEVEL = session_handler.applied_levels(url, http_request_method)

    # Define the level of tests to perform.
    if not settings.apply_injection_level():
      err_msg = "The value for option '--level' "
      err_msg += "must be an integer value from range [1, 3]."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    if menu.options.ignore_session:
      # Ignore session
      session_handler.ignore()

    # Check provided parameters for tests
    checks.check_provided_parameters()

    # Check if defined character used for splitting cookie values.
    if menu.options.cdel:
     settings.COOKIE_PARAM_DELIMITER = menu.options.cdel

    if menu.options.tech and settings.USER_APPLIED_TECHNIQUE != None:
      settings.USER_APPLIED_TECHNIQUE = True
    else:
      settings.USER_APPLIED_TECHNIQUE = None
      # Every technique: what a stored session names narrows the parameter it was stored for, not the run.
      menu.options.tech = ''.join([str(x) for x in settings.AVAILABLE_TECHNIQUES])

    menu.options.tech = menu.options.tech.lower()
    # The classic technique is named for how its result comes back now, so its letter moved with it.
    for legacy, current in settings.LEGACY_TECHNIQUE_LETTERS.items():
      menu.options.tech = menu.options.tech.replace(legacy, current)
    if menu.options.eval_sink:
      # 'py' and 'python' name the same language, here as for '--interpreter'.
      menu.options.eval_sink = settings.resolve_language(menu.options.eval_sink)
      if menu.options.eval_sink not in (settings.EVAL_ALL_LANGUAGES,) + settings.SUPPORTED_EVAL_LANGUAGES:
        err_msg = "You defined an invalid language '" + menu.options.eval_sink + "' for '--eval'. "
        err_msg += "Currently, the only supported " + ("one is ", "ones are ")[len(settings.SUPPORTED_EVAL_LANGUAGES) != 1]
        err_msg += ", ".join("'" + _ + "'" for _ in settings.SUPPORTED_EVAL_LANGUAGES) + "."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      # Everything the payloads are built from follows the language that was named.
      if menu.options.eval_sink != settings.EVAL_ALL_LANGUAGES:
        settings.set_eval_grammar(menu.options.eval_sink)
    # The evaluation sink was named with '--technique=e' before '--eval' existed, and still is.
    if settings.USER_APPLIED_TECHNIQUE and settings.EVAL_TECHNIQUE_LETTER in menu.options.tech:
      menu.options.eval_sink = menu.options.eval_sink or settings.EVAL_ALL_LANGUAGES
      remaining = menu.options.tech.replace(settings.EVAL_TECHNIQUE_LETTER, "")
      if remaining:
        warn_msg = "Code injection is selected with the '--eval' option now, and the technique is "
        warn_msg += "chosen separately with '--technique', so only code injection is tested."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      menu.options.tech = "".join(settings.EVAL_CAPABLE_TECHNIQUES)
    if menu.options.oob and settings.USER_APPLIED_TECHNIQUE:
      err_msg = "The switch '--oob' selects the out-of-band technique on its own, so it cannot be "
      err_msg += "combined with '--technique'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    # Check for skipping injection techniques.
    if menu.options.skip_tech:
      # Convert injection technique(s) to lowercase
      menu.options.skip_tech = menu.options.skip_tech.lower()
      settings.SKIP_TECHNIQUES = True
      if settings.USER_APPLIED_TECHNIQUE:
        err_msg = "The options '--technique' and '--skip-technique' cannot be used "
        err_msg += "simultaneously (i.e. only one option must be set)."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      else:
        menu.options.tech = "".join(settings.AVAILABLE_TECHNIQUES)
      for skip_tech_name in settings.AVAILABLE_TECHNIQUES:
        if skip_tech_name in menu.options.skip_tech:
          menu.options.tech = menu.options.tech.replace(skip_tech_name, "")
      if len(menu.options.tech) == 0:
        err_msg = "Aborted the detection procedure due to skipping all injection techniques."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)

    """
    Nothing is checked here about which techniques reach the evaluation sink.

    Every technique '--technique' can name reaches it, and the out-of-band one carries whichever
    sink it is given - so there is no unreachable combination left to refuse, and nothing to leave
    out of a list the user narrowed. What stood here refused a run that named no technique at all,
    which is the one that asks for all of them.
    """

    # Named by the constant the technique's letter lives in, so the letter is written once.
    if menu.options.oob:
      menu.options.tech = settings.OOB_TECHNIQUE_LETTER

    # Check the file-destination
    if menu.options.file_write is not None and not menu.options.file_dest:
      err_msg = "You must specify the host's absolute filepath to write (i.e. '--file-dest')."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    if menu.options.file_dest and menu.options.file_write == None:
      err_msg = "You must enter the '--file-write' parameter."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    # The remote destination must be an absolute filepath (Unix-style, Windows drive-letter, or UNC).
    if menu.options.file_dest and not (menu.options.file_dest.startswith(("/", "\\")) or \
       re.match(r"^[A-Za-z]:[\\/]", menu.options.file_dest)):
      err_msg = "The value for option '--file-dest' must be an absolute filepath "
      err_msg += "(e.g. '/tmp/file' or 'C:\\Windows\\Temp\\file')."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    # Check the local file to write, before any tests are performed.
    if menu.options.file_write is not None:
      if not os.path.exists(menu.options.file_write):
        err_msg = "The specified local file '" + menu.options.file_write + "' does not exist."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      if not os.path.isfile(menu.options.file_write):
        err_msg = "The specified path '" + menu.options.file_write + "' is not a file."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)

    # Check if defined "--url" or "-m" option.
    if url:
      session_handler.store_given_credentials(url)
      try:
        try:
          # The page the target answered with, kept off the response already in hand.
          requests.capture_original_page(response)
          """
          The second sample, and the regions it marks as moving on their own, are what a parameter
          is compared against - so they are worth a request only where something compares one: the
          boolean technique, which reads its answers by comparing pages unless '--string',
          '--not-string', '--regexp' or '--code' names what an answer looks like, and the dynamism
          check, which decides anything only under '--skip-static'.
          """
          if not settings.LIKELY_RESUME and (menu.options.skip_static or \
             (checks.technique_selected("b", eval_sink=bool(menu.options.eval_sink)) and not checks.boolean_oracle_given())):
            requests.is_url_content_stable(settings.INIT_CONNECTION_URL or url, response, settings.INIT_CONNECTION_FETCH_TIME, http_request_method)
          if not settings.LIKELY_RESUME and menu.options.skip_static:
            info_msg = "Performing heuristic (passive) test on the target URL."
            settings.print_data_to_stdout(settings.print_info_msg(info_msg))
          # Webpage encoding detection.
          requests.encoding_detection(response)
          # Procedure for target application identification
          requests.application_identification(url, response)
          # Procedure for target server identification.
          requests.server_identification(response)
          # Specifies the technology supporting the web application
          requests.technology_identification(response)
          # Procedure for target server's operating system identification.
          if not settings.IDENTIFIED_TARGET_OS:
            requests.os_identification(response)
          if settings.IDENTIFIED_TARGET_OS or settings.OS_HINTED:
            # Store the Server's root dir
            settings.DEFAULT_WEB_ROOT = settings.WEB_ROOT
            if menu.options.is_admin or menu.options.is_root and not menu.options.current_user:
              menu.options.current_user = True
            # Define Python working directory.
            checks.define_py_working_dir()
            # Check for wrong flags.
            checks.check_wrong_flags()
          else:
            checks.user_defined_os()
        except (KeyError, AttributeError):
          pass
        # A WAF/IPS was found in front of the target, so answer it before the payloads are built.
        checks.apply_waf_evasion()
        # Load tamper scripts
        if menu.options.tamper:
          if not settings.WAF_EVASION_APPLIED:
            settings.USER_APPLIED_TAMPER = menu.options.tamper
          checks.tamper_scripts(stored_tamper_scripts=False)
          # Prime whitespace-mutating tampers before capturing settings.WHITESPACES.
          checks.perform_payload_modification(payload="")
      except AttributeError:
        pass

    else:
      err_msg = "You must specify the target URL."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    # A target that wants credentials is settled with them ahead of every technique, and of every
    # request that reads its page: asked for at the first response time instead, a run that tests no
    # time-based technique never asked at all, and the techniques before it were spent on a page that
    # was only ever the login challenge. Here, with the session open, so what an earlier run found is read.
    if settings.UNAUTHORIZED_RESPONSE is not None:
      unauthorized, settings.UNAUTHORIZED_RESPONSE = settings.UNAUTHORIZED_RESPONSE, None
      requests.resolve_unauthorized(url, http_request_method, unauthorized)

    # Said before anything is tested, so what the request already carries is known going in.
    if menu.options.jwt:
      checks.scan_jwts(url, filename, http_request_method)
    else:
      checks.jwt_heuristic(url, filename)

    # Named nowhere by the target and answered to all the same, so tested like any other parameter.
    if menu.options.mine_params:
      # A form the target is posted is mined first, and what it answers to there is added to it.
      if mining.form_body():
        mined = mining.mine_parameters(url, http_request_method, body=True)
        if mined:
          menu.options.data = settings.USER_DEFINED_POST_DATA = settings.USER_DEFINED_POST_DATA + settings.POST_DATA_PARAM_DELIMITER + settings.POST_DATA_PARAM_DELIMITER.join(name + "=" + settings.MINED_PARAMETER_VALUE for name in mined)
      mined = mining.mine_parameters(url, http_request_method)
      if mined:
        url = url + (settings.URL_PARAM_DELIMITER if "?" in url else "?") + settings.URL_PARAM_DELIMITER.join(name + "=" + settings.MINED_PARAMETER_VALUE for name in mined)

    # Retrieve everything from the supported enumeration options.
    if menu.options.enum_all:
      checks.enable_all_enumeration_options()
    controller.do_check(url, http_request_method, filename)
    return filename

  # Accidental stop / restart of the target host server.
  except (_http_client.BadStatusLine, SocketError) as err_msg:
    if any((settings.REVERSE_TCP, settings.BIND_TCP)):
      err_msg = "Failed to establish a connection."
    else:
      err_msg = "The target host is not responding."
      err_msg += " Please ensure it is up and try again."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    logs.print_logs_notification(filename, url)
    # A single target ends here as said; returning started the whole target over in the next pass of run().
    if any((settings.REVERSE_TCP, settings.BIND_TCP)) or not (settings.MULTI_TARGETS or settings.CRAWLING):
      raise SystemExit(settings.EXIT_FAILURE)

  # Ctrl-C before controller.do_check() even starts (rare - do_check() has
  # its own handling for everything inside it).
  except KeyboardInterrupt:
    checks.handle_early_interrupt(filename, url)
    return

"""
Everything a run does before it has a target, and the dispatch that finds them.

Called rather than executed on import: what the module does on the way in is otherwise the
program itself, and nothing above can be reached without running all of it.
"""
"""
The level a '-p' list calls for: a header named by any of its names, or a cookie or one of its parameters.
"""
def level_named_by_test_parameter():
  test_names = [_.lower() for _ in checks.parse_parameter_list(menu.options.test_parameter or "")]
  raw_headers = menu.options.headers or menu.options.header
  custom_header_names = [h.split(":", 1)[0].strip().lower() for h in raw_headers.split(settings.END_LINE.ESCAPED_LF) if ":" in h] if raw_headers else []
  cookie_names = [c.split("=", 1)[0].strip().lower() for c in (menu.options.cookie or "").split(menu.options.cdel or settings.COOKIE_PARAM_DELIMITER) if "=" in c]
  if checks.any_header_named(test_names) or any(name in custom_header_names for name in test_names):
    return settings.HTTP_HEADER_INJECTION_LEVEL
  if "cookie" in test_names or any(name in cookie_names for name in test_names):
    return settings.COOKIE_INJECTION_LEVEL
  return None

"""
The character '--param-del' names splits the query and the body alike, wherever it is found.
"""
def set_parameter_delimiters(url):
  if not menu.options.pdel:
    return
  if menu.options.data and not settings.CRAWLING and menu.options.pdel in menu.options.data:
    settings.POST_DATA_PARAM_DELIMITER = menu.options.pdel
  if url and menu.options.pdel in url:
    settings.URL_PARAM_DELIMITER = menu.options.pdel

def run():
  # Bound here and read back by scan_parsed_targets(), which walks a list of targets in turn.
  global response, url, filename

  try:
    filename = ""

    # Settled before a target is in hand - see src/core/startup.py.
    startup.bootstrap()

    for os_checks_num in range(0, int(settings.OS_CHECKS_NUM)):
      # Check if defined "--list-tampers" option.
      if menu.options.list_tampers:
        checks.list_tamper_scripts()
        raise SystemExit()

      # Check if defined "--dependencies" option.
      if menu.options.dependencies:
        checks.list_dependencies()
        raise SystemExit()

      # Check if defined "--ignore-dependencies" option.
      if not menu.options.ignore_dependencies:
        checks.third_party_dependencies()

      # Before the target is touched: a mistyped option is the user's to correct, not the target's
      # to be probed over.
      checks.validate_tamper_scripts()
      hooks.load_scripts()
      checks.validate_modules()
      checks.validate_test_selection()
      checks.apply_injection_type()
      checks.validate_techniques()
      checks.validate_options()

      # Check if defined "--update" option.
      if menu.options.update:
        update.updater()

      # Check if defined "--install" option.
      if menu.options.install:
        install.installer()
        raise SystemExit()

      # Check if defined "--purge" option.
      if menu.options.purge:
        purge.purge()

      # Everything the options say, settled before a target is contacted - see options.py.
      options.validate()
      # Enable detection phase
      settings.DETECTION_PHASE = True

      # Parse target and data from HTTP proxy logs (i.e. Burp / WebScarab).
      if menu.options.requestfile and menu.options.logfile:
        err_msg = "The '-r' option is unlikely to work combined with the '-l' option."
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)
      elif menu.options.requestfile or menu.options.logfile:
        parser.logfile_parser()

      # A specification names its own targets, so it is read the way a request file is read.
      if menu.options.openapi:
        from src.core.parse import openapi
        openapi.openapi_parser()

      # Say whether a newer version exists; applying it is left to '--update'.
      if settings.CHECK_FOR_UPDATES_ON_START:
        update.check_for_update()

      # Check if option is "--url" for single url test.
      if menu.options.sitemap_url:
        url = menu.options.sitemap_url
      else:
        url = menu.options.url

      menu.options.data = checks.quote_lone_json_markers(menu.options.data)
      if menu.options.data and not settings.CRAWLING:
        settings.USER_DEFINED_POST_DATA = menu.options.data
      set_parameter_delimiters(url)

      http_request_method  = checks.check_http_method(url)
      # A request / proxy log file holding more than one request is tested target by target.
      if len(settings.MULTI_REQUEST_TARGETS) > 1 and not settings.CRAWLING:
        settings.MULTI_TARGETS = True
        menu.options.batch = True
        scan_parsed_targets(os_checks_num)
        raise SystemExit()
      if not settings.STDIN_PARSING and not menu.options.bulkfile and not settings.CRAWLING:
        if os_checks_num == 0:
          settings.INIT_TEST = True
        # Skip upfront detection-only probes below when a stored technique already exists.
        settings.LIKELY_RESUME = session_handler.has_any_stored_technique(url, http_request_method)
        response, url = url_response(url, http_request_method)
        if response is not False:
          filename = logs.logs_filename_creation(url)
          session_handler.restore_waf_status(url)
          session_handler.restore_target_os(url)
          session_handler.restore_target_arch(url)
          main(filename, url, http_request_method)
        else:
          err_msg = "Unable to establish a connection with the target URL."
          settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
          raise SystemExit(settings.EXIT_FAILURE)

      else:
        output_href = []
        output_forms = []
        # Check if option is "-m" for multiple urls test.
        if menu.options.bulkfile:
          bulkfile = menu.options.bulkfile
          if os_checks_num == 0:
            info_msg = "Parsing targets using the '" + os.path.split(bulkfile)[1] + "' file. "
            settings.print_data_to_stdout(settings.print_info_msg(info_msg))
          
          if not os.path.exists(bulkfile):
            err_msg = "It seems the '" + bulkfile + "' file does not exist."
            settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
            raise SystemExit(settings.EXIT_FAILURE)

          elif os.stat(bulkfile).st_size == 0:
            err_msg = "It seems the '" + bulkfile + "' file is empty."
            settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
            raise SystemExit(settings.EXIT_FAILURE)

          else:
            settings.MULTI_TARGETS = True
            menu.options.batch = True
            with open(menu.options.bulkfile, encoding="utf-8-sig") as f:
              lines = [line for line in f if line.strip() and not line.lstrip().startswith("#")]
            bulkfile = [x for x in (parse_target_line(line) for line in lines) if x]
            # A line that names no usable target is dropped, and a list is long enough that dropping
            # one quietly would never be noticed - so how many went is said before the run starts.
            skipped = len(lines) - len(bulkfile)
            if skipped:
              warn_msg = "Skipped " + str(skipped) + " line" + ("s" if skipped > 1 else "")
              warn_msg += " that named no target within scope."
              settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

        # Check if option "--crawl" is enabled.
        if settings.CRAWLING:
          settings.CRAWLING_PHASE = True
          url_num = 1
          if not menu.options.bulkfile and not settings.STDIN_PARSING:
            crawling_list = 1
            output_href = crawler.crawler(url, url_num, crawling_list, http_request_method)
            output_href.append(url)
            output_forms += crawler.crawled_forms
          else:
            if settings.STDIN_PARSING:
              # --crawl requires the full target list; stream only plain stdin targets.
              bulkfile = list(stdin_parsing_target(os_checks_num))
            crawling_list = len(bulkfile)
            for url in bulkfile:
              output_href += (crawler.crawler(url, url_num, crawling_list, http_request_method))
              output_forms += crawler.crawled_forms
              url_num += 1
            output_href = output_href + bulkfile
            output_href = [x for x in output_href if x not in settings.HREF_SKIPPED]
          if not menu.options.shellshock:
            try:
              output_href = crawler.normalize_results(output_href)
            except SystemExit:
              # No GET links; continue if crawled POST forms are available.
              if not output_forms:
                raise
              output_href = []
          settings.CRAWLING_PHASE = False
        else:
          filename = None
          if not settings.STDIN_PARSING:
            output_href = output_href + bulkfile

        # Stream plain stdin targets as they arrive; total_href stays None until the stream ends.
        if settings.STDIN_PARSING and not settings.CRAWLING:
          # The same items in the same order, with anything seen before left out.
          def _dedupe_lazy(iterable):
            seen = set()
            for x in iterable:
              if x and x not in seen:
                seen.add(x)
                yield x
          clean_output_href = _dedupe_lazy(stdin_parsing_target(os_checks_num))
          total_href = None
        else:
          # Removing duplicates from list (order-preserving, O(n)).
          clean_output_href = []
          seen_href = set()
          for x in output_href:
            if x not in seen_href:
              seen_href.add(x)
              clean_output_href.append(x)
          # Removing empty elements from list.
          clean_output_href = [x for x in clean_output_href if x]
          if len(output_href) != 0:
            if filename is not None:
              filename = crawler.store_crawling(output_href)
          total_href = len(clean_output_href)

        # Removing duplicates from the identified (crawled) forms (order-preserving, O(n)).
        clean_output_forms = []
        seen_forms = set()
        for x in output_forms:
          if x not in seen_forms:
            seen_forms.add(x)
            clean_output_forms.append(x)

        # Merge target/form counts into one message (total_href is None in lazy stdin mode).
        summary_parts = []
        if total_href:
          summary_parts.append(str(total_href) + " target" + "s"[total_href == 1:])
        if len(clean_output_forms) != 0:
          summary_parts.append(str(len(clean_output_forms)) + " form" + "s"[len(clean_output_forms) == 1:])
        if summary_parts:
          info_msg = "Found a total of " + " and ".join(summary_parts) + "."
          if settings.SKIPPED_OUT_OF_SCOPE:
            info_msg += " Skipped " + str(len(settings.SKIPPED_OUT_OF_SCOPE)) + " target" + "s"[len(settings.SKIPPED_OUT_OF_SCOPE) == 1:] + " out of scope."
          settings.print_data_to_stdout(settings.print_info_msg(info_msg))

        # Test crawled POST forms first; their method/data are handled separately.
        form_num = 0
        orig_data = menu.options.data
        orig_user_defined_post_data = settings.USER_DEFINED_POST_DATA
        for form_url, form_data in clean_output_forms:
          if check_for_injected_url(form_url):
            prompt_skip_vulnerable_host(form_url)
            if settings.SKIP_VULNERABLE_HOST:
              form_num += 1
              info_msg = "Skipping form URL '" + form_url + "' (" + str(form_num) + "/" + str(len(clean_output_forms)) + ")."
              settings.print_data_to_stdout(settings.print_info_msg(info_msg))
              continue
          else:
            # The answer was given for the host it was asked about, so it says nothing about this one.
            settings.SKIP_VULNERABLE_HOST = None
          form_num += 1
          perform_check = True
          while True:
            settings.print_data_to_stdout(settings.print_message("[" + str(form_num) + "/" + str(len(clean_output_forms)) + "] FORM - POST " + form_url + " - " + form_data))
            message = "Do you want to use form #" + str(form_num) + " for testing? [Y/n/q] "
            next_form = common.read_input(message, default="Y", check_batch=True)
            if next_form in settings.CHOICE_YES:
              info_msg = "Testing form '" + form_url + "'."
              settings.print_data_to_stdout(settings.print_info_msg(info_msg))
              break
            elif next_form in settings.CHOICE_NO:
              perform_check = False
              break
            elif next_form in settings.CHOICE_QUIT:
              raise SystemExit()
            else:
              common.invalid_option(next_form)
              pass
          if perform_check:
            has_blank_fields = re.search(settings.EMPTY_FORM_FIELDS_REGEX, form_data) is not None
            edit_msg = "Edit POST data [default: " + form_data + "]"
            if has_blank_fields:
              edit_msg += " (Warning: blank fields detected)"
            edit_msg += ": "
            form_data = common.read_input(edit_msg, default=form_data, check_batch=True)
            if re.search(settings.EMPTY_FORM_FIELDS_REGEX, form_data):
              fill_msg = "Do you want to fill blank fields with random values? [Y/n] "
              if common.read_input(fill_msg, default="Y", check_batch=True) in settings.CHOICE_YES:
                form_data = crawler.random_fill_blank_fields(form_data)
            if menu.options.threads <= 1:
              threads_msg = "Please enter number of threads? [Enter for " + str(menu.options.threads) + " (current)] "
              threads_answer = common.read_input(threads_msg, default=str(menu.options.threads), check_batch=True)
              try:
                threads_value = int(threads_answer)
                if threads_value > 1:
                  menu.options.threads = threads_value
                  settings.THREADS = min(threads_value, settings.MAX_THREADS)
                  if threads_value > settings.MAX_THREADS:
                    warn_msg = "Setting '--threads' to the maximum of " + str(settings.MAX_THREADS) + " concurrent HTTP requests."
                    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
                elif threads_value < 1:
                  common.invalid_option(threads_answer)
              except ValueError:
                common.invalid_option(threads_answer)
            if os_checks_num == 0:
              settings.INIT_TEST = True
            # Reset the injection level
            if settings.INJECTION_LEVEL > settings.HTTP_HEADER_INJECTION_LEVEL:
              settings.INJECTION_LEVEL = 1
            settings.reset_target_state(menu.options)
            menu.options.url = form_url
            menu.options.data = form_data
            settings.USER_DEFINED_POST_DATA = form_data
            settings.IGNORE_USER_DEFINED_POST_DATA = False
            init_injection(form_url)
            try:
              response, form_url = url_response(form_url, settings.HTTPMETHOD.POST)
              if response is not False:
                filename = logs.logs_filename_creation(form_url)
                session_handler.restore_waf_status(form_url)
                session_handler.restore_target_os(form_url)
                session_handler.restore_target_arch(form_url)
                main(filename, form_url, settings.HTTPMETHOD.POST)
            except KeyboardInterrupt:
              checks.handle_early_interrupt(filename, form_url)
            except (Exception, SystemExit):
              target_failed(form_url)
            menu.options.data = orig_data
            settings.USER_DEFINED_POST_DATA = orig_user_defined_post_data

        url_num = 0
        href_count_suffix = ("/" + str(total_href)) if total_href is not None else ""
        for url, is_last_href in with_is_last(clean_output_href):
          if check_for_injected_url(url):
            prompt_skip_vulnerable_host(url)

            if settings.SKIP_VULNERABLE_HOST:
              url_num += 1
              info_msg = "Skipping URL '" + url + "' (" + str(url_num) + href_count_suffix + ")."
              settings.print_data_to_stdout(settings.print_info_msg(info_msg))

          if not check_for_injected_url(url) or settings.SKIP_VULNERABLE_HOST is False:
            if not check_for_injected_url(url):
              settings.SKIP_VULNERABLE_HOST = None
            http_request_method = checks.check_http_method(url)
            if (settings.CRAWLING and re.search(r"(.*?)\?(.+)", url) or menu.options.shellshock) or settings.MULTI_TARGETS:
              url_num += 1
              perform_check = True
              while True:
                settings.print_data_to_stdout(settings.print_message("[" + str(url_num) + href_count_suffix + "] URL - " + http_request_method + " " + url))
                message = "Do you want to use URL #" + str(url_num) + " for testing? [Y/n] "
                next_url = common.read_input(message, default="Y", check_batch=True)
                if next_url in settings.CHOICE_YES:
                  info_msg = "Testing URL '" + url + "'."
                  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
                  break
                elif next_url in settings.CHOICE_NO:
                  perform_check = False
                  if is_last_href:
                    raise SystemExit()
                  else:
                    break
                elif next_url in settings.CHOICE_QUIT:
                  raise SystemExit()
                else:
                  common.invalid_option(next_url)
                  pass
              if perform_check:
                if settings.CRAWLING:
                  split_url = _urllib.parse.urlsplit(url)
                  if re.search(settings.EMPTY_FORM_FIELDS_REGEX, split_url.query):
                    edit_msg = "Edit URL [default: " + url + "] (Warning: blank fields detected): "
                    url = common.read_input(edit_msg, default=url, check_batch=True)
                    split_url = _urllib.parse.urlsplit(url)
                    if re.search(settings.EMPTY_FORM_FIELDS_REGEX, split_url.query):
                      fill_msg = "Do you want to fill blank fields with random values? [Y/n] "
                      if common.read_input(fill_msg, default="Y", check_batch=True) in settings.CHOICE_YES:
                        url = _urllib.parse.urlunsplit(split_url._replace(query=crawler.random_fill_blank_fields(split_url.query)))
                if os_checks_num == 0:
                  settings.INIT_TEST = True
                # Reset the injection level
                if settings.INJECTION_LEVEL > settings.HTTP_HEADER_INJECTION_LEVEL:
                  settings.INJECTION_LEVEL = 1
                settings.reset_target_state(menu.options)
                menu.options.url = url
                init_injection(url)
                try:
                  response, url = url_response(url, http_request_method)
                  if response is not False:
                    filename = logs.logs_filename_creation(url)
                    session_handler.restore_waf_status(url)
                    session_handler.restore_target_os(url)
                    session_handler.restore_target_arch(url)
                    main(filename, url, http_request_method)
                except KeyboardInterrupt:
                  checks.handle_early_interrupt(filename, url)
                except (Exception, SystemExit):
                  target_failed(url)
            else:
              url_num += 1
              settings.print_data_to_stdout(settings.print_message("[" + str(url_num) + href_count_suffix + "] Skipping URL - " + http_request_method + " " + url))

          if is_last_href:
            raise SystemExit()

  except KeyboardInterrupt:
    try:
      checks.user_aborted(filename, url)
    except NameError:
      abort_msg = "User quit (Ctrl-C pressed)."
      settings.print_data_to_stdout(settings.print_abort_msg(abort_msg))
    har.write()
    raise checks.exit()

  except EOFError:
    err_msg = "Exiting, due to EOFError."
    settings.print_data_to_stdout(settings.print_error_msg(err_msg))
    har.write()
    raise checks.exit(settings.EXIT_FAILURE)

  except SystemExit as err_msg:
    # Also where the run ends before any result is written, since the requests were made all the same.
    har.write()
    raise checks.exit(err_msg.code)

"""
A run, including the ways it can end.

Named here rather than left in 'commix.py', because an installed 'commix' command never reads that
file - the two would otherwise be the same program ending in two different ways.
"""
def entry_point():
  try:
    run()
  except SystemExit as err_msg:
    # Raised as it was given: a caller that reads the exit code is told whether the run ended the
    # way it meant to, and a bare one is zero as it always was.
    from src.utils import logs
    logs.finalize_report(err_msg.code)
    raise SystemExit(err_msg.code)
  except KeyboardInterrupt:
    raise SystemExit()
  except IndentationError as err_msg:
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit()
  except:
    from src.utils import common
    from src.utils import logs
    logs.finalize_report(settings.EXIT_FAILURE)
    har.write()
    common.unhandled_exception()
    # A run that crashed did not end the way it meant to, and a caller reading the exit code is told so.
    raise SystemExit(settings.EXIT_FAILURE)

# eof
