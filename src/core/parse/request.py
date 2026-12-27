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
import re
import json
import base64
import binascii
from src.core.parse import cmdline as menu
from src.utils import settings
from src.core.controller import checks
from src.thirdparty.six.moves import urllib as _urllib

"""
Extract a single header's value from a raw "Name: value" line, or None if it's a different header.
"""
def _extract_header_value(header_name, line):
  # Header names are case-insensitive, so match them as sent rather than reshaping them.
  # A field name ends at the colon and the whitespace around its value is optional (RFC 9112),
  # so neither the literal space this used to require, nor that whitespace, is part of the value.
  match = re.findall(r"(?i)^" + re.escape(header_name) + r":[ \t]*(.*)", line)
  return "".join([str(i) for i in match]).strip(" \t") if match else None

"""
Error message for invalid data.
"""
def _invalid_data(request_file):
  err_msg = "It seems the "
  err_msg += "'" + request_file + "'"
  err_msg += " file does not contain a valid HTTP request."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
Every entry of a HAR (HTTP Archive) export, rebuilt as the raw request text '_parse_request'
already reads - the format Chrome, Firefox and Burp all export traffic as, and the one '--har'
writes a run's own traffic to, but had no way back in until now.
"""
def _parse_har(content):
  try:
    document = json.loads(content)
  except ValueError:
    return None
  entries = document.get("log", {}).get("entries") if isinstance(document, dict) else None
  if not isinstance(entries, list):
    return None

  requests = []
  for entry in entries:
    req = entry.get("request") if isinstance(entry, dict) else None
    if not isinstance(req, dict) or not req.get("url") or not req.get("method"):
      continue
    parsed_url = _urllib.parse.urlparse(req["url"])
    path = parsed_url.path or "/"
    if parsed_url.query:
      path += "?" + parsed_url.query

    # The address is written whole, as it is the only place the entry says which scheme it was made over.
    if parsed_url.scheme.lower() in settings.DEFAULT_PORTS and parsed_url.netloc:
      path = parsed_url.scheme + "://" + parsed_url.netloc.rsplit("@", 1)[-1] + path
    lines = [req["method"] + " " + path + " HTTP/1.1"]
    host_present = False
    for header in req.get("headers") or []:
      name, value = header.get("name", ""), header.get("value", "")
      if not name:
        continue
      if name.lower() == settings.HOST.lower():
        host_present = True
      lines.append(name + ": " + value)
    if not host_present:
      lines.append(settings.HOST + ": " + parsed_url.netloc)

    post_data = req.get("postData") or {}
    body = post_data.get("text") or ""
    # HAR may give a form's fields as 'params' alone; they are decoded, so they are encoded back.
    if not body and post_data.get("params"):
      if "multipart" in (post_data.get("mimeType") or "").lower():
        warn_msg = "The multipart body of a HAR entry is given as its fields only, so it cannot be rebuilt."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      else:
        body = "&".join(_urllib.parse.quote_plus(_.get("name") or "") + "=" + _urllib.parse.quote_plus(_.get("value") or "") for _ in post_data["params"])
    requests.append(settings.END_LINE.LF.join(lines) + settings.END_LINE.LF + settings.END_LINE.LF + body)
  return requests

"""
Write the address a log keeps beside a request into its request line, since the request itself names no scheme.
"""
def _with_logged_address(request, scheme, port, given_host=None):
  match = re.search(r"(?im)^" + settings.HOST + r":[ \t]*([^\s]+)", request)
  if not match:
    return request
  host = given_host or match.group(1)
  if not re.search(r":\d+\Z", host) and str(port) != str(settings.DEFAULT_PORTS[scheme]):
    host += ":" + str(port)
  return re.sub(r"\A(\W*\w+ +)(?=/)", lambda line: line.group(1) + scheme + "://" + host, request, count=1)

"""
Split the content of a request / proxy log file into the single requests it holds.
"""
def _split_requests(content, given_host=None):
  # A HAR export is JSON through and through, so it is told apart from the rest before any of the
  # text-based formats below get a chance to misread it.
  har_requests = _parse_har(content)
  if har_requests is not None:
    return har_requests

  # A proxy log export delimits its entries with rows of '=', responses among them.
  if re.search(settings.PROXY_LOG_REQUEST_REGEX, content, re.I | re.S):
    requests = []
    # Only blocks opening on a method token are requests, which leaves the responses out.
    for match in re.finditer(settings.PROXY_LOG_REQUEST_REGEX, content, re.I | re.S):
      # The row above a request names the address it was made to; only the text right before it is read.
      entry = re.search(settings.PROXY_LOG_ENTRY_REGEX, content[max(0, match.start() - settings.PROXY_LOG_ENTRY_LENGTH):match.start()], re.I)
      requests.append(_with_logged_address(match.group(1), entry.group(1).lower(), entry.group(2), given_host) if entry else match.group(1))
    return requests

  # An XML history export keeps every request base64-encoded, with its port stored apart.
  if re.search(settings.PROXY_LOG_XML_REQUEST_REGEX, content, re.I | re.S):
    requests = []
    for port, scheme, encoded in re.findall(settings.PROXY_LOG_XML_REQUEST_REGEX, content, re.I | re.S):
      scheme = scheme.lower()
      try:
        request = base64.b64decode(encoded).decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
      except (binascii.Error, TypeError, UnicodeDecodeError):
        continue
      # The host line carries no port, so put back the one the log kept beside it.
      match = re.search(r"(?im)^" + settings.HOST + r":.+", request)
      if match:
        host = match.group(0).strip()
        if not re.search(r":\d+\Z", host) and str(port) != str(settings.DEFAULT_PORTS[scheme or "http"]):
          request = request.replace(host, host + ":" + str(port))
      requests.append(_with_logged_address(request, scheme, port, given_host) if scheme else request)
    return requests

  return [content]

"""
Skip a request asking for a static file, which has nothing to inject into unless it names a query or carries the marker.
"""
def _is_static_request(http_method, request_url):
  if http_method != settings.HTTPMETHOD.GET or any(_ in request_url for _ in (settings.INJECT_TAG, settings.CUSTOM_INJECTION_MARKER_CHAR, "?")):
    return False
  path = _urllib.parse.urlparse(request_url).path
  extension = os.path.splitext(path)[1].lstrip(".").lower()
  return bool(extension) and extension in [_.lower() for _ in settings.CRAWL_EXCLUDE_EXTENSIONS]

"""
Signature of a target, so the same endpoint logged again is not tested twice.
"""
def _target_signature(target):
  parsed = _urllib.parse.urlparse(target["url"])
  # The parameter names are what gets tested, so two requests differing only in values are one target.
  query_params = tuple(sorted(_urllib.parse.parse_qs(parsed.query, keep_blank_values=True)))
  try:
    data_params = tuple(sorted(_urllib.parse.parse_qs(target["data"] or "", keep_blank_values=True)))
  except (AttributeError, ValueError):
    data_params = ()
  return (target["method"], parsed.netloc, parsed.path, query_params, data_params)

"""
The extra headers of the command line that carry this name, in the order they were given.
"""
def _given_headers(name):
  given = (menu.options.headers or menu.options.header or "").split(settings.END_LINE.ESCAPED_LF)
  return [_ for _ in given if ":" in _ and _.partition(":")[0].strip().lower() == name.strip().lower()]

"""
Parse a single raw HTTP request into the target it describes.

'overridable' marks one that is tested: what the command line gives takes the place of what was captured.
"""
def _parse_request(request, request_file, overridable=False):
  request = re.sub(r"\A[^\w]+", "", request)
  # Line endings are normalised in the request line and the headers; the body keeps its own, line by line.
  match = re.search(r"\r?\n\r?\n", request)
  if match:
    request = request[:match.start()].replace(settings.END_LINE.CRLF, settings.END_LINE.LF) + settings.END_LINE.LF * 2 + request[match.end():].rstrip(settings.END_LINE.CRLF)
  else:
    request = request.replace(settings.END_LINE.CRLF, settings.END_LINE.LF)

  if "HTTP/" not in request:
    return None

  target = {
             "url" : "",
             "method" : "",
             "data" : "",
             "host" : None,
             "agent" : None,
             "cookie" : None,
             "referer" : None,
             "auth_type" : None,
             "auth_cred" : None,
             "headers" : "",
             "raw_headers" : ""
           }

  c = 1
  captured_cookies = []
  request_headers = [_ for _ in (menu.options.headers or menu.options.header or "").split(settings.END_LINE.ESCAPED_LF) if _]
  request_lines = request.split(settings.END_LINE.LF)
  while c < len(request_lines) and len(request_lines[c]) > 0 and ':' in request_lines[c]:
    x = request_lines[c].find(':')
    # Keep the name as it was sent: a header the target matches case-sensitively would break.
    header_name = request_lines[c][:x]
    header_value = request_lines[c][x + 1:]
    # One given with '-H' or '--headers' replaces the one captured; of two with the same name, the first does.
    given = _given_headers(header_name) if overridable else []
    if given:
      request_headers = [_ for _ in request_headers if _ not in given] + [given[0]]
    else:
      request_headers.append(header_name + ":" + header_value)
      captured_cookies.append(_extract_header_value(settings.COOKIE, request_headers[-1]))
    c += 1
  if c < len(request_lines) and len(request_lines[c]) == 0:
    c += 1
  # A body is sent as the file holds it, whatever its type: its lines keep their own endings.
  target["data"] = settings.END_LINE.LF.join(request_lines[c:]).rstrip(settings.END_LINE.LF) if c < len(request_lines) else ""
  target["raw_headers"] = settings.END_LINE.ESCAPED_LF.join(request_headers)

  # Safely determine HTTP method
  lines = request.strip().splitlines()
  if lines and len(lines[0].split()) >= 1:
    target["method"] = lines[0].split()[0]
  else:
    # fallback to default method if malformed/empty
    target["method"] = settings.HTTPMETHOD.GET

  # Safely extract request URL
  match = re.search(r"\s(.*?)\sHTTP/", request or "")
  request_url = match.group(1) if match else ""

  if not request_url:
    return None

  # A byte that is no text is written the way an address carries it.
  request_url = re.sub(settings.RAW_BYTE_REGEX, lambda match: _urllib.parse.quote(match.group(0), errors=settings.RAW_BYTE_HANDLER), request_url)
  # Check for other headers
  extra_headers = ""
  scheme = "http://"

  for line in request_headers:
    host_value = _extract_header_value(settings.HOST, line)
    if host_value is not None:
      target["host"] = host_value
      # The port a request was made to says what it spoke, where nothing else in it does.
      if re.search(r":443\s*\Z", host_value):
        scheme = "https://"
    agent_value = _extract_header_value(settings.USER_AGENT, line)
    if agent_value is not None:
      target["agent"] = agent_value
    cookie_value = _extract_header_value(settings.COOKIE, line)
    if cookie_value is not None:
      target["cookie"] = cookie_value
    referer_value = _extract_header_value(settings.REFERER, line)
    if referer_value is not None:
      target["referer"] = referer_value
    # Read through the same helper as the fields above, rather than against a pattern of its own:
    # unanchored and unescaped, as it was, the name matched anywhere in the line, so 'X-Authorization'
    # was taken for this field - its credentials adopted as the ones to authenticate with, and the
    # header itself dropped from the request, since what is read here is never added as an extra one.
    auth_value = _extract_header_value(settings.AUTHORIZATION, line)
    if auth_value is not None:
      auth_provided = auth_value.split()
      if auth_provided:
        target["auth_type"] = auth_provided[0].lower()
        # A scheme named with nothing after it carries no credentials to read.
        if target["auth_type"].lower() == settings.AUTH_TYPE.BASIC and len(auth_provided) > 1:
          try:
            # Add base64 padding if missing
            b64_string = auth_provided[1]
            b64_string += '=' * (-len(b64_string) % 4)
            target["auth_cred"] = base64.b64decode(b64_string).decode()
          except (binascii.Error, UnicodeDecodeError) as e:
            err_msg = "Invalid base64-encoded credentials provided in Authorization header: " + format(str(e))
            settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
            raise SystemExit(settings.EXIT_FAILURE)

        elif target["auth_type"].lower() == settings.AUTH_TYPE.DIGEST:
          if not menu.options.auth_cred:
            err_msg = "Use the '--auth-cred' option to provide a valid pair of "
            err_msg += "HTTP authentication credentials (i.e. '--auth-cred=admin:admin') "
            settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
            raise SystemExit(settings.EXIT_FAILURE)

    # Add extra headers
    else:
      # The name ends at the first colon, so a value carrying one of its own survives whole.
      match = re.match(r"([^:\s]+):[ \t]*(.*)", line)
      # Ignore some headers.
      if match and match.group(1).lower() not in [_.lower() for _ in (settings.CONTENT_LENGTH, settings.ACCEPT_ENCODING, \
         settings.CONNECTION, settings.PROXY_CONNECTION, settings.IF_MODIFIED_SINCE, settings.IF_NONE_MATCH)]:
        extra_headers += match.group(1) + ":" + match.group(2) + settings.END_LINE.ESCAPED_LF

  # A cookie may be captured over several headers (e.g. HTTP/2), and is sent in one.
  captured_cookies = [_ for _ in captured_cookies if _]
  if captured_cookies:
    target["cookie"] = "; ".join(captured_cookies)

  # Extra headers
  target["headers"] = extra_headers

  # Target URL
  if not target["host"]:
    return None

  # A line naming a path only is reached at the Host the request names, wherever else that name appears in it.
  if request_url.startswith("/"):
    request_url = scheme + target["host"] + request_url
  elif len(_urllib.parse.urlparse(request_url).scheme) == 0:
    request_url = scheme + request_url
  target["url"] = checks.check_http_s(request_url)

  if _is_static_request(target["method"], target["url"]):
    return None

  if overridable:
    _override_with_options(target)
  return target

"""
What '--cookie' and '--data' put in place of a request file's own. A proxy log keeps what each request carried.
"""
def _override_with_options(target):
  if not menu.options.requestfile:
    return
  if _command_line_options.get("cookie"):
    target["cookie"] = _command_line_options["cookie"]
  if _command_line_options.get("data") not in (None, False):
    target["data"] = _command_line_options["data"]
    # A request that carried no body is sent as one that does.
    if target["method"] == settings.HTTPMETHOD.GET:
      target["method"] = settings.HTTPMETHOD.POST

"""
Remember what was given on the command line, before any parsed request overwrites it.
"""
_command_line_options = {}
FALLBACK_OPTIONS = ("host", "agent", "cookie", "referer", "auth_type", "auth_cred")

# Keep the options the command line gave, so a request that does not carry one falls back to them and not to the previous target's.
def _keep_command_line_options():
  if not _command_line_options:
    for option in FALLBACK_OPTIONS + ("data",):
      _command_line_options[option] = getattr(menu.options, option, None)

"""
Apply a parsed target, so the scan that follows runs against that request.
"""
def apply_target(target):
  _keep_command_line_options()
  menu.options.url = target["url"]
  menu.options.data = target["data"] = checks.quote_lone_json_markers(target["data"])
  menu.options.headers = target["headers"]
  settings.RAW_HTTP_HEADERS = target["raw_headers"]
  settings.HTTP_METHOD = target["method"]
  # The request method follows the body, so a target without one must not inherit the previous body.
  settings.USER_DEFINED_POST_DATA = target["data"]
  settings.IGNORE_USER_DEFINED_POST_DATA = False
  # What a request does not carry falls back to the command line, never to the previous target.
  for option in FALLBACK_OPTIONS:
    value = target[option] if target[option] is not None else _command_line_options.get(option)
    setattr(menu.options, option, value)

"""
Parse every target described by a request / proxy log file.
"""
def parse_requests(request_file):
  if not os.path.exists(request_file):
    err_msg = "It seems the '" + request_file + "' file does not exist."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  try:
    if os.stat(request_file).st_size == 0:
      _invalid_data(request_file)
    # Read as written: a body's line endings are part of what is sent.
    with open(request_file, encoding=settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER, newline="") as file:
      content = file.read()
  except IOError as err_msg:
    error_msg = "The '" + request_file + "' "
    error_msg += str(err_msg.args[1]).lower() + "."
    settings.print_data_to_stdout(settings.print_critical_msg(error_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  targets = []
  seen = set()
  _keep_command_line_options()
  given_host = [_.partition(":")[2].strip() for _ in _given_headers(settings.HOST)]
  for request in _split_requests(content, given_host[0] if given_host else None):
    target = _parse_request(request, request_file, overridable=True)
    if target is None:
      continue
    if not checks.in_scope(target["url"]):
      continue
    signature = _target_signature(target)
    if signature in seen:
      continue
    seen.add(signature)
    targets.append(target)

  if not targets:
    # Saying the file is invalid would be wrong when it was the scope that emptied it.
    if menu.options.scope and settings.SKIPPED_OUT_OF_SCOPE:
      err_msg = "No target of the '" + os.path.split(request_file)[1] + "' file is within the given scope."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    _invalid_data(request_file)

  return targets

"""
The request of '--safe-req', read from a file written the way '-r' expects one.

Only the first request of the file is taken: this is the one request that is repeated, and a file
holding several says nothing about which.
"""
def parse_safe_request(request_file):
  return parse_single_request(request_file, "safe")

"""
The one request a file holds, for an option that replays it rather than testing it.
"""
def parse_single_request(request_file, label):
  if not os.path.exists(request_file):
    err_msg = "It seems the '" + request_file + "' file does not exist."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  try:
    # Read as written: a body's line endings are part of what is sent.
    with open(request_file, encoding=settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER, newline="") as file:
      content = file.read()
  except IOError as err_msg:
    error_msg = "The '" + request_file + "' " + str(err_msg.args[1]).lower() + "."
    settings.print_data_to_stdout(settings.print_critical_msg(error_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  for raw_request in _split_requests(content):
    target = _parse_request(raw_request, request_file)
    if target is None:
      continue
    headers = []
    for header in (target["raw_headers"] or "").split(settings.END_LINE.ESCAPED_LF):
      if ":" in header:
        name, _, value = header.partition(":")
        if name.strip().lower() not in ("content-length",):
          headers.append((name.strip(), value.strip()))
    return {
             "url" : target["url"],
             "method" : target["method"],
             "data" : target["data"],
             "headers" : headers
           }

  err_msg = "Invalid format of the " + label + " request file '" + request_file + "'."
  settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
Parse target and data from http proxy logs (i.e. Burp or WebScarab)
"""
def logfile_parser():
  if menu.options.requestfile:
    info_msg = "Parsing HTTP request "
    request_file = menu.options.requestfile
  elif menu.options.logfile:
    info_msg = "Parsing target "
    request_file = menu.options.logfile

  targets = parse_requests(request_file)

  info_msg += "using the '" + os.path.split(request_file)[1] + "' file. "
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  if len(targets) > 1:
    info_msg = "Found a total of " + str(len(targets)) + " targets in the provided file."
    if settings.SKIPPED_OUT_OF_SCOPE:
      info_msg += " Skipped " + str(len(settings.SKIPPED_OUT_OF_SCOPE)) + " target" + "s"[len(settings.SKIPPED_OUT_OF_SCOPE) == 1:] + " out of scope."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

  settings.MULTI_REQUEST_TARGETS = targets
  apply_target(targets[0])

  return targets

# eof
