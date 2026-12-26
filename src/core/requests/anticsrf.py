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

import re
import threading
from src.thirdparty.six.moves import urllib as _urllib
from src.core.parse import cmdline as menu
from src.core.requests import stability
from src.utils import settings
from src.core.controller import checks

"""
Serializes 'apply_token()' end to end across worker threads.

The token travels through global, process-wide state - 'menu.options.cookie', '.header',
'.headers', 'settings.RAW_HTTP_HEADERS' - not through anything request-local, because the code
that goes on to read those back and build the actual outgoing headers (in 'headers.do_check()')
runs after this returns and knows nothing about tokens at all. Without this lock, two threads'
calls interleave: one fetches token A and writes it in, the other fetches a fresher token B and
overwrites it before the first thread's own request is built - so a request built from A sends
B's cookie instead, fails the target's check, and reads back as "not injectable" rather than as
the race it is. The fetch itself (one HTTP round trip) happens inside the lock too, so this does
serialize CSRF-token requests among themselves - acceptable, since token issuance is commonly
stateful on the target side regardless.
"""
LOCK = threading.Lock()

"""
Anti-CSRF token handling.

A target that checks a token rejects every payload before it reaches a shell, and the rejection
looks exactly like a parameter that is not injectable. So the token is fetched again before each
request and written into the one that is about to be sent.
"""

"""
Where the token may be written, in the order it is looked for - the first shape that answers wins.
"""
def _token_patterns(name):
  return (
           r"(?i)<input[^>]+\bname=[\"']?(?P<name>" + name + r")\b[^>]*\bvalue=[\"']?(?P<value>[^>'\"]*)",
           r"(?i)<input[^>]+\bvalue=[\"']?(?P<value>[^>'\"]*)[\"']?[^>]*\bname=[\"']?(?P<name>" + name + r")\b",
           r"(?P<name>" + name + r")[\"']\s*:\s*[\"'](?P<value>[^\"']+)",
           r"\b(?P<name>" + name + r")\s*=\s*['\"]?(?P<value>[^;'\"]+)",
           r"<meta\s+name=[\"']?(?P<name>" + name + r")[\"']?[^>]+\b(value|content)=[\"']?(?P<value>[^>\"']+)"
         )

"""
Read the token out of a page, or out of the headers that came with it.
"""
def _find_token(page, response_headers):
  name = settings.CSRF_TOKEN
  page = _urllib.parse.unquote(page or "")
  for pattern in _token_patterns(name):
    match = re.search(pattern, page, re.I)
    if match:
      break
  else:
    # A token handed back in a header of its own, rather than written into the page.
    match = re.search(r"\b(?P<name>" + name + r")\s*[:=]\s*(?P<value>[^\s;,]+)", str(response_headers or ""), re.I)
  if not match:
    return None, None
  token_name, token_value = match.group("name"), match.group("value")
  # A value the page assembles character by character, rather than writing out.
  assembled = re.search(r"String\.fromCharCode\(([\d+, ]+)\)", token_value)
  if assembled:
    token_value = "".join(chr(int(_)) for _ in assembled.group(1).replace(" ", "").split(","))
  return token_name, token_value.strip("'\"")

"""
Fetch the page the token is written on, as the options describe it.
"""
def _fetch_token_page(url, http_request_method):
  from src.core.requests import headers
  token_url = menu.options.csrf_url or url
  data = menu.options.csrf_data
  if not data and menu.options.csrf_url == url and (menu.options.csrf_method or "").upper() == settings.HTTPMETHOD.POST:
    data = menu.options.data
  method = menu.options.csrf_method or (http_request_method if menu.options.csrf_url == url else None)
  if not method:
    method = settings.HTTPMETHOD.POST if data else settings.HTTPMETHOD.GET
  request = _urllib.request.Request(token_url, data.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if data else None, method=method.upper())
  headers.do_check(request)
  response = headers.check_http_traffic(request)
  if response is None:
    response = headers.resend(request)
  if response is None or isinstance(response, bool):
    return "", None, None
  try:
    # Decompressed and decoded the way every other page is: a gzip-encoded page read raw holds no
    # token that any expression could find.
    page = checks.process_page_content(response, action="decode")
  except Exception:
    page = ""
  code = getattr(response, "code", None) or getattr(response, "status", None)
  return page, getattr(response, "headers", None), code

"""
Write the token into a string of parameters, whether they are written as pairs or as JSON.

Anchored at a parameter boundary, so that a token named 'token' does not rewrite the value of
'user_token' instead. A query string or a body chains pairs on '&'; a cookie header chains them
on ';' - this is asked to adjust both, so a boundary is either, not '&' alone. Read, rather than
written, with '[^&;]*': without it, a token that is not a cookie string's last pair has the rest
of the string read as its own value and dropped, since nothing then stops the match at the next
pair's own ';'. With 'encode' the value of a pair is URL-encoded, as a query string or a form body
holds it; a cookie and a JSON body hold it as it is.
"""
def adjust_parameter(param_string, name, value, encode=False):
  if not param_string:
    return param_string
  quoted = _urllib.parse.quote(name)
  if quoted in param_string:
    name = quoted
  match = re.search(r"(?i)(?:\A|(?<=[&;]))\s*" + re.escape(name) + r"=[^&;]*", param_string)
  if match:
    return param_string[:match.start()] + name + "=" + (_urllib.parse.quote(value, safe="") if encode else value) + param_string[match.end():]
  match = re.search(r"(?i)[\"']" + re.escape(name) + r"[\"']\s*:\s*[\"'](?P<value>[^\"']*)", param_string)
  if match:
    return param_string[:match.start("value")] + value + param_string[match.end("value"):]
  return param_string

"""
Write the token into a header, wherever that header is kept.
"""
def adjust_header(raw, name, value):
  if not raw:
    return raw
  # Anchored at the start of a header, which in a string of them is written out as an escaped newline.
  return re.sub(r"(?i)((?:\A|[\r\n]|\\n)\s*" + re.escape(name) + r"\s*:\s*)[^\\\r\n]*", lambda match: match.group(1) + value, raw)

"""
Whether this request currently carries the configured token parameter anywhere 'apply_token' would
write it back - the query string, the body, the cookie, or a header of its own. An auxiliary request
the run makes on its own (document-root discovery, a '--safe-url' check...) carries none of these,
and 'adjust_parameter'/'adjust_header' would leave it untouched anyway, so there is nothing here for
a fresh token to be fetched for.
"""
def _carries_token(request):
  return _names_token(request.full_url, request.data, list(request.headers) + list(request.unredirected_hdrs))

# The same reading for a request yet to be built, from the address, body and header names it would carry.
def _names_token(url, data, header_names):
  # Already escaped where it was settled, or the expression the user gave.
  name = settings.CSRF_TOKEN
  parts = url.split("?", 1)
  if len(parts) == 2 and re.search(r"(?i)\b" + name + r"\s*=", parts[1]):
    return True
  if data and not isinstance(data, str):
    data = data.decode(settings.DEFAULT_CODEC, errors="replace")
  # A JSON body names it as a quoted key, the way 'adjust_parameter' writes it back.
  if data and re.search(r"(?i)\b(?:" + name + r")\s*=|[\"'](?:" + name + r")[\"']\s*:", data):
    return True
  if menu.options.cookie and re.search(r"(?i)(?:\A|;\s*)[^=;\s]*" + name + r"[^=;\s]*=", menu.options.cookie):
    return True
  for header_name in header_names:
    if re.match(r"(?i)(?:" + name + r")\Z", header_name):
      return True
  # A header of the user's own is written onto the request only after the token is applied.
  for raw in (menu.options.header, menu.options.headers, settings.RAW_HTTP_HEADERS):
    if raw and re.search(r"(?i)(?:\A|[\r\n]|\\n)\s*(?:" + name + r")\s*:", raw):
      return True
  return False

"""
Refuse a target that carries the token named with '--csrf-token' nowhere, which no request would ever refresh.
"""
def _check_target_carries_token():
  # The crawl reads pages for targets rather than testing one, and a page it visits need not carry the token.
  if not menu.options.csrf_token or not settings.CSRF_TOKEN or settings.CRAWLING_PHASE:
    return
  if not _names_token(menu.options.url or "", settings.USER_DEFINED_POST_DATA or menu.options.data, ()):
    err_msg = "The anti-CSRF token parameter '" + str(settings.CSRF_TOKEN_ORIGINAL) + "' was not found "
    err_msg += "in the provided GET, POST, cookie or header values."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

"""
The target's own address as it was given, without the payload the request in hand already carries.
"""
def _target_url(request):
  url = request.get_full_url()
  if not menu.options.url:
    return url
  target = checks.remove_tags(menu.options.url).split("#", 1)[0].replace(settings.SINGLE_WHITESPACE, _urllib.parse.quote_plus(settings.SINGLE_WHITESPACE))
  # The scheme the request goes out with, which is the one a target given without one, or under '--force-ssl', is reached by.
  target = re.sub(r"(?i)\A(?:https?://)?", _urllib.parse.urlsplit(url).scheme + "://", target, count=1)
  netloc = _urllib.parse.urlsplit(target).netloc
  # Credentials written into the address are sent as authentication, not as part of the host.
  if "@" in netloc:
    target = target.replace(netloc, netloc.rsplit("@", 1)[1], 1)
  return target

"""
Put a freshly fetched token into the request that is about to be sent.

The value travels wherever the parameter does: the query string, the body, a header of its own, or
the cookie - which is also where it is read from, for a target that hands it back that way.
"""
def apply_token(request):
  # The fetch of the token, and the wait for the lock around it, are not the target's time to answer the request they are for.
  with stability.excluded_span():
    return _apply_token(request)

def _apply_token(request):
  if not settings.CSRF_TOKEN or settings.in_side_request("csrf_token"):
    return
  _check_target_carries_token()
  if not _carries_token(request):
    return
  settings.set_side_request("csrf_token", True)
  LOCK.acquire()
  cookie_for_this_request = None
  try:
    url = _target_url(request)
    method = request.get_method()
    token_name = token_value = None
    encode = True
    for attempt in range(menu.options.csrf_retries + 1):
      page, response_headers, code = _fetch_token_page(url, method)
      token_name, token_value = _find_token(page, response_headers)
      if token_name:
        break
      # A page of its own, answering with the token and nothing else.
      if menu.options.csrf_url and menu.options.csrf_url != url and code == settings.OK_RESPONSE_CODE:
        content_type = ""
        if response_headers is not None:
          content_type = response_headers.get(settings.CONTENT_TYPE, "") or ""
        if settings.PLAIN_TEXT_CONTENT_TYPE in content_type.lower():
          token_name, token_value = settings.CSRF_TOKEN_ORIGINAL, page.strip()
          break
      if attempt < menu.options.csrf_retries:
        warn_msg = "Unable to find the anti-CSRF token '" + str(settings.CSRF_TOKEN_ORIGINAL) + "' at '"
        warn_msg += str(menu.options.csrf_url or url) + "'. Retrying the request."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

    if not token_name:
      # Carried in the cookie instead, which is a token the target keeps rather than one it prints.
      if menu.options.cookie:
        match = re.search(r"(?i)(?:\A|;\s*)(?P<name>[^=;\s]*" + settings.CSRF_TOKEN + r"[^=;\s]*)=(?P<value>[^;]*)", menu.options.cookie)
        if match:
          token_name, token_value = match.group("name"), match.group("value")
          # A value read out of the cookie is already in the form it is sent in.
          encode = False

    if not token_name:
      err_msg = "The anti-CSRF token '" + str(settings.CSRF_TOKEN_ORIGINAL) + "' cannot be found at '"
      err_msg += str(menu.options.csrf_url or url) + "'."
      if not menu.options.csrf_url:
        err_msg += " You can try to re-run by providing a valid value for the option '--csrf-url'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    if settings.VERBOSITY_LEVEL >= 2:
      debug_msg = "Using '" + token_value + "' as the value of the anti-CSRF token '" + token_name + "'."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

    # So is an escaped one the target answered with as a cookie, and escaping it again would change it.
    if re.search(r"%[0-9a-f]{2}", token_value, re.I) and \
       token_name + "=" + token_value in "".join(re.findall(r"(?im)^set-cookie:(.*)$", str(response_headers or ""))):
      encode = False
    parts = request.full_url.split("?", 1)
    if len(parts) == 2 and parts[1]:
      request.full_url = parts[0] + "?" + adjust_parameter(parts[1], token_name, token_value, encode)
    if request.data:
      body = request.data.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
      request.data = adjust_parameter(body, token_name, token_value, encode).encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
    if menu.options.cookie:
      # Kept local too, and returned - 'headers.do_check()' reads this back once the lock below
      # has already been released, by which point a concurrent call may have rewritten the global
      # to a different request's token. The return value is this request's own, unaffected by that.
      cookie_for_this_request = adjust_parameter(menu.options.cookie, token_name, token_value)
      menu.options.cookie = cookie_for_this_request
    # A token the target expects back as a header, under the name it was given.
    for header_name in list(request.headers) + list(request.unredirected_hdrs):
      if header_name.lower() == token_name.lower():
        request.add_unredirected_header(header_name, token_value)
    # The user-defined headers are written onto the request after this point, so the value is
    # refreshed where it is kept rather than on a request that does not carry it yet.
    menu.options.header = adjust_header(menu.options.header, token_name, token_value)
    menu.options.headers = adjust_header(menu.options.headers, token_name, token_value)
    settings.RAW_HTTP_HEADERS = adjust_header(settings.RAW_HTTP_HEADERS, token_name, token_value)
  finally:
    LOCK.release()
    settings.set_side_request("csrf_token", False)
  return cookie_for_this_request

# eof
