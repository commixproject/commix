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

import io
import re
import time
import random
import string
try:
  from base64 import encodebytes
except ImportError:
  from base64 import encodestring as encodebytes
from socket import error as SocketError
from src.thirdparty.six.moves import http_client as _http_client
from src.utils import har
from src.utils import logs
from src.core.parse import cmdline as menu
from src.utils import settings
from src.core.controller import checks
from src.core.requests import proxy
from src.core.requests import cookies
from src.core.requests import chunked
from src.core.requests import anticsrf
from src.core.requests import redirection
from src.core.requests import keepalive
from src.core.requests import stability
from src.core.requests import hooks
from src.thirdparty.six.moves import urllib as _urllib

"""
The query string, encoded - and shortened by giving characters back where it runs long.

Only while it is over the limit, and only characters that are legal in a query unencoded, so what
the target reads is unchanged and a query of ordinary length is encoded exactly as it would be.
"""
def encoded_query(query):
  # Asked for by '--skip-urlencode': the payload was deliberately left as written, and encoding the
  # query it sits in puts back exactly what that option took off. Only what a request cannot carry
  # as itself is still encoded - a space, a control character, anything outside ASCII - since that
  # is about the request being valid rather than about the payload being recognisable.
  if menu.options.skip_urlencode:
    return _urllib.parse.quote(query, errors=settings.RAW_BYTE_HANDLER, safe=settings.SKIP_URLENCODE_SAFE_CHARS)
  safe = settings.query_safe_chars() + settings.URL_PARAM_DELIMITER
  given_back = 0
  while True:
    encoded = _urllib.parse.quote(query, errors=settings.RAW_BYTE_HANDLER, safe=safe)
    if len(encoded) <= settings.URLENCODE_CHAR_LIMIT or given_back >= len(settings.URLENCODE_FAILSAFE_CHARS):
      return encoded
    # One at a time, and only ones the query actually contains - handing back a character it does
    # not have shortens nothing and widens the set for no reason.
    while given_back < len(settings.URLENCODE_FAILSAFE_CHARS):
      safe += settings.URLENCODE_FAILSAFE_CHARS[given_back]
      given_back += 1
      if safe[-1] in query:
        break

"""
Encoding non-ASCII characters (in URL path and query).
"""
def encode_non_ascii_url(request):
  url = request.get_full_url()
  parts = _urllib.parse.urlsplit(url)
  # The path as it was typed: only what a request cannot carry as itself is encoded, the payload having been encoded on its own.
  path = _urllib.parse.quote(parts.path, errors=settings.RAW_BYTE_HANDLER, safe=settings.SKIP_URLENCODE_SAFE_CHARS)
  # Encode query string, preserving delimiters and the parameter delimiter
  query = encoded_query(parts.query)
  # Reconstruct the full URL with encoded path and query
  request.full_url = _urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, query, parts.fragment))

  return request
  
"""
Checking the HTTP response content.
"""
def http_response_content(content):
  if type(content) is bytes:
    content = content.decode(settings.DEFAULT_CODEC)
  if settings.VERBOSITY_LEVEL >= 4:
    content = checks.remove_empty_lines(content)
    settings.print_data_to_stdout(settings.print_http_response_content(content))
  if menu.options.traffic_file:
    logs.log_traffic(content)
    logs.log_traffic(settings.END_LINE.LF * 2 + "#" * 77 + settings.END_LINE.LF * 2)

"""
Checking the HTTP response headers.
"""
def http_response(headers, code):
  response_http_headers = str(headers).split(settings.END_LINE.LF)
  for header in response_http_headers:
    if len(header) > 1:
      if settings.VERBOSITY_LEVEL >= 3:
        settings.print_data_to_stdout(settings.print_traffic(header))
      if menu.options.traffic_file:
        logs.log_traffic(settings.END_LINE.LF + header)
  if menu.options.traffic_file:
    logs.log_traffic(settings.END_LINE.LF * 2)

"""
Print HTTP response headers / Body.
"""
def print_http_response(response_headers, code, page):
  write_http_response(response_headers, code, page)
  # Checked once the answer is written down, so the one the run stops on is recorded like the rest.
  abort_on_code(code)

"""
Write an answer down where the traffic is shown or kept - as a "redirect" for a hop the run follows.
"""
def write_http_response(response_headers, code, page, kind="response"):
  if settings.VERBOSITY_LEVEL >= 3 or menu.options.traffic_file:
    if settings.VERBOSITY_LEVEL >= 3:
      # Blank line separating this response block from the request block printed before it.
      settings.print_data_to_stdout("")
      resp_msg = "HTTP " + kind + " [" + settings.print_request_num(settings.TOTAL_OF_REQUESTS) + "] (" + str(code) + "):"
      settings.print_data_to_stdout(settings.print_response_msg(resp_msg))
    if menu.options.traffic_file:
      resp_msg = "HTTP " + kind + " [#" + str(settings.TOTAL_OF_REQUESTS) + "] (" + str(code) + "):"
      logs.log_traffic(settings.END_LINE.LF + resp_msg)
    http_response(response_headers, code)
  if settings.VERBOSITY_LEVEL >= 4 or menu.options.traffic_file:
    if settings.VERBOSITY_LEVEL >= 4:
      # Blank line separating response headers from the response body below.
      settings.print_data_to_stdout("")
    try:
      http_response_content(page)
    except AttributeError:
      http_response_content(page.decode(settings.DEFAULT_CODEC))

  if settings.VERBOSITY_LEVEL >= 3:
    # Blank line closing out this traffic block before whatever's printed next.
    settings.print_data_to_stdout("")

"""
Stop the run on an answer whose code '--abort-code' names, or on the redirect it was reached through.
"""
def abort_on_code(code):
  abort_code = code
  try:
    # A redirect this answer was reached through is checked as well as the answer itself.
    if settings.REDIRECT_CODE and int(settings.REDIRECT_CODE) in settings.ABORT_CODE:
      abort_code = settings.REDIRECT_CODE
    if int(abort_code) in settings.ABORT_CODE:
      err_msg = "Aborting due to detected HTTP code '" + str(abort_code) + "'. "
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
  except (ValueError, TypeError):
    warn_msg = "Skipping abort check due to invalid (or missing) HTTP response code '" + str(abort_code) + "'"
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
The realm a WWW-Authenticate challenge names, wherever among its parameters it sits - None where it names none.
"""
def realm_of(authline):
  match = re.search(r'(?i)\brealm\s*=\s*(?:"([^"]*)"|([^,\s]*))', authline or "")
  if not match:
    return None
  return match.group(1) if match.group(1) is not None else match.group(2)

"""
A fresh value for a parameter named with '--randomize', shaped like the one it replaces - digits
stay digits and letters keep their case, so a target that validates the format still accepts it.
"""
def random_pool():
  """
  The values the target's own '<select>' menus offer, read once from the page the run started on.

  A parameter that is a menu has an answer the target already accepts: inventing one of the right
  shape would be refused by anything that validates the choice.
  """
  if not settings.RANDOM_POOL_READ:
    settings.RANDOM_POOL_READ = True
    given, read = set(settings.RANDOM_POOL), []
    for match in re.finditer(r"(?si)<select[^>]+\bname\s*=\s*[\"']?([^\"'\s>]+)[\"']?(.+?)</select>", settings.ORIGINAL_PAGE or ""):
      name, body = match.groups()
      options = tuple(re.findall(r"(?i)<option[^>]+\bvalue\s*=\s*[\"']?([^\"'\s>]*)", body))
      # The values listed with '--randomize' are the user's, and the page does not replace them.
      if options and name not in given:
        settings.RANDOM_POOL[name] = options
        read.append(name)
    if read and settings.VERBOSITY_LEVEL >= 2:
      debug_msg = "Read the values offered for " + ", ".join("'" + _ + "'" for _ in sorted(set(read))) + " from the target's own page."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  return settings.RANDOM_POOL

def randomized_value(value, name=None):
  # A menu is answered with one of its own options, rather than with a value of the same shape.
  pool = random_pool().get(name) if name else None
  if pool:
    candidates = [_ for _ in pool if _ != value] or list(pool)
    return random.choice(candidates)

  def _swap(match):
    original = match.group()
    if original.isdigit():
      pool = string.digits
    elif original.isupper():
      pool = string.ascii_uppercase
    else:
      pool = string.ascii_lowercase
    # A replacement this short has too small a pool to last a scan - a session that remembers
    # every value it has already seen runs back into one of them within a dozen requests, and
    # 'Duplicate' turns into a wall every later request bounces off alike. Padded out to a width
    # wide enough that repeated requests do not exhaust it, rather than matching the original's own.
    length = max(len(original), 6)
    while True:
      candidate = "".join(random.choice(pool) for _ in range(length))
      if candidate != original:
        return candidate
  return re.sub(r"[0-9]+|[A-Z]+|[a-z]+", _swap, value)

"""
Give every parameter named with '--randomize' a new value, wherever it travels - the query string
of the URL and the body alike.
"""
def randomize_parameters(request):
  if not settings.RANDOMIZE_PARAMETERS_LIST:
    return request

  def _rewrite(text):
    def _pair(match):
      name, value = match.group("name").strip(), match.group("value")
      if name not in settings.RANDOMIZE_PARAMETERS_LIST:
        return match.group()
      return match.group().replace(name + "=" + value, name + "=" + randomized_value(value, name), 1)
    # Both delimiters, so a cookie's pairs are read the way a query string's are.
    return re.sub(r"(?P<name>[^=&;?]+)=(?P<value>[^&;]*)", _pair, text)

  parts = request.full_url.split("?", 1)
  # A parameter written into the path is bounded by its own slashes, not by the '&' a query uses.
  path = "/".join(_rewrite(segment) for segment in parts[0].split("/"))
  request.full_url = path + ("?" + _rewrite(parts[1]) if len(parts) == 2 and parts[1] else "")
  if request.data:
    body = _rewrite(request.data.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER))
    # A JSON, XML or multipart body writes no 'name=value': its value is the word after the name.
    for name in settings.RANDOMIZE_PARAMETERS_LIST:
      if not re.search(r"(?:\A|[&;?])\s*" + re.escape(name) + "=", body):
        match = re.search(r"(\A|\b)(" + re.escape(name) + r"\b[^\w]+)(?P<value>\w+)", body)
        if match:
          body = body.replace(match.group(0), match.group(1) + match.group(2) + randomized_value(match.group("value"), name), 1)
    request.data = body.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
  # The cookie is added further down from the option it was given in, so it is randomized there.
  if menu.options.cookie:
    menu.options.cookie = _rewrite(menu.options.cookie)
  return request

"""
Count one request, and do what the options ask for every so many of them: change the proxy the run
goes out through, and visit the URL that keeps the session alive.

The safe request is sent through the same path as any other, so it is counted out here rather than
inside it - a request made to keep the session alive is not one of the requests being paced.
"""
def count_request():
  with settings.REQUESTS_LOCK:
    settings.REQUEST_COUNTER += 1
    counter = settings.REQUEST_COUNTER
    if settings.in_side_request():
      return

  if menu.options.proxy_freq and counter % menu.options.proxy_freq == 0:
    proxy.rotate_proxy()

  if menu.options.safe_freq and counter % menu.options.safe_freq == 0:
    send_safe_request()

"""
Visit the URL that has nothing to do with the test, at the frequency asked for.

What it is for is the session: a target that logs out, locks an account or expires a token after so
many odd-looking requests sees an ordinary one in between them.
"""
def send_safe_request():
  if settings.in_side_request("safe_request"):
    return
  settings.set_side_request("safe_request", True)
  try:
    if settings.SAFE_REQUEST:
      safe = settings.SAFE_REQUEST
      data = safe["data"].encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if safe["data"] else None
      request = _urllib.request.Request(safe["url"], data, method=safe["method"] or settings.HTTPMETHOD.GET)
      for header_name, header_value in safe["headers"]:
        request.add_header(header_name, header_value)
    else:
      data = menu.options.safe_post.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if menu.options.safe_post else None
      method = settings.HTTPMETHOD.POST if menu.options.safe_post else settings.HTTPMETHOD.GET
      request = _urllib.request.Request(menu.options.safe_url, data, method=method)
      do_check(request, safe=True)
    if settings.VERBOSITY_LEVEL >= 2:
      debug_msg = "Visiting the safe URL '" + request.get_full_url() + "'."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    response = check_http_traffic(request)
    if response is None:
      response = resend(request)
    if response is not None and not isinstance(response, bool):
      try:
        response.close()
      except Exception:
        pass
  except Exception:
    # A safe visit that fails is not the run's business: nothing is read from it, and the request
    # it was sent between is the one that matters.
    pass
  finally:
    settings.set_side_request("safe_request", False)

"""
What holds for a request whatever it was sent for: the pacing that was asked for, the count it is
part of, and the proxy rotation and safe visit that go by that count.
"""
def apply_request_policy():
  with stability.excluded_span():
    _apply_request_policy()

def _apply_request_policy():
  # First, so what a safe visit sent from here was answered is not left standing as this request's own.
  count_request()
  stability.set_last_http_error(None)
  stability.clear_gave_up_on_timeout()
  # What a redirect said is true of the request it answered and of no other. Set by the handler and
  # never cleared, it outlived its own request: the code named in the question put to the user, and
  # read by whatever asked later whether a redirect had happened at all, was whichever one the run
  # had last been sent anywhere.
  settings.REDIRECT_CODE = ""
  # Delay in seconds between each HTTP request, plus whatever backing off the target has earned -
  # and, where '--jitter' was given, a different fraction of a second on top of every one of them.
  # Waited for as it was given, a fraction of a second included - rounded down to whole seconds
  # here, a pace of less than one was a pace of none at all, and the only way left to ask for a
  # fraction was to ask for a random one through '--jitter'.
  time.sleep(settings.DELAY + settings.ADAPTIVE_DELAY + (random.uniform(0, menu.options.jitter) if menu.options.jitter else 0))

"""
The answer to a Digest challenge is the request the challenge interrupted, sent again with the
credentials it asked for. That one send is counted as part of the request, not as a second one: read
as a retry, every timing taken against a target that asks for Digest credentials was thrown away. A
send after it - the answer itself failing and going out again - is a retry, and is counted as one.
"""
class DigestAuthHandler(_urllib.request.HTTPDigestAuthHandler):
  def http_error_401(self, req, fp, code, msg, headers):
    stability.expect_challenge_answer(True)
    try:
      return _urllib.request.HTTPDigestAuthHandler.http_error_401(self, req, fp, code, msg, headers)
    finally:
      stability.expect_challenge_answer(False)

"""
Whether the request goes out as a URL-encoded form. Read off the Content-Type its headers settle on -
a type the user named, a request file's, the one the body's format calls for, or the default - rather
than off the body itself, and settled on a request of the same shape without what only the real one
is given (an anti-CSRF token, chunked framing, the tamper scripts' headers), none of which names a type.
"""
def form_encoded_request(url, http_request_method):
  probe = _urllib.request.Request(url, b"", method=http_request_method)
  do_check(probe, safe=True)
  content_type = probe.get_header(settings.CONTENT_TYPE.capitalize()) or settings.DEFAULT_HTTP_CONTENT_TYPE_VALUE
  return "urlencoded" in content_type.lower()

"""
Write the bytes of a URL-encoded form that are no text as '%XX', which the target reads back as the
same bytes. The form the user gave is sent as it was given, and so is a body of any other type.
"""
def escape_form_bytes(request):
  if not request.data or menu.options.skip_urlencode or settings.IS_JSON or settings.IS_XML or settings.IS_GRAPHQL or settings.IS_MULTIPART:
    return
  body = request.data.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
  if not re.search(settings.FORM_RAW_BYTE_REGEX, body) or body == checks.remove_tags(settings.USER_DEFINED_POST_DATA or ""):
    return
  if form_encoded_request(request.full_url, request.get_method()):
    body = re.sub(settings.FORM_RAW_BYTE_REGEX, lambda match: _urllib.parse.quote(match.group(0), errors=settings.RAW_BYTE_HANDLER), body)
    request.data = body.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)

"""
The handlers an opener needs for the authentication this run was given: Digest needs one, unlike
Basic/Bearer's static header.
"""
def authentication_handlers():
  handlers = []
  if menu.options.auth_cred and menu.options.auth_type and menu.options.auth_type.lower() == settings.AUTH_TYPE.DIGEST:
    # Whatever realm the target names is answered, so nothing has to be asked of it beforehand.
    digest_handler = DigestAuthHandler(_urllib.request.HTTPPasswordMgrWithDefaultRealm())
    username, _, password = menu.options.auth_cred.partition(":")
    digest_handler.add_password(None, menu.options.url, username, password)
    handlers.append(digest_handler)
  return handlers

"""
The opener a request sent outside check_http_traffic() goes out over: the proxy with its credentials,
the TLS context, the redirect handling and the authentication every other request of the run gets.

Settled per request, so a proxy the list has moved on to is the one used, not the one the run began with.
"""
def raw_opener(request):
  # A target asking for Digest credentials answers a request that carries none with a 401, and so does the
  # response-time model built on these - which then never fills, and the time-related techniques with it.
  handlers = [_urllib.request.HTTPSHandler(context=settings.unverified_context()), redirection.RedirectHandler()] + authentication_handlers()
  if menu.options.ignore_proxy:
    handlers.append(_urllib.request.ProxyHandler({}))
  elif menu.options.tor and menu.options.tor_type == settings.PROXY_TYPE.HTTP:
    # Both schemes, since a redirect may leave the target's own for the other.
    handlers.append(_urllib.request.ProxyHandler({"http": menu.options.proxy, "https": menu.options.proxy}))
  else:
    # By the request's own scheme, since an '--auth-url' need not share the target's.
    proxy.apply_to_request(request, request.type)
  # What an '--auth-url' login was answered with goes on with these requests, as it did through the opener the login left installed.
  from src.core.requests import authentication
  if authentication.cookie_jar is not None:
    handlers.append(_urllib.request.HTTPCookieProcessor(authentication.cookie_jar))
  return _urllib.request.build_opener(captured_headers(), *handlers)

"""
Send a request the caller reads or times itself, rather than through the opener the rest of the run
goes out over - and have it paced and counted like any other request all the same.

A caller that measures the answer applies the policy first and starts its clock afterwards, so that
what it times is the target rather than the delay this run was told to keep.
"""
def send_raw(request, timeout=None, policy=True):
  if policy:
    apply_request_policy()
  # An address alone is made a request, so the proxy can be named on it as on any other.
  if not isinstance(request, _urllib.request.Request):
    request = _urllib.request.Request(request)
  opener = raw_opener(request)
  hooks.preprocess(request)
  with settings.REQUESTS_LOCK:
    settings.TOTAL_OF_REQUESTS = settings.TOTAL_OF_REQUESTS + 1
    number = settings.TOTAL_OF_REQUESTS
  started = time.time()
  try:
    response = opener.open(request, timeout=timeout or settings.TIMEOUT)
  except _urllib.error.HTTPError as err:
    stability.note_answered()
    _record_raw(request, err, number, started)
    abort_on_code(err.code)
    raise
  stability.note_answered()
  _record_raw(request, response, number, started)
  abort_on_code(response.getcode())
  # Spent from the count the retry budget is measured against, so the budget is grown with it.
  with settings.REQUESTS_LOCK:
    stability.expand_retry_budget()
  return response

"""
A request sent past the run's own opener, written to '-t' and '--har' under its own number as every
other one is; the answer is read once here and handed on to its caller unchanged.
"""
def _record_raw(request, response, number, started):
  if not (menu.options.traffic_file or har.active()) or getattr(response, "fp", True) is None:
    return
  raw = response.read(settings.MAX_PAGE_SIZE)
  response.read = (lambda _b: lambda *a, **kw: _b)(raw)
  code, response_headers = response.getcode(), response.info()
  page = checks.decompress_page(raw, response_headers.get("Content-Encoding") or "")
  if menu.options.traffic_file:
    sent = [request.get_method() + settings.SINGLE_WHITESPACE + request.selector + " HTTP/1.1"] + [name + ": " + (value.decode(settings.DEFAULT_CODEC, errors="replace") if isinstance(value, bytes) else str(value)) for name, value in request.header_items()]
    if request.data:
      sent.append(request.data.decode(settings.DEFAULT_CODEC, errors="replace") if isinstance(request.data, bytes) else str(request.data))
    received = [_ for _ in str(response_headers).split(settings.END_LINE.LF) if len(_) > 1]
    logs.log_traffic("HTTP request [#" + str(number) + "]:")
    for line in sent:
      logs.log_traffic(settings.END_LINE.LF + line)
    logs.log_traffic(settings.END_LINE.LF + "HTTP response [#" + str(number) + "] (" + str(code) + "):")
    for line in received:
      logs.log_traffic(settings.END_LINE.LF + line)
    logs.log_traffic(settings.END_LINE.LF * 2 + str(page) + settings.END_LINE.LF * 2 + "#" * 77 + settings.END_LINE.LF * 2)
  har.collect(request, code, getattr(response, "reason", ""), response_headers, page, started, time.time(), raw_body=raw)

"""
Never let the client frame a body commix has already framed.

'--chunked' writes the chunks itself, in sizes chosen to cut through what a filter looks for, and
the header that says so is what makes the client offer to do the same - so a body sent through any
path that does not go by the connection class below arrives wrapped in a second layer of framing.
The server unwraps one and hands the other to the application as the body, which then reads the
chunk sizes as though they were the value.
"""
_original_request = _http_client.HTTPConnection.request

def _request_without_reframing(self, method, url, body=None, headers={}, **kwargs):
  if menu.options.chunked:
    kwargs["encode_chunked"] = False
  return _original_request(self, method, url, body, headers, **kwargs)

_http_client.HTTPConnection.request = _request_without_reframing

"""
A redirect the run follows, written down under the number of the request it answers before the one it asks for goes out.
"""
def record_hop(request, fp, code, msg, response_headers):
  if not (settings.VERBOSITY_LEVEL >= 3 or menu.options.traffic_file or har.active()):
    return
  started = time.time()
  try:
    raw = fp.read(settings.MAX_PAGE_SIZE) if fp is not None else b""
  except _http_client.IncompleteRead as err:
    raw = err.partial
  except Exception:
    raw = b""
  # Left readable, for the answer that stops a redirect loop and is read as an error.
  try:
    fp.fp = io.BytesIO(raw)
    fp.read = fp.fp.read
  except AttributeError:
    pass
  page = checks.decompress_page(raw, response_headers.get("Content-Encoding") or "")
  if isinstance(page, bytes):
    page = page.decode(settings.DEFAULT_CODEC, errors="replace")
  har.collect(request, code, msg, response_headers, page, started, time.time(), raw_body=raw)
  shown = str(response_headers).strip(settings.END_LINE.LF) + settings.END_LINE.LF + settings.URI_HTTP_HEADER + ": " + request.get_full_url()
  write_http_response(shown, code, page, "redirect")

# Whether the request's own address names a host over HTTP(S), so an error raised while opening it came from elsewhere.
def valid_request_url(request):
  try:
    parsed = _urllib.parse.urlsplit(request.full_url)
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)
  except ValueError:
    return False

"""
Whether a response came from the host the request was made to: what another host a redirect led to sets is that host's own.
"""
def from_requested_host(request, response):
  try:
    return _urllib.parse.urlparse(response.geturl()).netloc.lower() == _urllib.parse.urlparse(request.get_full_url()).netloc.lower()
  except Exception:
    return True

"""
A header read from a captured request goes out as the bytes it was captured with, which need not be text.
"""
class captured_headers(_urllib.request.BaseHandler):
  def http_request(self, request):
    if menu.options.requestfile or menu.options.logfile or settings.in_side_request("safe_request") or settings.in_side_request("second_order"):
      for headers in (request.headers, request.unredirected_hdrs):
        for name, value in headers.items():
          if isinstance(value, str) and not value.isascii():
            headers[name] = value.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
    return request

  https_request = http_request

"""
Checking the HTTP Headers & HTTP/S Request.
"""
def check_http_traffic(request):
  apply_request_policy()
  stability.begin_request()

  if menu.options.http10:
    _http_client.HTTPConnection._http_vsn = 10
    _http_client.HTTPConnection._http_vsn_str = 'HTTP/1.0'

  # One kind of connection for each scheme, since a redirect can take a request from one to the other.
  def make_connection(http_client):
    class connection(http_client):
      # Build the request, letting chunked bodies be framed by hand rather than by the client.
      def request(self, method, url, body=None, headers={}, **kwargs):
        # The body is framed as chunks already, so the client must not frame it a second time.
        if menu.options.chunked:
          kwargs["encode_chunked"] = False
        # The first write of a request is its header block, and what follows it the body.
        self._request_part = "head"
        return http_client.request(self, method, url, body, headers, **kwargs)

      # The proxy's CONNECT goes out unshown: it is not part of the request being written down.
      def _tunnel(self):
        self._in_tunnel = True
        try:
          return http_client._tunnel(self)
        finally:
          self._in_tunnel = False

      # Write the request out, printing it first where the traffic is being shown.
      def send(self, req):
        if getattr(self, "_in_tunnel", False):
          return http_client.send(self, req)
        # Decode request output safely, replacing non-UTF8 bytes instead of crashing.
        headers = req.decode(settings.DEFAULT_CODEC, errors="replace")
        # Headers end with a blank line, so the next send() starts the body.

        ends_with_blank_line = headers.endswith(settings.END_LINE.CRLF + settings.END_LINE.CRLF)
        part = getattr(self, "_request_part", "head")
        if part == "head":
          request_http_headers = [x for x in str(headers).split(settings.END_LINE.CRLF) if x]
        else:
          # The body as sent, blank and repeated lines included - in the file after the line that ends the headers.
          request_http_headers = str(headers).split(settings.END_LINE.CRLF)
          if part == "body" and menu.options.traffic_file:
            logs.log_traffic(settings.END_LINE.LF)
        for header in request_http_headers:
          if settings.VERBOSITY_LEVEL >= 2:
            settings.print_data_to_stdout(settings.print_traffic(header))
          if menu.options.traffic_file:
            logs.log_traffic(settings.END_LINE.LF + header)
        if ends_with_blank_line and settings.USER_DEFINED_POST_DATA and settings.VERBOSITY_LEVEL >= 2:
          settings.print_data_to_stdout("")
        elif not ends_with_blank_line and settings.USER_DEFINED_POST_DATA and settings.VERBOSITY_LEVEL == 2:
          settings.print_data_to_stdout("")
        http_client.send(self, req)
        # Moved on once the write is done, so a tunnel opened for the header block is read as one too.
        self._request_part = "body" if part == "head" else "rest"
    return connection

  http_connection = make_connection(_http_client.HTTPConnection)
  https_connection = make_connection(_http_client.HTTPSConnection)

  class connection_handler(_urllib.request.HTTPSHandler, _urllib.request.HTTPHandler, object):
    """
    Print HTTP request headers.
    """
    def print_http_response(self):
      with settings.REQUESTS_LOCK:
        settings.TOTAL_OF_REQUESTS = settings.TOTAL_OF_REQUESTS + 1
        stability.note_request_sent()
      if settings.VERBOSITY_LEVEL >= 2 or menu.options.traffic_file:
        if settings.VERBOSITY_LEVEL >= 2:
          req_msg = "HTTP request [" + settings.print_request_num(settings.TOTAL_OF_REQUESTS) + "]:"
          settings.print_data_to_stdout(settings.print_request_msg(req_msg))
        if menu.options.traffic_file:
          req_msg = "HTTP request [#" + str(settings.TOTAL_OF_REQUESTS) + "]:"
          logs.log_traffic(req_msg)

    """
    Reuse a pooled connection, when enabled.
    """
    def do_open(self, http_class, req, **http_conn_args):
      if settings.KEEP_ALIVE:
        return keepalive.do_open(self, http_class, req, **http_conn_args)
      return super(connection_handler, self).do_open(http_class, req, **http_conn_args)

    # Open the connection, and show the response where the traffic is being shown.
    def http_open(self, req):
      try:
        self.print_http_response()
        return self.do_open(http_connection, req)
      except (SocketError, _urllib.error.HTTPError, _urllib.error.URLError, _http_client.BadStatusLine, _http_client.RemoteDisconnected, _http_client.IncompleteRead, _http_client.InvalidURL, Exception) as err_msg:
        # A proxy of the list that cannot be reached is not the target failing: the next one is tried.
        if proxy.failover(req, err_msg):
          return self.http_open(req)
        stability.note_transport_error(err_msg)
        checks.connection_exceptions(err_msg)

    # Open the TLS connection, and show the response where the traffic is being shown.
    def https_open(self, req):
      try:
        self.print_http_response()
        return self.do_open(https_connection, req, context=self._context)
      except (SocketError, _urllib.error.HTTPError, _urllib.error.URLError, _http_client.BadStatusLine, _http_client.RemoteDisconnected, _http_client.IncompleteRead, _http_client.InvalidURL, Exception) as err_msg:
        if proxy.failover(req, err_msg):
          return self.https_open(req)
        stability.note_transport_error(err_msg)
        checks.connection_exceptions(err_msg)

  extra_handlers = authentication_handlers()


  request = encode_non_ascii_url(request)

  # Also route through the configured proxy/Tor, so this fetch is reusable.
  if menu.options.ignore_proxy:
    opener = _urllib.request.build_opener(captured_headers(), _urllib.request.ProxyHandler({}), connection_handler(context=settings.unverified_context()), redirection.RedirectHandler(record=record_hop), *extra_handlers)
  elif menu.options.tor and menu.options.tor_type == settings.PROXY_TYPE.HTTP:
    # Both schemes, since a redirect may leave the target's own for the other.
    opener = _urllib.request.build_opener(captured_headers(), _urllib.request.ProxyHandler({"http": menu.options.proxy, "https": menu.options.proxy}), connection_handler(context=settings.unverified_context()), redirection.RedirectHandler(record=record_hop), *extra_handlers)
  else:
    proxy.apply_to_request(request)
    opener = _urllib.request.build_opener(captured_headers(), connection_handler(context=settings.unverified_context()), redirection.RedirectHandler(record=record_hop), *extra_handlers)

  # Last, so what a script is handed is the request as commix would otherwise have sent it.
  hooks.preprocess(request)

  # Time limit mechanism: the same end as the alarm's, counted from the same moment.
  if menu.options.time_limit and settings.TIME_LIMIT_START and (time.time() - settings.TIME_LIMIT_START > menu.options.time_limit):
    logs.time_limit_reached()

  succeeded = False
  response = False
  unauthorized = False
  pending_error = None
  started = time.time()
  while stability.should_keep_retrying(succeeded, unauthorized):
    if any((settings.REVERSE_TCP, settings.BIND_TCP)):
      succeeded = True
    if settings.MULTI_TARGETS or settings.CRAWLING:
      if settings.INIT_TEST is True and len(settings.MULTI_ENCODED_PAYLOAD) != 0:
        # A per-parameter auto-detected tamper (e.g. hexencode from check_encoders()) must not
        # leak into the next target/form - reset back to only what the user actually gave.
        settings.MULTI_ENCODED_PAYLOAD = []
        menu.options.tamper = settings.USER_APPLIED_TAMPER
    try:
      stability.note_attempt()
      response = opener.open(request, timeout=settings.TIMEOUT)
      succeeded = True
      stability.note_answered()
      with settings.REQUESTS_LOCK:
        stability.expand_retry_budget()
      if (settings.INIT_TEST is True and not settings.UNAUTHORIZED) or \
         (settings.INIT_TEST is True and settings.MULTI_TARGETS):
        if not settings.VALID_URL:
          stability.mark_url_valid()
        if not settings.CHECK_INTERNET:
          settings.INIT_TEST = False

    except ValueError as err:
      if settings.VERBOSITY_LEVEL < 2:
        settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      # Only the request's own address makes it the URL's fault; a redirect or a challenge is the answer's.
      if valid_request_url(request):
        err_msg = "Unable to complete the request to '" + request.full_url + "' ('" + str(err).strip() + "')."
      else:
        err_msg = "You provided an invalid target URL."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

    except AttributeError:
      raise SystemExit(settings.EXIT_FAILURE)

    except (_urllib.error.HTTPError, _urllib.error.URLError) as err_msg:
      # A deliberately unfollowed redirect - retrying won't help.
      if not settings.FOLLOW_REDIRECT and getattr(err_msg, "code", None) in (301, 302, 303, 307, 308):
        # Kept as the answer it is: left empty, the request below is sent again, and the payload runs twice.
        pending_error = err_msg
        break
      if settings.UNAUTHORIZED_ERROR in str(err_msg):
        settings.UNAUTHORIZED = unauthorized = True
        with settings.REQUESTS_LOCK:
          stability.freeze_retry_budget()
      elif isinstance(err_msg, _urllib.error.HTTPError):
        # An answer, however unwelcome: the request was spent reaching the target, so the budget it
        # is measured against grows with it. A transport failure reached nothing and is no progress
        # to grow it on - re-doubled on every one of those, the budget outgrew the attempts made
        # against it, and a target that never resolves was retried for as long as it was left to.
        with settings.REQUESTS_LOCK:
          stability.expand_retry_budget()
      if [True for err_code in settings.HTTP_ERROR_CODES if err_code in str(err_msg)]:
        pending_error = err_msg
        break
      # A status the list does not name is still an answer rather than a transport failure, and
      # retrying cannot change it. Left to the loop it would never stop: the budget is re-doubled
      # on every attempt, so it outgrows the count of attempts made against it.
      if isinstance(err_msg, _urllib.error.HTTPError):
        pending_error = err_msg
        break

    except (SocketError, _urllib.error.HTTPError, _urllib.error.URLError, _http_client.BadStatusLine, _http_client.RemoteDisconnected, _http_client.IncompleteRead, _http_client.InvalidURL, Exception) as err_msg:
      if not settings.MULTI_TARGETS and not settings.CRAWLING:
        pass
      else:
        if not settings.INIT_TEST:
          checks.connection_exceptions(err_msg)
        if isinstance(err_msg, (_urllib.error.HTTPError, _urllib.error.URLError, SocketError, _http_client.BadStatusLine, _http_client.RemoteDisconnected, _http_client.IncompleteRead)):
          pending_error = err_msg
        break

  while True:
    try:
      if response is False:
        if pending_error is not None:
          raise pending_error
        # Given up on - a timeout during the tests, or one '--ignore-timeouts' skips: not sent again.
        if stability.request_given_up():
          return False
        # Sent again through the same handler as the first attempt, so it is counted and answered the same way, and only while this request has an attempt left.
        if not stability.retries_left():
          raise stability.take_transport_error() or _urllib.error.URLError("no answer")
        stability.note_attempt()
        try:
          response = opener.open(request, timeout=settings.TIMEOUT)
          stability.note_answered()
        except _urllib.error.URLError as err:
          raise stability.take_transport_error() or err
      # Make .read() idempotent so callers can safely reuse this response.
      try:
        # Read no further than a page may reach; the rest is left unread and the connection closed.
        _raw_body = response.read(settings.MAX_PAGE_SIZE + 1)
        # A bounded read returns a cut-short page without complaint; it is still one.
        if len(_raw_body) <= settings.MAX_PAGE_SIZE and isinstance(getattr(response, "length", None), int) and response.length > 0:
          raise _http_client.IncompleteRead(_raw_body, response.length)
        if len(_raw_body) > settings.MAX_PAGE_SIZE:
          _raw_body = _raw_body[:settings.MAX_PAGE_SIZE]
          try:
            response.close()
          except Exception:
            pass
          if not settings.LARGE_PAGE_WARNED:
            settings.LARGE_PAGE_WARNED = True
            warn_msg = "The page is larger than " + str(settings.MAX_PAGE_SIZE) + " bytes, so only that much of it is read."
            settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      except _http_client.IncompleteRead as err:
        # The command ran, and the part of the page that arrived is its answer: sent again, it would run again.
        _raw_body = err.partial
        if not settings.PARTIAL_PAGE_WARNED:
          settings.PARTIAL_PAGE_WARNED = True
          warn_msg = "The target closed the connection before the whole page arrived ("
          warn_msg += str(len(err.partial)) + " of " + str(len(err.partial) + (err.expected or 0)) + " bytes), so the part that did is read as its answer."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      response.read = (lambda _b: lambda *a, **kw: _b)(_raw_body)
      code = response.getcode()
      response_headers = response.info()
      page = checks.process_page_content(response, action="encode")
      # Before anything reads the answer, so what a script hands back is what the run works from -
      # the page every check below compares, and the body every caller of this response reads.
      if settings.POSTPROCESS_FUNCTIONS:
        page, response_headers, code = hooks.postprocess(page, response_headers, code)
        response.read = (lambda _b: lambda *a, **kw: _b)(page.encode(settings.DEFAULT_CODEC, errors="replace"))
      response_headers[settings.URI_HTTP_HEADER] = response.geturl()
      response_headers = str(response_headers).strip(settings.END_LINE.LF)
      # Handle server-set cookies.
      if not menu.options.drop_set_cookie and from_requested_host(request, response):
        cookies.handle_server_cookies(response)
      # The page as it was read back, the way the error path below records it - what a file like
      # this is opened for is the answer, and the bytes it arrived compressed in are not it.
      har.collect(request, code, getattr(response, "reason", ""), response.info(), page, started, time.time(), raw_body=_raw_body)
      print_http_response(response_headers, code, page)
      # Checks regarding a potential CAPTCHA protection mechanism.
      checks.captcha_check(page)
      # Checks regarding a potential browser verification protection mechanism.
      checks.browser_verification(page)
      # Checks regarding recognition of generic "your ip has been blocked" messages.
      checks.blocked_ip(page)
      # Whatever shell or interpreter the page is reporting an error from.
      checks.parse_errors(page)
      stability.reset_connection_error_budget()
      return response

    # This is useful when handling exotic HTTP errors (i.e. requests for authentication).
    except _urllib.error.HTTPError as err:
      if not menu.options.drop_set_cookie and from_requested_host(request, err):
        cookies.handle_server_cookies(err)
      try:
        if getattr(err, 'fp', None) is None:
          raise AttributeError
        keep_error_body(err)
        page = checks.process_page_content(err, action="encode")
      except Exception:
        page = ''
      response_headers = err.info()
      code = err.code
      # An error code is an answer too, and the envelope a script is there to unwrap is no less
      # likely to arrive with one.
      if settings.POSTPROCESS_FUNCTIONS:
        page, response_headers, code = hooks.postprocess(page, response_headers, code)
        err.body_received = None
      # Kept on the error for a reader after this one, the body itself being readable once.
      err.page_text = page
      # An error code is an answer like any other, and the one worth having in the file most.
      har.collect(request, code, getattr(err, "reason", ""), err.info(), page, started, time.time())
      print_http_response(response_headers, code, page)
      # WAF/CAPTCHA/block pages are usually served as error codes - check the body here too.
      checks.captcha_check(page)
      checks.browser_verification(page)
      checks.blocked_ip(page)
      # A shell error is at least as likely to come back as a 500 as it is with a 200.
      checks.parse_errors(page)

      if (not settings.PERFORM_CRACKING and \
      not settings.IS_JSON and \
      not settings.IS_XML and \
      not str(err.code) == settings.INTERNAL_SERVER_ERROR and \
      not str(err.code) == settings.BAD_REQUEST and \
      not settings.CRAWLED_URLS_NUM != 0 and \
      not settings.MULTI_TARGETS) and settings.CRAWLED_SKIPPED_URLS_NUM != 0:
        settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
      # Any status the target answers with is its answer, one outside the usual classes (1xx, 6xx and up) no less than a 4xx or a 5xx.
      if not str(err.code).startswith('2'):
        settings.HTTP_ERROR_CODES_SUM.append(err.code)
        # Nothing is returned for it, so this is what tells a caller the request did reach the target.
        stability.set_last_http_error(err)
        stability.note_answered()
        # Except where the run was told to ignore this code: then it is the target's answer rather
        # than a failure, and the body of it is where the result of a payload would be. Read back
        # from what was already taken off it, since the body itself is only readable once.
        # So is a redirect the run does not follow: what it carries is the answer to this request.
        if checks.ignored_http_error_code(err.code) or (not settings.FOLLOW_REDIRECT and err.code in (301, 302, 303, 307, 308)):
          return with_error_body(err)
        # Told to slow down, the request is waited for and put again while it has an attempt left - not
        # during a delay measurement; only once they are spent is the answer read as a protection's.
        if stability.rate_limited(err) and not settings.TIME_RELATED_ATTACK and stability.retries_left():
          stability.wait_rate_limit(err)
          response, pending_error = False, None
          continue
        # A gateway's own error says nothing about the request, so it is put again while this request has
        # an attempt left; not during a delay measurement, whose answer that error may well be.
        if str(err.code) in settings.TRANSIENT_HTTP_ERROR_CODES and not settings.TIME_RELATED_ATTACK and stability.retries_left():
          response, pending_error = False, None
          continue
        # A page '--retry-on' names is asked for again whatever status it came with, within the same retries.
        if menu.options.retry_on and stability.retries_left() and re.search(menu.options.retry_on, page, re.I):
          warn_msg = "Forced retry of the request, because of undesired page content."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
          response, pending_error = False, None
          continue
        if settings.VERBOSITY_LEVEL >= 2:
          parts = str(err).split(": ")
          if len(parts) > 1 and len(parts[1]) == 0:
            error_msg = "Non-standard HTTP status code"
        return None
      else:
        error_msg = str(err).replace(": ", " (")
        parts = str(err).split(": ")
        if len(parts) > 1 and len(parts[1]) == 0:
          err_msg = error_msg + "Non-standard HTTP status code"
        else:
          err_msg = error_msg

        settings.print_data_to_stdout(settings.print_critical_msg(err_msg + ")."))
        raise SystemExit(settings.EXIT_FAILURE)

    except _urllib.error.URLError as err:
      if not menu.options.drop_set_cookie:
        cookies.handle_server_cookies(err)
      reason = str(getattr(err, 'reason', 'Unknown error'))
      reason_parts = reason.split(settings.SINGLE_WHITESPACE)
      if len(reason_parts) > 2:
        response_headers = settings.SINGLE_WHITESPACE.join(reason_parts[2:]) + "."
      else:
        response_headers = reason
      if not response_headers.endswith("."):
        response_headers += "."
      code = ""
      page = ""
      print_http_response(response_headers, code, page)
      settings.print_data_to_stdout(settings.print_critical_msg("URL Error: " + reason))
      raise SystemExit(settings.EXIT_FAILURE)

    # A raw connection-level error - retry it like any other transient failure. Every HTTP client error counts (too many headers, a bad port in a redirect), not only the three it used to name.
    except (SocketError, _http_client.HTTPException) as err:
      if stability.request_given_up():
        return False
      if stability.retries_left() and stability.should_retry_connection_error(err):
        response = False
        continue
      err_msg = "The target host is not responding. Please ensure it is up and try again."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

# Keep the body of an error answer as it is read, in the encoding and the compression its headers name.
def keep_error_body(err):
  read = err.read
  def _kept(*args, **kwargs):
    err.body_received = read(*args, **kwargs)
    return err.body_received
  err.read = _kept

# An error answer with its body put back to be read: as it arrived, or as a script has rewritten it.
def with_error_body(err):
  body = getattr(err, "body_received", None)
  if body is None:
    body = err.page_text.encode(settings.DEFAULT_CODEC, errors="replace")
  err.read = lambda *args, **kwargs: body
  return err

"""
The answer a request check_http_traffic() came back from empty-handed was given - a 3xx/4xx/5xx already read off the wire.
"""
def resend(request):
  error = stability.last_http_error()
  # Whatever was worth sending again was sent again by check_http_traffic() itself, through the same
  # handler; what is left is the answer, raised for the caller to read.
  if error is not None:
    raise error
  return None

"""
Send a request, reading the error it was answered with where check_http_traffic() found no response.
"""
def send_request(request):
  do_check(request)
  response = check_http_traffic(request)
  if response is None:
    response = resend(request)
  return response

"""
Settle what the 'User-Agent' header carries: the user's, a mobile one, or a random one.
"""
def user_agent():
  # Settled already for the one request sent before any target, and that value is the first target's too.
  if settings.USER_AGENT_SETTLED:
    settings.USER_AGENT_SETTLED = False
    return
  # Determine which option is enabled
  mobile_agent = menu.options.mobile
  random_agent = menu.options.random_agent
  # The one a proxy log entry carries was not asked for on the command line, so it stands in the way of neither switch.
  given_agent = settings.USER_APPLIED_AGENT if menu.options.logfile else menu.options.agent != settings.DEFAULT_USER_AGENT
  custom_agent = given_agent and not menu.options.requestfile

  # Final debug message
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Setting the HTTP User-Agent header."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  # Combined check for incompatible combinations
  if (mobile_agent and (custom_agent or random_agent)) or (random_agent and (custom_agent or mobile_agent)):
    if not any([settings.MULTI_TARGETS, settings.STDIN_PARSING]):
      if mobile_agent:
        err_msg = "The switch '--mobile' is incompatible with option '--user-agent' or switch '--random-agent'."
      else:
        err_msg = "The switch '--random-agent' is incompatible with option '--user-agent' or switch '--mobile'."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  # Set the User-Agent
  # Either switch puts a browser's own value in the header, so the headers that go with it are
  # sent as that browser would send them - the point of both is to stop reading as a scanner.
  if mobile_agent:
    menu.options.agent = checks.mobile_user_agents()
    settings.BROWSER_LIKE_HEADERS = True
  # One typed next to it is what a request file is sent with, whether or not the file names its own.
  elif random_agent and menu.options.requestfile and settings.USER_APPLIED_AGENT:
    menu.options.agent = settings.USER_APPLIED_AGENT
  elif random_agent:
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Fetching random HTTP User-Agent header. "
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    menu.options.agent = checks.random_user_agent()
    settings.BROWSER_LIKE_HEADERS = True
    info_msg = "The fetched random HTTP User-Agent header value is '" + menu.options.agent + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
What every request the run makes carries: the headers the options ask for, the body framing, and
whatever the evasion has turned on.

'safe' marks the visit that keeps the session alive. It is sent for the session rather than to
test anything, so what belongs to a test - the token, the randomised parameters - and what belongs
to the evasion - the chunked body, the headers a tamper script adds - is left off it. An ordinary
visit is the whole point of it, and a filter that is being evaded is not reading it.
"""
def do_check(request, safe=False):

  request = encode_non_ascii_url(request)
  # The address this one was given is the user's own, asked for as it was written, and the token
  # belongs to the request being tested rather than to the one sent between them.
  csrf_cookie = None
  if not safe:
    randomize_parameters(request)
    csrf_cookie = anticsrf.apply_token(request)
    escape_form_bytes(request)

  # Frame the body as chunks, so a filter inspecting it never sees the payload in one piece.
  if menu.options.chunked and request.data and not safe and not request.has_header(settings.TRANSFER_ENCODING):
    request.data = chunked.split_post_data(request.data.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)).encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
    request.add_unredirected_header(settings.TRANSFER_ENCODING, "chunked")

  # Check if defined any Cookie HTTP header.
  # Whatever keeps the file up to date knows better than the value this run started with - and
  # supersedes the CSRF-adjusted one below, exactly as it did before this request-local value
  # existed at all.
  if menu.options.live_cookies and not settings.COOKIE_INJECTION:
    menu.options.cookie = cookies.live_cookies()
    csrf_cookie = None

  # This request's own adjusted value, where the token travels in the cookie - read back directly
  # rather than off 'menu.options.cookie' again, which a concurrent thread's own token may have
  # since overwritten with a value this request never validated. See anticsrf.apply_token().
  cookie_value = csrf_cookie if csrf_cookie is not None else menu.options.cookie
  # A module's payload takes the place of the user's own value, in the one header it is sent in.
  payload_header = getattr(request, "payload_header", None)
  if cookie_value and not settings.COOKIE_INJECTION and payload_header != settings.COOKIE:
    request.add_header(settings.COOKIE, checks.remove_tags(cookie_value))

  # Check if defined any User-Agent HTTP header.
  if menu.options.agent and not settings.USER_AGENT_INJECTION and payload_header != settings.USER_AGENT:
    request.add_header(settings.USER_AGENT, checks.remove_tags(menu.options.agent))

  # Check if defined any Referer HTTP header.
  if menu.options.referer and not settings.REFERER_INJECTION and payload_header != settings.REFERER:
    request.add_header(settings.REFERER, checks.remove_tags(menu.options.referer))

  # Check if defined any Host HTTP header.
  if menu.options.host and not settings.HOST_INJECTION:
    request.add_header(settings.HOST, checks.remove_tags(menu.options.host))

  # Sent as a set rather than one at a time: a browser's "User-Agent" over a "*/*" only a scanner
  # sends, with no "Accept-Language" behind it, is a scanner to anything reading the three together.
  if not checks.get_header(request.headers, settings.ACCEPT):
    request.add_header(settings.ACCEPT, settings.HTTP_ACCEPT_BROWSER_VALUE if settings.BROWSER_LIKE_HEADERS else settings.ACCEPT_VALUE)

  if settings.BROWSER_LIKE_HEADERS and not checks.get_header(request.headers, settings.ACCEPT_LANGUAGE):
    request.add_header(settings.ACCEPT_LANGUAGE, settings.HTTP_ACCEPT_LANGUAGE_BROWSER_VALUE)

  # One the target's own request carries is applied further below, and an unredirected default would override it.
  # Said of a body: a request carrying none describes nothing by naming a type for it, and no browser
  # names one on a request it sends empty.
  supplied_headers = str(menu.options.headers or "") + str(menu.options.header or "") + str(settings.RAW_HTTP_HEADERS or "")
  if request.data is not None and not checks.get_header(request.headers, settings.CONTENT_TYPE) and settings.CONTENT_TYPE.lower() not in supplied_headers.lower():
    request.add_unredirected_header(settings.CONTENT_TYPE, settings.DEFAULT_HTTP_CONTENT_TYPE_VALUE)

  # The MIME media type for JSON - unless the user named one, which is what the target expects.
  user_type = re.search(r"(?i)(?:\A|\\n|\n)\s*" + re.escape(settings.CONTENT_TYPE) + r"\s*:", supplied_headers)
  if request.data is not None and menu.options.data and not (menu.options.requestfile or menu.options.logfile) and not user_type:
    if re.search(settings.JSON_RECOGNITION_REGEX, menu.options.data) or \
       re.search(settings.JSON_LIKE_RECOGNITION_REGEX, menu.options.data):
      request.add_unredirected_header(settings.CONTENT_TYPE, settings.HTTP_CONTENT_TYPE_JSON_HEADER_VALUE)
    elif re.search(settings.XML_RECOGNITION_REGEX, menu.options.data):
      request.add_unredirected_header(settings.CONTENT_TYPE, settings.HTTP_CONTENT_TYPE_XML_HEADER_VALUE)
    elif re.search(settings.GRAPHQL_RECOGNITION_REGEX, menu.options.data):
      request.add_unredirected_header(settings.CONTENT_TYPE, settings.HTTP_CONTENT_TYPE_GRAPHQL_HEADER_VALUE)
    # A multipart body names the boundary its parts are cut at, which the type has to carry - known from the body, as the others are, before it is processed.
    elif re.search(settings.MULTIPART_RECOGNITION_REGEX, menu.options.data) and checks.multipart_boundary(menu.options.data):
      request.add_unredirected_header(settings.CONTENT_TYPE, settings.HTTP_CONTENT_TYPE_MULTIPART_HEADER_VALUE + "; boundary=" + checks.multipart_boundary(menu.options.data))

  # Default value for "Accept-Encoding" HTTP header
  if not (menu.options.requestfile or menu.options.logfile):
    request.add_header(settings.ACCEPT_ENCODING, settings.HTTP_ACCEPT_ENCODING_HEADER_VALUE if settings.PAGE_COMPRESSION else settings.HTTP_ACCEPT_ENCODING_IDENTITY)

  # Appends a fake HTTP header 'X-Forwarded-For' (and similar)
  if settings.TAMPER_SCRIPTS["xforwardedfor"] and not safe:
    from src.tamper.misc import xforwardedfor
    xforwardedfor.tamper(request)

  # Carries the two halves the payload reads back through '$_SERVER' - drawn with it, so the names
  # in the payload and the headers on this request are the same pair.
  if settings.TAMPER_SCRIPTS["phpserverheaders"] and not safe:
    from src.tamper.eval.php import phpserverheaders
    phpserverheaders.apply_headers(request)

  # Check if defined any HTTP Authentication credentials.
  # HTTP Authentication: Basic, Digest, Bearer Access Authentication.
  if menu.options.auth_cred and menu.options.auth_type:
    if menu.options.auth_type.lower() not in (settings.AUTH_TYPE.BASIC, settings.AUTH_TYPE.DIGEST, settings.AUTH_TYPE.BEARER, settings.AUTH_TYPE.PKI):
      err_msg = "HTTP authentication type value must be Basic, Digest, Bearer or PKI."
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)
    if menu.options.auth_type.lower() == settings.AUTH_TYPE.BEARER:
      request.add_header(settings.AUTHORIZATION, "Bearer " + menu.options.auth_cred.strip())
    elif menu.options.auth_type.lower() == settings.AUTH_TYPE.BASIC:
      b64_string = encodebytes(menu.options.auth_cred.encode(settings.DEFAULT_CODEC)).decode().replace(settings.END_LINE.LF, '')
      request.add_header(settings.AUTHORIZATION, "Basic " + b64_string)
    # Digest is handled in check_http_traffic()'s opener, not here.

  else:
    pass

  # Check if defined any extra HTTP headers.
  if settings.EXTRA_HTTP_HEADERS or settings.RAW_HTTP_HEADERS:
    if settings.RAW_HTTP_HEADERS:
      menu.options.headers = settings.RAW_HTTP_HEADERS
    # Do replacement with the 'INJECT_HERE' tag, if the custom injection marker character is provided.
    if menu.options.headers:
      extra_headers = checks.process_custom_injection_data(menu.options.headers, header_list=True)
    elif menu.options.header:
      extra_headers = checks.process_custom_injection_data(menu.options.header, header_list=True)

    extra_headers = extra_headers.replace(":",": ")
    if ": //" in extra_headers:
      extra_headers = extra_headers.replace(": //" ,"://")

    if settings.END_LINE.ESCAPED_LF in extra_headers:
      extra_headers = extra_headers.split(settings.END_LINE.ESCAPED_LF)
      # Remove empty strings and "Content-Length"
      extra_headers = [x for x in extra_headers if settings.CONTENT_LENGTH not in x]
    else:
      tmp_extra_header = []
      tmp_extra_header.append(extra_headers)
      extra_headers = tmp_extra_header

    # Remove empty strings and/or duplicates
    non_empty = [x for x in extra_headers if x]
    extra_headers = (list(dict.fromkeys(non_empty)))

    if menu.options.data:
      # The MIME media type for JSON.
      if re.search(settings.JSON_RECOGNITION_REGEX, menu.options.data) or \
         re.search(settings.JSON_LIKE_RECOGNITION_REGEX, menu.options.data):
         if settings.CONTENT_TYPE not in str(extra_headers):
          request.add_header(settings.CONTENT_TYPE, settings.HTTP_CONTENT_TYPE_JSON_HEADER_VALUE)
      elif re.search(settings.XML_RECOGNITION_REGEX, menu.options.data):
         if settings.CONTENT_TYPE not in str(extra_headers):
          request.add_header(settings.CONTENT_TYPE, settings.HTTP_CONTENT_TYPE_XML_HEADER_VALUE)
    if settings.ACCEPT_ENCODING not in str(extra_headers):
      request.add_header(settings.ACCEPT_ENCODING, settings.HTTP_ACCEPT_ENCODING_HEADER_VALUE if settings.PAGE_COMPRESSION else settings.HTTP_ACCEPT_ENCODING_IDENTITY)

    for extra_header in extra_headers:
      try:
        # Extra HTTP Header name
        http_header_name = extra_header.split(':', 1)[0]
        http_header_name = ''.join(http_header_name).strip()
        # Extra HTTP Header value
        http_header_value = extra_header.split(':', 1)[1]
        http_header_value = ''.join(http_header_value).strip().replace(": ",":")
        # Check if it is a custom header injection. HTTP header names are case-insensitive, so a
        # differently-cased spelling of one of these ('accept' for 'Accept') must still be read as
        # the same header - not as a newly-discovered custom one, which sends the payload through
        # the wrong code path and misreports the vulnerable parameter's name.
        if http_header_name.lower() not in (settings.ACCEPT.lower(), settings.HOST.lower(),
                                            settings.USER_AGENT.lower(), settings.REFERER.lower(),
                                            settings.COOKIE.lower()):
          if not settings.CUSTOM_HEADER_INJECTION:
            benign_value = re.sub(settings.PROBLEMATIC_CUSTOM_INJECTION_PATTERNS, "", http_header_value)
            if settings.CUSTOM_INJECTION_MARKER_CHAR in benign_value:
              settings.CUSTOM_INJECTION_MARKER = True
              settings.CUSTOM_HEADER_CHECK = http_header_name

            if settings.CUSTOM_INJECTION_MARKER_CHAR in benign_value or \
               checks.header_named(http_header_name, settings.TESTABLE_PARAMETERS_LIST) or \
               settings.INJECT_TAG in http_header_value or \
               settings.ASTERISK_MARKER in http_header_value:

              settings.INJECTION_MARKER_LOCATION.CUSTOM_HTTP_HEADERS = True
              settings.CUSTOM_HEADER_CHECK = http_header_name
              # The names above are already the ones this branch was not entered for, and asking
              # again with the value spliced onto the name asked something no name can answer.
              if len(http_header_name) != 0 and \
                http_header_name + ": " + http_header_value not in settings.CUSTOM_HEADERS_NAMES:
                settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST.append(http_header_name) if http_header_name not in settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST else settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST
                settings.CUSTOM_HEADERS_NAMES.append(http_header_name + ": " + http_header_value)
              http_header_value = checks.remove_tags(http_header_value)
              request.add_header(http_header_name, http_header_value)
              
        # Normalize for comparison
        excluded_headers = [
          settings.HOST,
          settings.USER_AGENT,
          settings.REFERER,
          settings.COOKIE,
          settings.CUSTOM_HEADER_NAME
        ]
        excluded_headers = [h.lower() for h in excluded_headers if h]
        
        # Check and apply Title-Case for final header name
        if http_header_name.lower() not in excluded_headers:
          normalized_name = '-'.join([part.capitalize() for part in http_header_name.split('-')])
          request.add_header(normalized_name, http_header_value)

      except Exception:
        pass

# eof
