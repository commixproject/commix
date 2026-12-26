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
from src.utils import settings
from src.utils import common
from src.core.controller import checks
from src.core.parse import cmdline as menu
from src.thirdparty.six.moves import urllib as _urllib

# An HTTP proxy is named on each request, so the one a redirect makes has to name it again.
def _proxied(request):
  if menu.options.proxy and not menu.options.ignore_proxy and not (menu.options.tor and menu.options.tor_type == settings.PROXY_TYPE.HTTP):
    from src.core.requests import proxy
    proxy.apply_to_request(request, request.type)
  return request

class Request(_urllib.request.Request):
  # A request that keeps the method it was made with, whatever a redirect asks for.
  def __init__(self, *args, method=None, **kwargs):
    self._method = method
    _urllib.request.Request.__init__(self, *args, **kwargs)

  # The method this request was made with.
  def get_method(self):
    return self._method or _urllib.request.Request.get_method(self)

"""
Whether two addresses are the one host, as the name and the port a request to either would reach.

A name is the same in any case, and a port the address leaves out is the scheme's own, so
'http://a.example/' and 'http://A.EXAMPLE:80/' are one host; compared as written they were two, and
a redirect between them left the cookies and the credentials behind.
"""
def same_host(first, second):
  try:
    ports = {"http": 80, "https": 443}
    return (first.hostname, first.port or ports.get(first.scheme)) == (second.hostname, second.port or ports.get(second.scheme))
  except ValueError:
    return first.netloc == second.netloc

class RedirectHandler(_urllib.request.HTTPRedirectHandler, object):
  """
  Subclass the HTTPRedirectHandler to make it use our
  Request also on the redirected URL
  """
  # Where given, 'record' writes down a hop the run follows before the request it asks for is sent.
  def __init__(self, record=None):
    self.record = record

  def redirect_request(self, request, fp, code, msg, headers, newurl):
    if code in (301, 302, 303, 307, 308):
      settings.REDIRECT_CODE = code
      if not settings.FOLLOW_REDIRECT:
        # Not following a redirect is our own decision to remember, not one the user asked for.
        settings.WARNED_HTTP_ERROR_CODES.add(int(code))
        return None
      if self.record:
        self.record(request, fp, code, msg, headers)
      target = newurl.replace(' ', '%20')
      carried = dict(request.headers)
      """
      Anything that authenticates the request to the host it was made to is dropped where the
      redirect leaves that host. A redirect is the target's to choose, so following one with the
      credentials still attached would hand them to whichever host it named.
      """
      leaving, origin = _urllib.parse.urlparse(target), _urllib.parse.urlparse(request.get_full_url())
      elsewhere = not same_host(leaving, origin)
      # Another host, or the same one reached over plain HTTP after a secure request: either way what was said to the first is not said to the next.
      if elsewhere or (origin.scheme == "https" and leaving.scheme != "https"):
        for header in list(carried):
          lowered = header.lower()
          if lowered.replace("-", "") in ("authorization", "proxyauthorization", "cookie") or \
             (elsewhere and any(word in lowered for word in ("auth", "token", "api-key", "apikey", "secret", "session"))):
            del carried[header]
      # The name of the host the redirect leaves, which the one it arrives at would otherwise be reached under.
      if elsewhere:
        for header in list(carried):
          if header.lower() == "host":
            del carried[header]
      # What the redirect sets goes on with the request it asks for, as it would with the run's next one.
      if not menu.options.drop_set_cookie and not elsewhere:
        from src.core.requests import cookies
        applied = cookies.handle_server_cookies(headers)
        if applied:
          header = next((_ for _ in carried if _.lower() == settings.COOKIE.lower()), settings.COOKIE)
          sent = carried.get(header, "")
          as_bytes = isinstance(sent, bytes)
          if as_bytes:
            sent = sent.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER)
          for name, value in applied.items():
            pair = r"(^|" + re.escape(settings.COOKIE_PARAM_DELIMITER) + r")(\s*)" + re.escape(name) + r"=[^" + re.escape(settings.COOKIE_PARAM_DELIMITER) + r"]*"
            if re.search(pair, sent):
              sent = re.sub(pair, lambda match: match.group(1) + match.group(2) + name + "=" + value, sent, count=1)
            else:
              sent = (sent + settings.COOKIE_PARAM_DELIMITER + settings.SINGLE_WHITESPACE if sent else "") + name + "=" + value
          carried[header] = sent.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if as_bytes else sent
      # Preserve the original method, not HEAD - except on 303, which asks for GET by definition.
      if code == 303 and request.get_method() != "HEAD":
        return _proxied(Request(target, data=None, headers=carried, method="GET"))
      # A body already framed as chunks goes on with the header that says so, or the target reads the framing as the body.
      framing = request.unredirected_hdrs.get(settings.TRANSFER_ENCODING.capitalize())
      if framing and request.data:
        carried[settings.TRANSFER_ENCODING] = framing
      return _proxied(Request(target,
                              data=request.data,
                              headers=carried,
                              method=request.get_method()
                              ))
    else:
      err_msg = str(_urllib.error.HTTPError(request.get_full_url(), code, msg, headers, fp)).replace(": "," (")
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg + ")."))
      raise SystemExit(settings.EXIT_FAILURE)

def do_check(url, redirect_url):
  """
  This functinality is based on Filippo's Valsorda script [1].
  ---
  [1] https://gist.github.com/FiloSottile/2077115
  """
  # settings.REDIRECT_CODE is already set by the caller's own request - no need to resend it here.
  try:
    if (not settings.REDIRECT_CODE) or (settings.CRAWLING and redirect_url in settings.HREF_SKIPPED):
      return redirect_url
    elif settings.CRAWLING and url in settings.HREF_SKIPPED:
      return url
    else:
      while True:
        if not settings.FOLLOW_REDIRECT:
          if settings.CRAWLED_URLS_NUM != 0 and settings.CRAWLED_SKIPPED_URLS_NUM != 0:
            settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
        message = "Got a " + str(settings.REDIRECT_CODE) + " redirect to '" + redirect_url
        message += "'. Do you want to follow? [Y/n] "
        redirection_option = common.read_input(message, default="Y", check_batch=True)
        if redirection_option in settings.CHOICE_YES:
          settings.FOLLOW_REDIRECT = True
          info_msg = "Following redirection to '" + redirect_url + "'. "
          settings.print_data_to_stdout(settings.print_info_msg(info_msg))
          if settings.CRAWLING:
            settings.HREF_SKIPPED.append(url)
          return checks.check_http_s(redirect_url)
        elif redirection_option in settings.CHOICE_NO:
          settings.FOLLOW_REDIRECT = False
          if settings.CRAWLING:
            settings.HREF_SKIPPED.append(url)
          return url
        elif redirection_option in settings.CHOICE_QUIT:
          raise SystemExit()
        else:
          common.invalid_option(redirection_option)
          pass

  except AttributeError:
    return url


# eof
