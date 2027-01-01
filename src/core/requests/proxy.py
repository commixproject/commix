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
from base64 import b64encode
from src.core.parse import cmdline as menu
from src.utils import settings
from src.core.requests import requests
from src.core.requests import redirection
from src.core.requests import stability
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.six.moves import http_client as _http_client
from src.thirdparty.socks import socks

"""
An entry as it is shown on screen: its scheme, address and port, with '***' for what may be a username or a password.
"""
def shown_entry(entry):
  scheme, rest = re.match(r"(?s)(\w+://)?(.*)", entry).groups()
  if "@" in rest:
    rest = "***@" + rest.rsplit("@", 1)[1]
  else:
    # Without an '@' only a port may follow the address, so anything else after a ':' is held back.
    address = re.match(r"(?:\[[^\]]*\]|[^:]*)(?::\d{1,5}(?!\d))?", rest).group(0)
    rest = address + (":***" if rest[len(address):].startswith(":") else rest[len(address):])
  entry = (scheme or "") + rest
  return entry if len(entry) <= 40 else entry[:40] + "..."

"""
The credentials written into a proxy's own address, percent-decoded: the way a '/' is carried in them.
"""
def decoded_credentials(cred):
  return _urllib.parse.unquote(cred)

"""
Whether what could not be read as a proxy holds a '/' in its credentials, which is where an address would end.
"""
def slash_in_credentials(entry):
  return bool(re.search(r"(?i)\A(?:\w+://)?[^/\s]*:[^\s]*/[^\s]*@", entry))

"""
Read the proxies of '--proxy-file', one per line, in the order they were written.

An entry carries what '--proxy' would: a scheme, credentials of its own, an address and a port -
so a SOCKS entry is not quietly read as HTTP, and a proxy that wants a password keeps it.
"""
def load_proxy_list():
  if not os.path.isfile(menu.options.proxy_file):
    err_msg = "It seems the '" + menu.options.proxy_file + "' file does not exist."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  with open(menu.options.proxy_file, encoding=settings.DEFAULT_CODEC, errors="replace") as file:
    content = file.read()
  unsure = []
  entries, skipped = parse_proxy_list(content, unsure)
  settings.PROXY_LIST.extend(entries)
  if unsure:
    warn_msg = "The credentials read for the proxy '" + unsure[0] + "'" + (" (and " + str(len(unsure) - 1) + " more)" if len(unsure) > 1 else "")
    warn_msg += " may be another proxy on the same line. Write one proxy per line to have them told apart."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  if skipped:
    warn_msg = "Skipped " + str(len(skipped)) + " entr" + ("ies" if len(skipped) != 1 else "y") + " of the '" + os.path.split(menu.options.proxy_file)[1] + "' file"
    warn_msg += " that could not be read as a proxy ('scheme://username:password@address:port', scheme and credentials optional): '"
    warn_msg += "', '".join(shown_entry(token) for token in skipped[:3]) + "'" + (" and more" if len(skipped) > 3 else "") + "."
    if any(slash_in_credentials(token) for token in skipped):
      warn_msg += " A '/' in a username or password is written as '%2F'."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  if not settings.PROXY_LIST:
    err_msg = "No proxy was found in the '" + menu.options.proxy_file + "' file."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  info_msg = "Loaded " + str(len(settings.PROXY_LIST)) + " prox" + ("ies" if len(settings.PROXY_LIST) != 1 else "y")
  info_msg += " from the '" + os.path.split(menu.options.proxy_file)[1] + "' file."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  # Kept before the first entry is put in place, since that is what overwrites it.
  settings.PROXY_LIST_CRED = menu.options.proxy_cred
  apply_proxy_from_list()

"""
Read the entries of a proxy list, each a whole token, so that nothing is read out of the middle of one -
which would drop what surrounds it, credentials and scheme included.

A line whose first character other than a blank is '#' is a comment. Gives the entries in the order they
were written, and the tokens that were not one; an entry that may as well be two is named in 'unsure'.
"""
def parse_proxy_list(content, unsure=None):
  entries, skipped = [], []
  for line in content.lstrip(u"\ufeff").splitlines():
    if line.lstrip().startswith("#"):
      continue
    taken = []
    for match in re.finditer(settings.PROXY_FILE_ENTRY_REGEX, line):
      _, scheme, cred, cred_with_at, address, port = match.groups()
      cred = cred or cred_with_at
      # Checked by its length first, since a digit string of thousands is refused by int() on newer Pythons.
      if len(port) <= 5 and 0 < int(port) <= 65535:
        entries.append((scheme or "http", decoded_credentials(cred) if cred else None, address, port))
        taken.append(match.span())
        if unsure is not None and cred and re.search(settings.PROXY_FILE_AMBIGUOUS_REGEX, cred):
          unsure.append(address + ":" + port)
    index = 0
    for token in re.finditer(settings.PROXY_FILE_TOKEN_REGEX, line):
      # What follows a '#' is a note, not an entry that failed.
      if token.group(0).startswith("#"):
        break
      while index < len(taken) and taken[index][1] <= token.start():
        index += 1
      if index == len(taken) or taken[index][0] >= token.end():
        skipped.append(token.group(0))
  return entries, skipped

"""
Put the proxy the list is currently on in place, as though it had been given with '--proxy'.
"""
def apply_proxy_from_list():
  if not settings.PROXY_LIST:
    return
  scheme, cred, address, port = settings.PROXY_LIST[settings.PROXY_LIST_INDEX % len(settings.PROXY_LIST)]
  settings.PROXY_SCHEME = scheme
  menu.options.proxy = address + ":" + port
  # Credentials written next to the proxy itself outrank '--proxy-cred', which speaks for the rest -
  # and only for this entry, or the one that carried them would go on authenticating to every proxy
  # after it, which is one host's password handed to another.
  menu.options.proxy_cred = cred or settings.PROXY_LIST_CRED
  configure()

"""
Move on to the next proxy of the list, which is what '--proxy-freq' asks for every so many requests.
"""
def rotate_proxy():
  if len(settings.PROXY_LIST) < 2:
    return
  settings.PROXY_LIST_INDEX += 1
  apply_proxy_from_list()
  warn_msg = "Changing the proxy to '" + settings.PROXY_SCHEME + "://" + menu.options.proxy + "'."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Whether the error says the proxy in use is of no use: it, or what is behind it, could not be reached, or it refused the login.
"""
def _unusable(err_msg):
  inner = err_msg
  while isinstance(inner, BaseException):
    if isinstance(inner, socks.SOCKS5AuthError):
      return True
    inner = vars(inner).get("socket_err") or vars(inner).get("reason")
  return stability.could_not_connect(err_msg)

"""
Move a request the proxy in use could not reach on to the next proxy of the list, while one is left
untried and the request has an attempt left - not after a timeout, which may have reached the target.

A target among many has no attempts of its own, but a dead proxy is not that target failing: each proxy
of the list is tried once for it.
"""
def failover(request, err_msg):
  if len(settings.PROXY_LIST) < 2 or not _unusable(err_msg):
    return False
  tried = getattr(request, "proxies_tried", 1)
  if tried >= len(settings.PROXY_LIST) or not (stability.retries_left() or stability.single_attempt_target()):
    return False
  request.proxies_tried = tried + 1
  rotate_proxy()
  if is_socks():
    # Carried by the socket now: what the proxy before it named on the request is taken off, credentials included.
    request._tunnel_host = None
    request.full_url = request.full_url
    for name in list(request.unredirected_hdrs):
      if name.lower() == "proxy-authorization":
        del request.unredirected_hdrs[name]
  # A tunnelled request keeps its tunnel and changes only the proxy it is opened through.
  elif getattr(request, "_tunnel_host", None):
    request.host = menu.options.proxy
    # The tunnel is asked for with the credentials the request carries, so they are the next proxy's own.
    _authorize(request)
  else:
    apply_to_request(request)
  stability.note_attempt()
  return True

"""
Move on to the next proxy of the list after a request the caller sends itself could not reach the one it used - once, however many requests met the same dead proxy.
"""
def advance(used, err_msg):
  if len(settings.PROXY_LIST) < 2 or not _unusable(err_msg):
    return False
  with settings.REQUESTS_LOCK:
    if menu.options.proxy != used:
      return True
    rotate_proxy()
  return True

"""
Whether the proxy in use speaks SOCKS, which is carried at the socket rather than by a handler.
"""
def is_socks():
  return (settings.PROXY_SCHEME or "").lower() in settings.SOCKS_SCHEMES

"""
The credentials of '--proxy-cred', as the pair they are made of.
"""
def credentials():
  if not menu.options.proxy_cred:
    return None, None
  match = re.search(r"\A(.*?):(.*?)\Z", menu.options.proxy_cred)
  if not match:
    err_msg = "The option '--proxy-cred' must be in format 'username:password'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  return match.group(1), match.group(2)

"""
Put the proxy the options describe in place: SOCKS is spoken by the socket every request is made
on, while an HTTP proxy is named on the request itself.
"""
def configure():
  scheme = (settings.PROXY_SCHEME or "http").lower()
  if scheme not in settings.PROXY_SCHEMES:
    err_msg = "Proxy value must be in format '(" + "|".join(settings.PROXY_SCHEMES) + ")://address:port'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if scheme in settings.SOCKS_SCHEMES:
    username, password = credentials()
    address, _, port = menu.options.proxy.rpartition(":")
    # SOCKS4 has each name resolved by this host rather than at the other end, so the target's name
    # is asked for in plain sight - said once, rather than on every request it holds for.
    if scheme == "socks4" and not settings.SOCKS4_DNS_WARNING:
      settings.SOCKS4_DNS_WARNING = True
      warn_msg = "SOCKS4 does not support resolving (DNS) names, which leaks them to the local resolver."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    socks.setdefaultproxy(socks.PROXY_TYPE_SOCKS5 if scheme == "socks5" else socks.PROXY_TYPE_SOCKS4, address, int(port), username=username, password=password)
    socks.wrapmodule(_http_client)
  else:
    # An HTTP proxy is spoken to in plain whatever it was named, so one named 'https://' is told so.
    if scheme == "https" and not settings.HTTPS_PROXY_WARNING:
      settings.HTTPS_PROXY_WARNING = True
      warn_msg = "The proxy given as 'https://' is reached over plain HTTP, so what it is sent, credentials included, travels to it unencrypted."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    try:
      socks.unwrapmodule(_http_client)
    except Exception:
      pass

"""
Name the proxy on one request, where it is an HTTP proxy - a SOCKS one is already carried beneath it.
"""
def apply_to_request(request, scheme=None):
  if not menu.options.proxy or is_socks():
    return
  # Named before the proxy is, or the request sent down an HTTPS tunnel names the proxy as its host.
  if request.type == "https" and not request._tunnel_host and not request.has_header(settings.HOST):
    request.add_unredirected_header(settings.HOST, request.host)
  # By the request's own scheme, not the target's: a plain request named with 'https' opens TLS to the proxy itself.
  request.set_proxy(menu.options.proxy, scheme or request.type)
  _authorize(request)

"""
Carry the credentials of the proxy in use, and never those of one the request was named on before.
"""
def _authorize(request):
  # Only where they are put below: a header of the user's own, given with '--header', is left as given.
  for name in list(request.unredirected_hdrs):
    if name.lower() == "proxy-authorization":
      del request.unredirected_hdrs[name]
  header = authorization_header()
  if header:
    request.add_unredirected_header("Proxy-Authorization", header)

"""
The credentials a proxy asks for, as the header that carries them.
"""
def authorization_header():
  if not menu.options.proxy_cred:
    return None
  if ":" not in menu.options.proxy_cred:
    err_msg = "The option '--proxy-cred' must be in format 'username:password'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)
  return "Basic " + b64encode(menu.options.proxy_cred.encode(settings.DEFAULT_CODEC)).decode().replace(settings.END_LINE.LF, "")

"""
Use the defined HTTP Proxy
"""
def use_proxy(request):
  try:
    if menu.options.ignore_proxy:
      proxy = _urllib.request.ProxyHandler({})
      opener = _urllib.request.build_opener(proxy, redirection.RedirectHandler(), _urllib.request.HTTPSHandler(context=settings.unverified_context()))
      _urllib.request.install_opener(opener)
    elif menu.options.tor and menu.options.tor_type == settings.PROXY_TYPE.HTTP:
      # Both schemes, not the target's own: this runs before a target has been read, and a handler
      # keyed on the empty scheme that leaves is one urllib drops - the request then goes out direct.
      proxy = _urllib.request.ProxyHandler({"http":menu.options.proxy, "https":menu.options.proxy})
      opener = _urllib.request.build_opener(proxy, redirection.RedirectHandler(), _urllib.request.HTTPSHandler(context=settings.unverified_context()))
      _urllib.request.install_opener(opener)
    else:
      apply_to_request(request)
    return _urllib.request.urlopen(request, timeout=settings.TIMEOUT)
  except Exception as err_msg:
    return requests.request_failed(err_msg)

"""
 Check if HTTP Proxy is defined.
"""
def do_check():
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = "Setting the HTTP proxy for all HTTP requests. "
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

# eof
