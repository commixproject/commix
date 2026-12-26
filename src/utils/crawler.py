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
import html
import random
import string
import tempfile
from src.core.parse import cmdline as menu
from src.utils import settings
from src.utils import common
from src.core.controller import checks
from src.core.requests import requests
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.beautifulsoup.beautifulsoup import BeautifulSoup


"""
Empty at import, and emptied again before each crawl.

A run that reaches these without having crawled - a sitemap handed in on its own, which never starts
a crawl - would otherwise find them missing rather than empty, and fail on the name instead of
reporting that there was nothing usable in it.
"""
crawled_hrefs = []
sitemap_loc = []
visited_sitemaps = []
visited_hrefs = []
new_crawled_hrefs = []
crawled_forms = []

# Clear what the last crawl left behind, so this one starts from nothing.
def init_global_vars():
  global crawled_hrefs
  crawled_hrefs = []
  global sitemap_loc
  sitemap_loc = []
  global visited_sitemaps
  visited_sitemaps = []
  global visited_hrefs
  visited_hrefs = []
  global new_crawled_hrefs
  new_crawled_hrefs = []
  global crawled_forms
  crawled_forms = []

"""
Change the crawling depth level.
"""
def set_crawling_depth():
  while True:
    message = "Do you want to change the crawling depth level (" + str(menu.options.crawldepth) + ")? [y/N] "
    message = common.read_input(message, default="N", check_batch=True)
    if message in settings.CHOICE_YES or message in settings.CHOICE_NO:
      break
    elif message in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(message)
      pass

  # Change the crawling depth level.
  if message in settings.CHOICE_YES:
    while True:
      message = "Please enter the crawling depth level: "
      message = common.read_input(message, default="1", check_batch=True)
      menu.options.crawldepth = message
      return


"""
Normalize crawling results.
"""
def normalize_results(output_href):
  results = []
  while True:
    message = "Do you want to normalize crawling results? [Y/n] "
    message = common.read_input(message, default="Y", check_batch=True)
    if message in settings.CHOICE_YES:
      # Dedupe by path and parameter names, keeping the first occurrence.
      seen = set()
      for target in output_href:
        try:
          parsed = _urllib.parse.urlparse(target)
          if not parsed.query:
            continue
          # Keep blank-valued fields; their parameter names still belong in the dedup key.
          param_names = tuple(sorted(_urllib.parse.parse_qs(parsed.query, keep_blank_values=True).keys()))
          if not param_names:
            continue
          key = (parsed.path, param_names)
          if key not in seen:
            results.append(target)
            seen.add(key)
        except Exception:
          pass
      no_usable_links(results)
      return results
    elif message in settings.CHOICE_NO:
      no_usable_links(output_href)
      return output_href
    elif message in settings.CHOICE_QUIT:
      raise SystemExit()
    else:
      common.invalid_option(message)
      pass


"""
Store crawling results to a temporary file.
"""
def store_crawling(output_href):
  try:
    while True:
      message = "Do you want to store crawling results to a temporary file "
      message += "(for eventual further processing with other tools)? [y/N] "
      message = common.read_input(message, default="N", check_batch=True)
      if message in settings.CHOICE_YES:
        handle, filename = tempfile.mkstemp(suffix=settings.OUTPUT_FILE_EXT)
        info_msg = "Writing crawling results to a temporary file '" + str(filename) + "'."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        # Written through the one the file was made with, the way the other two of these are: a
        # file opened again by its name is a second opening of one already open, and the first is
        # then left open for the rest of the run - along with the exclusive creation that is the
        # whole reason for asking for it this way.
        with os.fdopen(handle, 'w', encoding=settings.DEFAULT_CODEC) as crawling_results:
          for url in output_href:
            crawling_results.write(str(url.encode(settings.DEFAULT_CODEC).decode()) + settings.END_LINE.LF)
        return
      elif message in settings.CHOICE_NO:
        return
      elif message in settings.CHOICE_QUIT:
        raise SystemExit()
      else:
        common.invalid_option(message)
        pass
  except Exception:
    pass
    
"""
Check for URLs in sitemap.xml.
"""
def sitemap(url, http_request_method, response=None):
  try:
    if not url.endswith(".xml") and not menu.options.sitemap_url:
      # Looked for where a site keeps it, at its root, not under the page the crawl started from.
      url = _urllib.parse.urljoin(url, "/" + settings.SITEMAP_XML_FILE)
      response = None
    # The answer the target already gave for this address is read rather than asked for again.
    if response is None:
      response = request(url, http_request_method)
    content = checks.process_page_content(response, action="decode")
    # An entry commented out is not one the site lists.
    content = re.sub(r"(?s)<!--.*?-->", "", content or "")
    site = url
    for match in re.finditer(r"<loc>\s*([^<]+)", content or ""):
      # An '&' in a sitemap is written '&amp;'; a per-cent escape is left as written.
      url = html.unescape(match.group(1).strip())
      # Held to what a link a page carries is held to: the same site, '--scope' and '--crawl-exclude'.
      if not same_host(site, url) or skipped(url):
        continue
      if url not in sitemap_loc:
        sitemap_loc.append(url)
      if url.endswith(".xml") and "sitemap" in url.lower() and url not in visited_sitemaps:
        visited_sitemaps.append(url)
        while True:
          warn_msg = "A sitemap recursion detected (" + url + ")."
          settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
          message = "Do you want to follow? [Y/n] "
          message = common.read_input(message, default="Y", check_batch=True)
          if message in settings.CHOICE_YES:
            sitemap(url, http_request_method)
            break
          elif message in settings.CHOICE_NO:
            break
          elif message in settings.CHOICE_QUIT:
            raise SystemExit()
          else:
            common.invalid_option(message)
            pass
    no_usable_links(sitemap_loc)
    return sitemap_loc
  except Exception:
    if not menu.options.crawldepth:
      raise SystemExit()
    pass


"""
Store the identified (valid) hrefs.
"""
def store_hrefs(href, identified_hrefs, redirection):
  if href not in crawled_hrefs:
    if (settings.DEFAULT_CRAWLING_DEPTH != 1 and href not in new_crawled_hrefs) or redirection:
      new_crawled_hrefs.append(href)
    identified_hrefs = True
    crawled_hrefs.append(href)
  return identified_hrefs


"""
Extract form fields as (name, value) pairs, preserving blank values for the caller to fill.
"""
def extract_form_params(form):
  params = []
  has_fields = submitted = False
  for field in form.findAll(["input", "select", "textarea", "button"]):
    name = field.get("name")
    field_type = (field.get("type") or ("submit" if field.name == "button" else "text")).lower()
    # A form is submitted through its first button, and only that one is sent - if it has a name and is not disabled.
    if field_type in ("submit", "image"):
      if name and not submitted and field.get("disabled") is None:
        if field_type == "image":
          params.extend([(name + ".x", "1"), (name + ".y", "1")])
        if field_type == "submit" or field.get("value"):
          params.append((name, field.get("value") or ""))
      submitted = True
      continue
    if not name or field.name == "button" or field_type in ("button", "reset", "file"):
      continue
    if field_type in ("checkbox", "radio") and field.get("checked") is None:
      continue
    value = ""
    if field.name == "select":
      option = field.find("option", selected=True) or field.find("option")
      if option:
        value = option.get("value") or option.text or ""
    elif field.name == "textarea":
      value = field.text or ""
    else:
      value = field.get("value") or ""
    params.append((name, value))
    has_fields = True
  # A form of buttons alone has no field to test.
  return params if has_fields else []

"""
Fill blank fields with a random int for id-like names or a random string otherwise.
"""
def random_fill_blank_fields(data):
  # The field's value, as the form's own markup gives it.
  def replacement(match):
    item = match.group("result")
    field_name = item[:-1]
    new_value = str(random.randint(1, 9999)) if re.search(r"(?i)id", field_name) else \
      ''.join(random.choice(string.ascii_lowercase + string.digits) for _ in range(6))
    return match.group(1) + item + new_value
  return re.sub(settings.EMPTY_FORM_FIELDS_REGEX, replacement, data)


"""
Store an identified (valid) POST form as an (action URL, POST data) pair.
"""
def store_forms(action_url, data):
  entry = (action_url, data)
  if entry not in crawled_forms:
    crawled_forms.append(entry)


"""
Whether a link is on the same host as the page it was found on.
"""
def same_host(url, href):
  # The host, and the port where it is not the scheme's own - 'h' and 'h:80' are the one site.
  def host(value):
    parsed = _urllib.parse.urlparse(value)
    try:
      port = parsed.port
    except ValueError:
      port = None
    if port == {"http": 80, "https": 443}.get(parsed.scheme.lower()):
      port = None
    return (parsed.hostname or "").lower(), port
  return host(url) == host(href)

"""
Whether '--crawl-exclude' or '--scope' leaves a link out.
"""
def skipped(href):
  if (menu.options.crawl_exclude and re.search(menu.options.crawl_exclude, href or "")) or not checks.in_scope(href):
    if href not in visited_hrefs:
      visited_hrefs.append(href)
      if settings.VERBOSITY_LEVEL != 0:
        debug_msg = "Skipping URL " + href + "."
        settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    return True
  return False

"""
The address a page's relative links and form actions are resolved against: its own, or the one its '<base>' names.
"""
def link_base(url, soup):
  named = [tag.get("href") for tag in soup("base") if tag.get("href")]
  if named:
    try:
      base = _urllib.parse.urljoin(url, named[0])
      if re.search(menu.options.scope, base, re.I) if menu.options.scope else same_host(url, base):
        return base
    except ValueError:
      pass
  return url

"""
Do a request to target URL.
"""
def request(url, http_request_method):
  return requests.crawler_request(url, http_request_method)

"""
Enable crawler.
"""
def enable_crawler():
  message = ""
  if not settings.CRAWLING:
    while True:
      message = "Do you want to enable crawler? [y/N] "
      message = common.read_input(message, default="N", check_batch=True)
      if message in settings.CHOICE_YES:
        menu.options.crawldepth = 1
        break
      if message in settings.CHOICE_NO:
        break
      elif message in settings.CHOICE_QUIT:
        raise SystemExit()
      else:
        common.invalid_option(message)
        pass
    set_crawling_depth()

"""
Check for the existence of site's sitemap
"""
def check_sitemap():
  message = "Do you want to check target"+ ('', 's')[settings.MULTI_TARGETS] + " for "
  message += "the existence of site's sitemap(.xml)? [y/N] "
  common.prompt_yes_no_setting(message, "SITEMAP_CHECK", default="N")

"""
Check if no usable links found.
"""
def no_usable_links(crawled_hrefs):
  if len(crawled_hrefs) == 0 and len(crawled_forms) == 0:
    warn_msg = "No usable links found (with GET parameters)."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    if not settings.MULTI_TARGETS:
      raise SystemExit()

"""
The crawing process.
"""
def do_process(url, http_request_method, response=None):
  identified_hrefs = False
  if settings.CRAWLED_SKIPPED_URLS_NUM == 0 or settings.CRAWLED_URLS_NUM != 0:
    settings.print_data_to_stdout(settings.END_LINE.CR)
  # Grab the crawled hrefs.
  try:
    # The answer the start page already gave is read rather than asked for again.
    if response is None:
      response = request(url, http_request_method)
    content = checks.process_page_content(response, action="decode")
    match = re.search(r"(?si)<html[^>]*>(.+)</html>", content)
    if match:
      content = "<html>" + match.group(1) + "</html>"
    soup = BeautifulSoup(content)
    base = link_base(url, soup)
    # Links and frames first, then whatever else the page names, whether or not it has any of them.
    tags = list(soup(["a", "area", "frame", "iframe"]))
    # The address a '<base>' names is not a link of the page.
    tags += re.finditer(r'(?i)\s(href|src)=["\'](?P<href>[^>"\']+)', re.sub(r"(?i)<base\b[^>]*>", "", content))
    tags += re.finditer(r'(?i)window\.open\(["\'](?P<href>[^)"\']+)["\']', content)
    for tag in tags:
      # Entities read the way the parser reads them on an <a>; per-cent escapes are left as written.
      href = (tag.get("href") or tag.get("src")) if hasattr(tag, "get") else html.unescape(tag.group("href"))
      if href:
        # Kept as it was written: decoded, an escaped '&' or '/' becomes a separator of its own.
        try:
          href = _urllib.parse.urljoin(base, href)
        except ValueError:
          continue
        if same_host(url, href):
          if (common.extract_regex_result(r"\A[^?]+\.(?P<result>\w+)(\?|\Z)", href) or "") not in settings.CRAWL_EXCLUDE_EXTENSIONS:
            if not re.search(r"\?(v=)?\d+\Z", href) and not re.search(r"(?i)\.(js|css)(\?|\Z)", href):
              if not skipped(href):
                identified_hrefs = store_hrefs(href, identified_hrefs, redirection=False)
    # Named in the scripts a page loads, which nothing on the page links to.
    if menu.options.mine_endpoints:
      from src.core.requests import mining
      for href in mining.mine_endpoints(base if same_host(url, base) else url, content, http_request_method):
        if not skipped(href):
          identified_hrefs = store_hrefs(href, identified_hrefs, redirection=False)

    if menu.options.forms:
      for form in soup('form'):
        action_url = _urllib.parse.urljoin(base, form.get("action") or url)
        if not same_host(url, action_url) or skipped(action_url):
          continue
        params = extract_form_params(form)
        if not params:
          continue
        method = (form.get("method") or settings.HTTPMETHOD.GET).upper()
        if method == settings.HTTPMETHOD.POST:
          # Keep blank fields empty; main.py decides whether to fill them with a default or random value.
          data = "&".join(_urllib.parse.quote(str(k), safe="") + "=" + _urllib.parse.quote(str(v), safe="") for k, v in params)
          store_forms(action_url, data)
        else:
          # Keep blank fields empty; main.py fills them based on the per-URL prompt.
          data = "&".join(_urllib.parse.quote(str(k), safe="") + "=" + _urllib.parse.quote(str(v), safe="") for k, v in params)
          href = action_url + ("&" if "?" in action_url else "?") + data
          identified_hrefs = store_hrefs(href, identified_hrefs, redirection=False)
    no_usable_links(crawled_hrefs)
    if identified_hrefs:
      # Already deduped by store_hrefs(); list() keeps order stable.
      if len(new_crawled_hrefs) != 0 and settings.DEFAULT_CRAWLING_DEPTH != 1:
        return list(new_crawled_hrefs)
      return list(crawled_hrefs)
    return list("")

  except Exception:  # for non-HTML files and non-valid links
    pass


"""
The main crawler.
"""
def crawler(url, url_num, crawling_list, http_request_method):
  init_global_vars()
  if crawling_list > 1:
    counter = " (" + str(url_num) + "/" + str(crawling_list) + ")"
  else:
    counter = ""
  response = request(url, http_request_method)
  if type(response) is not bool and response is not None:
    if settings.SITEMAP_CHECK:
      enable_crawler()
    if settings.SITEMAP_CHECK is None:
      check_sitemap()
    if settings.SITEMAP_CHECK:
      output_href = sitemap(url, http_request_method, response)
    # A crawl that was asked for still runs where a sitemap was found as well, the two adding up.
    if not settings.SITEMAP_CHECK or (settings.SITEMAP_CHECK and output_href is None) or int(menu.options.crawldepth or 0) > 0:
      info_msg = "Starting crawler for target URL '" + url + "'" + counter + "."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
      output_href = do_process(url, http_request_method, response)
      if settings.MULTI_TARGETS and settings.DEFAULT_CRAWLING_DEPTH != 1:
        settings.DEFAULT_CRAWLING_DEPTH = 1
      while settings.DEFAULT_CRAWLING_DEPTH <= int(menu.options.crawldepth):
        info_msg = "Searching for usable "
        info_msg += "links with depth " + str(settings.DEFAULT_CRAWLING_DEPTH) + "."
        settings.print_data_to_stdout(settings.print_info_msg(info_msg))
        # One level further each time: the links the level before found, not yet visited.
        if settings.DEFAULT_CRAWLING_DEPTH > 1:
          output_href = [x for x in crawled_hrefs if x not in visited_hrefs]
        try:
          [output_href.remove(x) for x in visited_hrefs if x in output_href]
        except TypeError:
          pass
        link = 0
        if output_href is not None:
          for url in output_href:
            if url not in visited_hrefs and url is not None:
              link += 1
              settings.CRAWLED_URLS_NUM = link
              # As it was found, so the next level does not take it for one not yet visited.
              visited_hrefs.append(url)
              if settings.SINGLE_WHITESPACE in url:
                url = url.replace(settings.SINGLE_WHITESPACE, _urllib.parse.quote_plus(settings.SINGLE_WHITESPACE))
              do_process(url, http_request_method)
              info_msg = str(link)
              info_msg += "/" + str(len(output_href)) + " links visited."
              settings.print_data_to_stdout(settings.END_LINE.CR + settings.print_info_msg(info_msg))
              
        if link != 0:
          settings.print_data_to_stdout(settings.SINGLE_WHITESPACE)
        settings.DEFAULT_CRAWLING_DEPTH += 1

  # What the sitemap named, along with what the crawl found, each once.
  output_href = sitemap_loc + [x for x in crawled_hrefs if x not in sitemap_loc]
  no_usable_links(output_href)
  return output_href

# eof
