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
import json
from src.core.parse import cmdline as menu
from src.utils import settings
from src.core.requests import cookies
from src.core.controller import checks
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.flatten_json.flatten_json import flatten, unflatten_list
from src.thirdparty.odict import OrderedDict

"""
Get the URL part of the defined URL.
"""
def get_url_part(url):
  # Find the URL part (scheme:[//host[:port]][/]path)
  o = _urllib.parse.urlsplit(url)
  url_part = o.scheme + "://" + o.netloc + o.path

  return url_part

"""
Grab the value out of a plain 'key=value' fragment: everything after the first '=', line breaks included.
"""
def get_kv_value(parameter):
  value = re.findall(r'=(.*)', parameter, re.S)
  value = ''.join(value)
  return value

"""
Unwrap a value that's a lone CDATA section, otherwise return it unchanged.
"""
def unwrap_cdata(value):
  cdata_only = re.match(r'\A<!\[CDATA\[(.*)\]\]>\Z', value, re.S)
  return cdata_only.group(1) if cdata_only else value

"""
Insert the INJECT_HERE tag right after 'value' inside 'text'.
"""
def apply_tag_to_value(text, value):
  if settings.CUSTOM_INJECTION_MARKER:
    if settings.ASTERISK_MARKER in value:
      text = text.replace(value, value.replace(settings.ASTERISK_MARKER, settings.INJECT_TAG))
  else:
    if not settings.ASTERISK_MARKER in value and not settings.CUSTOM_INJECTION_MARKER_CHAR in value:
      text = text.replace(value, value + settings.INJECT_TAG)
  return text

"""
Find the pair carrying the INJECT_TAG and register it as the vulnerable parameter.
"""
def extract_vuln_param_from_pairs(text, delimiter, strip_leading_space=False, check_base64_padding=False, point=""):
  pairs = text.split(delimiter)
  if strip_leading_space:
    pairs = [p.lstrip(settings.SINGLE_WHITESPACE) for p in pairs]
  pairs[:] = [p for p in pairs if "=" in p]
  for pair in pairs:
    if settings.INJECT_TAG in pair:
      vuln_parameter, param_value = pair.split("=", 1)
      vuln_parameter = vuln_parameter + point
      if settings.CUSTOM_INJECTION_MARKER:
        register_custom_injection_marker(vuln_parameter, param_value)
      settings.TESTABLE_VALUE = param_value.replace(settings.INJECT_TAG, "")
      if check_base64_padding and settings.BASE64_PADDING in pair and not settings.TESTABLE_VALUE.endswith(settings.BASE64_PADDING):
        settings.TESTABLE_VALUE = settings.TESTABLE_VALUE + settings.BASE64_PADDING
      return vuln_parameter
  return None

"""
Resolve the custom-marker component to prepend/append to a prefix or suffix.
"""
def resolve_marker_component(default_value, marker_char):
  # Asked of the component being resolved rather than of the one that comes before it: a marker at
  # the very start of a value leaves nothing in front of it, and the text behind it is the suffix
  # all the same - read off the part in front, that text was dropped from the suffix entirely.
  # Nothing in front of a marker is nothing in front of the payload, rather than the whole value.
  if settings.CUSTOM_INJECTION_MARKER:
    return marker_char
  if (settings.LOAD_SESSION and not any((settings.COOKIE_INJECTION, settings.USER_AGENT_INJECTION,
                                         settings.REFERER_INJECTION, settings.HOST_INJECTION,
                                         settings.CUSTOM_HEADER_INJECTION))):
    return None
  return default_value

"""
Put the marker inside an empty JSON string value, however the document spaces it.

Read with whatever sits between the colon and the quotes rather than against one spelling of it: a
body that was pretty-printed - which every one taken from a request file is - writes '"k": ""', and
a replacement looking only for '"k":""' passed those leaves over and left them untested, while
saying the value was empty as though it were about to test it. The spacing is put back as it was,
since the body has to reach the target the way it was given.
"""
def tag_empty_json_value(text):
  marker = settings.INJECT_TAG
  text = re.sub(r':(\s*)""', lambda match: ":" + match.group(1) + "\"" + marker + "\"", text)
  return re.sub(r':(\s*)\\"\\"', lambda match: ":" + match.group(1) + "\\\"" + marker + "\\\"", text)

"""
Shield each leaf element behind a placeholder so a line/element split can't fragment it.
"""
def shield_xml_leaves(text):
  shielded = []
  # Set a matched span aside behind a placeholder, so nothing rewrites it.
  def _shield(m):
    shielded.append(m.group(0))
    return "<\x00SHIELD" + str(len(shielded) - 1) + "\x00>"
  shielded_text = re.sub(r"<(\w[\w:.\-]*)((?:\s+[^<>]*)?)>((?:[^<]|<!\[CDATA\[.*?\]\]>)*)</\1>",
                          _shield, text, flags=re.S)
  return shielded_text, shielded

"""
Reverse shield_xml_leaves() on a string or a list of strings.
"""
def restore_xml_shields(text_or_list, shielded):
  # Put the set-aside spans back where their placeholders are.
  def _restore_one(s):
    for index, value in enumerate(shielded):
      s = s.replace("<\x00SHIELD" + str(index) + "\x00>", value)
    return s
  if isinstance(text_or_list, list):
    return [_restore_one(s) for s in text_or_list]
  return _restore_one(text_or_list)

"""
The places a marker sets in the path of a URL, which is where a REST-style address carries its values.

One URL per marker, with that marker as the tag and every other one taken out, each named by its
place among them ('#1' first); and the URL with all of them taken out, which is the one the query is
tested with. A marker already tested in a pass of its own is only taken out.
"""
def path_injection_points(url):
  start = url.find("/", url.find("://") + 3) if "://" in url else url.find("/")
  if start == -1:
    return url, []
  end = min([url.find(_, start) for _ in ("?", "#") if url.find(_, start) != -1] or [len(url)])
  path = url[start:end]
  markers = [settings.INJECT_TAG] + ([settings.ASTERISK_MARKER] if settings.CUSTOM_INJECTION_MARKER else [])
  parts = re.split("|".join(re.escape(_) for _ in markers), path)
  rest = url[end:].replace(settings.ASTERISK_MARKER, "").replace(settings.INJECT_TAG, "").replace(settings.RANDOM_TAG, "")
  points = []
  for index in range(len(parts) - 1):
    tagged = url[:start] + ("".join(parts[:index + 1]) + settings.INJECT_TAG + "".join(parts[index + 1:])).replace(settings.ASTERISK_MARKER, "")
    settings.PATH_INJECTION_POINTS[tagged] = "#" + str(index + 1)
    points.append(tagged + rest)
  return url[:start] + "".join(parts).replace(settings.ASTERISK_MARKER, "") + url[end:], points

"""
The places the markers set in a value that carries more than one, the way a path's are.

One candidate per marker, with that marker as the tag and every other one taken out - the text
around them kept - each named by its place among them ('#1' first). A candidate carries the tags of
one value only, so any with more than one is such a value; one with a single tag is left as it is.
"""
def value_injection_points(found):
  if not settings.CUSTOM_INJECTION_MARKER:
    return found
  points = []
  for candidate in found:
    parts = candidate.split(settings.INJECT_TAG)
    if len(parts) < 3:
      points.append(candidate)
      continue
    tagged = []
    for index in range(len(parts) - 1):
      point = "".join(parts[:index + 1]) + settings.INJECT_TAG + "".join(parts[index + 1:])
      # Two markers side by side are one place.
      if point not in tagged:
        tagged.append(point)
    for index, point in enumerate(tagged):
      if len(tagged) > 1:
        settings.VALUE_INJECTION_POINTS[point] = "#" + str(index + 1)
      points.append(point)
  return points

"""
The places the markers set in a header's value, the way a value's are: the value once per marker, with
that marker alone and spelled as it was given. A value with one place is left as it is.
"""
def header_injection_points(value):
  points = value_injection_points([checks.process_custom_injection_data(value).replace(settings.ASTERISK_MARKER, settings.INJECT_TAG)])
  if len(points) < 2:
    return [value]
  return points if settings.INJECT_TAG in value else [_.replace(settings.INJECT_TAG, settings.CUSTOM_INJECTION_MARKER_CHAR) for _ in points]

"""
The name a header is tested and stored under, with the place its value is one of ('user-agent#2').
"""
def header_point_name(name, value):
  return name + settings.VALUE_INJECTION_POINTS.get(checks.process_custom_injection_data(value).replace(settings.ASTERISK_MARKER, settings.INJECT_TAG), "")

"""
Check if the 'INJECT_HERE' tag, is specified on GET Requests.
"""
def do_GET_check(url, http_request_method):
  multi_params_get_value = get_kv_value

  if settings.CUSTOM_INJECTION_MARKER and settings.SKIP_NON_CUSTOM_PARAMS:
    return False
      
  if settings.USER_DEFINED_POST_DATA:
    if settings.CUSTOM_INJECTION_MARKER_CHAR in settings.USER_DEFINED_POST_DATA and settings.SKIP_NON_CUSTOM_PARAMS:
      return False
    if settings.INJECT_TAG in url:
      settings.IGNORE_USER_DEFINED_POST_DATA = True

  # Replace with INJECT_HERE, honoring the custom marker character.
  url = checks.process_custom_injection_data(url)
  # A marker in the path is a place of its own, tested before the query and whatever that carries.
  marked = url
  if not menu.options.shellshock:
    url, points = path_injection_points(url)
    if points:
      query = url.split("?", 1)[1].split("#", 1)[0] if "?" in url else ""
      return points + ([_ for _ in (do_GET_check(url, http_request_method) or []) if settings.INJECT_TAG in _] if "=" in query else [])
  # Check for REST-ful URLs format.
  if "?" not in url:
    # The only place marked was tested in a pass of its own, so there is nothing left to test here.
    if url != marked and settings.INJECT_TAG not in url:
      return False
    if settings.INJECT_TAG not in url and not menu.options.shellshock:
      if len(settings.TESTABLE_PARAMETERS_LIST) != 0 or \
         len(settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST) != 0 or \
         settings.JWT_KID_COOKIE or \
         settings.JWT_KID_HEADER or \
         settings.INJECTION_LEVEL == settings.HTTP_HEADER_INJECTION_LEVEL or \
         (settings.INJECTION_LEVEL == settings.COOKIE_INJECTION_LEVEL and menu.options.cookie) or \
         settings.USER_DEFINED_POST_DATA and not settings.IGNORE_USER_DEFINED_POST_DATA:
        return False
      else:
        checks.no_parameters_found()
    elif menu.options.shellshock:
      return False
    return [url]

  else:
    urls_list = []
    if menu.options.shellshock:
      urls_list.append(url)
    else:
      # Find the host part
      url_part = get_url_part(url)
      # Find the parameter part - everything past the first '?', since a value of its own can carry
      # one too: a parameter holding a URL takes the rest of the query with it otherwise.
      parameters = url.split("?", 1)[1]
      # A fragment is never sent to the target, so it belongs to no parameter's value - and a
      # payload placed after it would be tested where nothing can read it.
      parameters = parameters.split("#", 1)[0]
      # Split parameters
      try:
        multi_parameters = parameters.split(settings.URL_PARAM_DELIMITER)
        multi_parameters = [x for x in multi_parameters if x]
      except ValueError as err_msg:
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
        raise SystemExit(settings.EXIT_FAILURE)

      if len([s for s in multi_parameters if "=" in s]) == 0:
        checks.no_parameters_found()

      # Check for empty values (in provided parameters).
      if checks.is_empty(multi_parameters, http_request_method):
        return urls_list
      # Grab the value of parameter.
      single = []
      single.append(parameters)
      parameters = ''.join(checks.check_similarities(single))
      value = multi_params_get_value(parameters)
      # Check if single parameter is supplied.
      if len(multi_parameters) == 1:
        # Check if defined the INJECT_TAG
        if settings.INJECT_TAG not in parameters:
          # Ignoring the anti-CSRF parameter(s).
          if checks.ignore_anticsrf_parameter(parameters) or checks.ignore_stateful_parameter(parameters) or checks.ignore_randomized_parameter(parameters):
            return urls_list
          if len(value) == 0:
            # An empty or absent value is still an empty value, so '--skip-empty' applies here too.
            if menu.options.skip_empty:
              return urls_list
            parameters = parameters + settings.INJECT_TAG
          else:
            parameters = apply_tag_to_value(parameters, value)
        # Reconstruct the URL
        url = url_part + "?" + parameters
        url = url.replace(settings.RANDOM_TAG, "").replace(settings.ASTERISK_MARKER,"")
        # A value that carries no tag has nothing to be tested with.
        if settings.INJECT_TAG in url:
          urls_list.append(url)
        return urls_list
      else:
        # Multiple parameters without the INJECT_HERE tag.
        all_params = list(multi_parameters)
        # Check for similarity in provided parameter name and value.
        all_params = checks.check_similarities(all_params)
        # Check if defined the "INJECT_HERE" tag
        if settings.INJECT_TAG not in url:
          for param in range(0,len(all_params)):
            # Grab the value of parameter.
            value = multi_params_get_value(all_params[param])
            # Ignoring the anti-CSRF parameter(s).
            if checks.ignore_anticsrf_parameter(all_params[param]) or checks.ignore_stateful_parameter(all_params[param]) or checks.ignore_randomized_parameter(all_params[param]):
              if param > 0:
                all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
              continue
            # An empty value is backfilled with RANDOM_TAG upstream, so measure it with that stripped.
            if len(value.replace(settings.RANDOM_TAG, "")) == 0:
              if menu.options.skip_empty:
                # Mirror the anti-CSRF skip: drop the previous tag and add no untagged candidate.
                if param > 0:
                  all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
                continue
              all_params[param] = ''.join(all_params[param] + settings.INJECT_TAG)
            else:
              all_params[param] = apply_tag_to_value(''.join(all_params[param]), value)
            if param > 0:
              all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
            parameter = settings.URL_PARAM_DELIMITER.join(all_params)
            # Reconstruct the URL
            url = url_part + "?" + parameter
            url = url.replace(settings.RANDOM_TAG, "").replace(settings.ASTERISK_MARKER,"")
            if settings.INJECT_TAG in url:
              urls_list.append(url)
        else:
          parameter = settings.URL_PARAM_DELIMITER.join(multi_parameters)
          # Reconstruct the URL
          url = url_part + "?" + parameter
          url = url.replace(settings.RANDOM_TAG, "")
          urls_list.append(url)

    return urls_list

"""
Custom injection marker character bookkeeping.
"""
def register_custom_injection_marker(vuln_parameter, value_with_marker):
  try:
    settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST.append(vuln_parameter) if vuln_parameter not in settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST else settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST
    settings.TESTABLE_PARAMETERS_LIST.append(vuln_parameter) if vuln_parameter not in settings.TESTABLE_PARAMETERS_LIST else settings.TESTABLE_PARAMETERS_LIST
    settings.PRE_CUSTOM_INJECTION_MARKER_CHAR = value_with_marker.split(settings.INJECT_TAG)[0]
    settings.POST_CUSTOM_INJECTION_MARKER_CHAR = value_with_marker.split(settings.INJECT_TAG)[1]
  except Exception:
    pass

"""
Define the vulnerable GET parameter.
"""
def vuln_GET_param(url):
  # Define the vulnerable parameter
  vuln_parameter = None
  path = re.split(r"[?#]", url, 1)[0]
  # A place in the path is named by its place among the markers there, and its value is its own segment.
  if settings.INJECT_TAG in path:
    segment = path[path.rfind("/", 0, path.find(settings.INJECT_TAG)) + 1:].split("/", 1)[0]
    vuln_parameter = settings.PATH_INJECTION_POINTS.get(path, "#1")
    if settings.CUSTOM_INJECTION_MARKER:
      register_custom_injection_marker(vuln_parameter, segment)
    settings.TESTABLE_VALUE = segment.replace(settings.INJECT_TAG, "")
  elif "?" not in url:
    vuln_parameter = ""

  # Allow a value with a space, and escape the delimiter (--pdel).
  elif re.search(re.escape(settings.URL_PARAM_DELIMITER) + r"(.*)=.*" + settings.INJECT_TAG, url) or \
       re.search(r"\?(.*)=.*" + settings.INJECT_TAG , url):
    vuln_parameter = extract_vuln_param_from_pairs(url.split("?", 1)[1], settings.URL_PARAM_DELIMITER, check_base64_padding=True, point=settings.VALUE_INJECTION_POINTS.get(url, ""))
  else:
    vuln_parameter = url

  if vuln_parameter is None:
    return url

  if settings.USER_DEFINED_POST_DATA and vuln_parameter:
    settings.IGNORE_USER_DEFINED_POST_DATA = True

  return vuln_parameter

"""
Build one tagged candidate per leaf for a fragment whose value is itself a nested object, each leaf
held to the rules a field of its own is: the marker, and the parameters set aside by name. A
fragment whose value is not a nested object gives None.
"""
def json_nested_leaf_candidates(fragment, full_parameter):
  candidates = []
  key_match = re.match(r'\s*\{?\s*"([^"]+)"\s*:', fragment)
  if not key_match:
    return None
  try:
    full_json = json.loads(full_parameter, object_pairs_hook=OrderedDict)
  except Exception:
    return None
  nested_value = full_json.get(key_match.group(1)) if isinstance(full_json, dict) else None
  if not isinstance(nested_value, dict):
    return None
  for leaf_key, leaf_value in flatten(nested_value).items():
    last_key = leaf_key.split(settings.FLATTEN_JSON_SEPARATOR)[-1]
    dumped = json.dumps(leaf_value)
    text = leaf_value if isinstance(leaf_value, str) else dumped
    pair = last_key + "=" + text
    if checks.ignore_anticsrf_parameter(pair) or checks.ignore_stateful_parameter(pair) or checks.ignore_randomized_parameter(pair):
      continue
    if settings.CUSTOM_INJECTION_MARKER and settings.ASTERISK_MARKER not in text:
      continue
    anchor = "\"" + last_key + "\":" + settings.SINGLE_WHITESPACE + dumped
    if anchor not in full_parameter:
      anchor = "\"" + last_key + "\":" + dumped
      if anchor not in full_parameter:
        continue
    if settings.CUSTOM_INJECTION_MARKER:
      replacement = anchor.replace(settings.ASTERISK_MARKER, settings.INJECT_TAG, 1)
    elif isinstance(leaf_value, str):
      replacement = anchor[:-1] + settings.INJECT_TAG + "\""
    else:
      replacement = anchor[:anchor.rindex(dumped)] + "\"" + dumped + settings.INJECT_TAG + "\""
    candidates.append(full_parameter.replace(anchor, replacement, 1).replace(settings.ASTERISK_MARKER, ""))
  return candidates

"""
How deep inside the document each fragment of a JSON body starts: 1 for a member of the top-level
object, more for one inside a nested object or array. Brackets inside strings are not counted.
"""
def json_fragment_depths(fragments):
  depths, depth, quoted, escaped = [], 0, False, False
  for fragment in fragments:
    depths.append(depth)
    for char in fragment:
      if escaped:
        escaped = False
      elif quoted and char == "\\":
        escaped = True
      elif char == "\"":
        quoted = not quoted
      elif not quoted and char in "{[":
        depth += 1
      elif not quoted and char in "}]":
        depth -= 1
  return depths

"""
Where each value of a JSON document sits in its text, by the path to it: the span of the value as it was written, so a value can be changed in place without the rest of the document being written out again.
A key written twice in an object is recorded at each place, and the last of them is the one a parse keeps.
"""
def json_value_spans(body):
  spans, size, index = {}, len(body), [0]
  def skip():
    while index[0] < size and body[index[0]] in " \t\r\n":
      index[0] += 1
  def literal():
    start = index[0]
    index[0] += 1
    while index[0] < size and body[index[0]] != "\"":
      index[0] += 2 if body[index[0]] == "\\" else 1
    index[0] += 1
    return start, index[0]
  def value(path):
    skip()
    start = index[0]
    if body[start] == "{":
      index[0] += 1
      skip()
      while body[index[0]] != "}":
        key = json.loads(body[slice(*literal())])
        skip()
        index[0] += 1
        value(path + [key])
        skip()
        if body[index[0]] == ",":
          index[0] += 1
          skip()
      index[0] += 1
    elif body[start] == "[":
      index[0] += 1
      skip()
      position = 0
      while body[index[0]] != "]":
        value(path + [position])
        position += 1
        skip()
        if body[index[0]] == ",":
          index[0] += 1
          skip()
      index[0] += 1
    else:
      if body[start] == "\"":
        literal()
      else:
        while index[0] < size and body[index[0]] not in ",]} \t\r\n":
          index[0] += 1
      spans[tuple(path)] = (start, index[0])
  value([])
  return spans

"""
The candidates of a JSON body, one per value, read from the document rather than from its text: every
member of every object and every element of every array, at any depth, an empty value included - so
a comma inside a string is a character of that string and not where a parameter ends. Each is the
whole document with that one value carrying the tag, every other byte of it as the user wrote it.
None where the body is not one JSON document, which is then read as before.
"""
def json_candidates(body):
  # A value quoted only to carry the payload is told apart, and written as it stood while another one is tested.
  unquoted = "\ue000"
  body = checks.quote_marked_json_values(body, unquoted)
  try:
    document = json.loads(body, object_pairs_hook=OrderedDict)
  except ValueError:
    return None
  if not isinstance(document, (dict, list)):
    return None
  try:
    spans = json_value_spans(body)
  except (IndexError, ValueError, RecursionError):
    return None
  marked = settings.CUSTOM_INJECTION_MARKER and settings.ASTERISK_MARKER in body
  leaves = []
  def walk(node, path):
    pairs = node.items() if isinstance(node, dict) else enumerate(node)
    for key, value in pairs:
      if isinstance(value, (dict, list)):
        walk(value, path + [key])
      else:
        leaves.append((path + [key], value))
  walk(document, [])
  candidates = []
  for path, value in leaves:
    text = value.replace(unquoted, "") if isinstance(value, str) else json.dumps(value)
    # Set aside by its own name, the last key above it - an array element by the name of its array.
    names = [_ for _ in path if not isinstance(_, int)]
    pair = (names[-1] if names else "") + "=" + text
    if checks.ignore_anticsrf_parameter(pair) or checks.ignore_stateful_parameter(pair) or checks.ignore_randomized_parameter(pair):
      continue
    if marked:
      if settings.ASTERISK_MARKER not in text:
        continue
      tagged = text.replace(settings.ASTERISK_MARKER, settings.INJECT_TAG)
    elif menu.options.skip_empty and not text:
      continue
    else:
      # A GraphQL document carried as a string is tested at its argument, as one sent on its own is.
      argument = re.search(settings.GRAPHQL_ARGUMENT_REGEX, text) if isinstance(value, str) and checks.is_GraphQL_check(text) else None
      tagged = text[:argument.end(2)] + settings.INJECT_TAG + text[argument.end(2):] if argument else text + settings.INJECT_TAG
    start, end = spans[tuple(path)]
    raw = body[start:end].replace(unquoted, "")
    # The value is written as it stood: a string keeps its own escapes, a number its own spelling.
    if marked:
      replacement = raw.replace(settings.ASTERISK_MARKER, settings.INJECT_TAG)
    elif isinstance(value, str):
      replacement = json.dumps(tagged, ensure_ascii=False) if argument else raw[:-1] + settings.INJECT_TAG + "\""
    else:
      replacement = "\"" + raw + settings.INJECT_TAG + "\""
    written = (body[:start] + replacement + body[end:]).replace(settings.ASTERISK_MARKER, "")
    written = re.sub("\"" + unquoted + "([^\"]*)\"", lambda match: match.group(1), written)
    if written not in candidates:
      if not candidates:
        checks.nested_json_msg(document)
      candidates.append(written)
  return candidates

"""
Check if a JSON string is an empty object.
"""
def is_empty_json_object(s):
  try:
    return json.loads(s) == {}
  except Exception:
    return False

"""
Grab the value of a single POST parameter fragment.
"""
def multi_params_get_value(param, all_params):
  # Check if parameters are empty or meaningless
  if (len(all_params) == 0 or (len(all_params) == 1 and (all_params[0] == "{}" or is_empty_json_object(all_params[0])))):
      checks.no_parameters_found()

  if settings.IS_GRAPHQL:
    return graphql_value(all_params[param])

  if settings.IS_JSON:
    try:
      # Single-parameter case: flatten to get the leaf value.
      if len(all_params) != 1:
        raise ValueError
      flat = flatten(json.loads(all_params[param], object_pairs_hook=OrderedDict))
      value = json.dumps(list(flat.values())[0])
    except Exception:
      # The whitespace after the colon belongs to the document's layout, not to the value, and a
      # value carrying it would no longer be found in the fragment it came from.
      # Read after the key rather than after the first colon where the key holds one of its own ("ns:host").
      if re.match(r'^\s*[\{\[]?\s*"[^"]*\:', all_params[param]):
        value = re.findall(r'^\s*[\{\[]?\s*"(?:[^"\\]|\\.)*"\s*\:\s*(.*)', all_params[param])
      else:
        value = re.findall(r'\:\s*(.*)', all_params[param])
      if not value:
        value = all_params[param]
      value = ''.join(value)
      if value.endswith("\"}"):
        value = (value[:-len("}")])
      if checks.quoted_value(value) and any(_ in "[]{}" for _ in value):
        value = value.replace("\"","")
      else:
        value = re.sub(settings.IGNORE_JSON_CHAR_REGEX, '', value)
  elif settings.IS_XML:
    # Grab the value of parameter (unwrap CDATA).
    value = unwrap_cdata(''.join(re.findall(r'>(.*)</', all_params[param], re.S)))
  else:
    value = get_kv_value(all_params[param])
  return value

"""
Check JSON objects format.
"""
def json_format(parameter):
  return json.loads(parameter, object_pairs_hook=OrderedDict)

"""
Check for int value inside JSON objects.
"""
def json_int_check(parameter, value):
  try:
    parameter = json_format(parameter)
  except Exception:
    if not checks.quoted_value(value + settings.INJECT_TAG) in parameter:
      if any(_ in "[]{}" for _ in value):
        v = re.sub(settings.IGNORE_JSON_CHAR_REGEX, '', value.lstrip())
        parameter = parameter.replace(value + settings.INJECT_TAG, value.replace(v, checks.quoted_value(v + settings.INJECT_TAG)))
      else:
        parameter = parameter.replace(value + settings.INJECT_TAG, checks.quoted_value(value + settings.INJECT_TAG))
    if settings.INJECT_TAG in value and not checks.quoted_value(value) in parameter:
      value = re.sub(settings.IGNORE_JSON_CHAR_REGEX, '', value.lstrip())
      parameter = parameter.replace(value, checks.quoted_value(value))
    try:
      parameter = json_format(parameter)
    except Exception:
      # Fall back to the raw value if JSON formatting fails.
      return parameter

  # An array is sent as the array it is, each of its objects settled on its own - cut down to one element, an endpoint that wants the array refuses every request.
  elements = list(parameter) if isinstance(parameter, list) else [parameter]
  for index, element in enumerate(elements):
    if isinstance(element, OrderedDict) and not any(settings.INJECT_TAG in keys for keys in element):
      elements[index] = unflatten_list(element)

  parameter = checks.format_json(elements if isinstance(parameter, list) else elements[0])
  return parameter

"""
Whether the body is to be processed as the format found: asked once per target, a "no" kept like a "yes".
"""
def format_accepted(data_type, http_request_method):
  if data_type in settings.DECLINED_BODY_FORMATS:
    return False
  accepted = checks.process_data(data_type, http_request_method)
  if not accepted:
    settings.DECLINED_BODY_FORMATS.append(data_type)
  return accepted

"""
Detect the POST body's data format (JSON/XML/plain) and set the relevant settings.
"""
def configure_post_data_format(parameter, http_request_method):
  # The layout has to be read before anything rewrites it, and only from a body that is still
  # the one the user supplied - later calls arrive with the injection tag already in place.
  supplied = parameter if settings.INJECT_TAG not in parameter else None
  parameter = checks.process_custom_injection_data(parameter)
  # Single quotes and spacing are rewritten to make JSON-shaped data parseable, so that rewrite is
  # only kept when the result is in fact JSON - a form body must reach the target as it was given.
  # A body that already is JSON is left exactly as written: the rewrite would reach inside its strings.
  json_shaped = parameter.replace("'","\"").replace(", ",",").replace(",\"", ", \"")
  candidate = parameter
  if not checks.is_JSON_check(parameter) and (checks.is_JSON_check(json_shaped) or checks.is_JSON_check(checks.check_quotes_json_data(json_shaped))):
    candidate = json_shaped
  # Check if JSON Object.
  if checks.is_JSON_check(candidate) or checks.is_JSON_check(checks.check_quotes_json_data(candidate)):
    if checks.is_JSON_check(checks.check_quotes_json_data(candidate)):
      candidate = checks.check_quotes_json_data(candidate)
    if not settings.IS_JSON:
      data_type = "JSON"
      settings.IS_JSON = format_accepted(data_type, http_request_method)
      # A body turned down stays plain data, cut where plain data is cut.
      if settings.IS_JSON:
        settings.POST_DATA_PARAM_DELIMITER = ","
        checks.warn_on_duplicate_json_keys(candidate)
    # Only a body taken as JSON is rewritten into it; one turned down is sent as written.
    if settings.IS_JSON:
      parameter = candidate
    if supplied is not None:
      settings.JSON_FORMATTING = checks.json_formatting(supplied)
  # Check if multipart/form-data.
  elif re.search(settings.MULTIPART_RECOGNITION_REGEX, parameter) and multipart_fields(parameter):
    if not settings.IS_MULTIPART:
      data_type = "Multipart"
      settings.IS_MULTIPART = format_accepted(data_type, http_request_method)
      # A body turned down stays plain data, cut where plain data is cut.
      if settings.IS_MULTIPART:
        settings.POST_DATA_PARAM_DELIMITER = ""

  # Check if GraphQL document.
  elif checks.is_GraphQL_check(parameter):
    if not settings.IS_GRAPHQL:
      data_type = "GraphQL"
      settings.IS_GRAPHQL = format_accepted(data_type, http_request_method)
      # A body turned down stays plain data, cut where plain data is cut.
      if settings.IS_GRAPHQL:
        settings.POST_DATA_PARAM_DELIMITER = ""

  # Check if XML Object.
  elif checks.is_XML_check(parameter):
    if not settings.IS_XML:
      data_type = "XML/SOAP"
      settings.IS_XML = format_accepted(data_type, http_request_method)
      # A body turned down stays plain data, cut where plain data is cut.
      if settings.IS_XML:
        settings.POST_DATA_PARAM_DELIMITER = settings.END_LINE.LF

  elif settings.TESTABLE_PARAMETERS_LIST and not any(ext in parameter for ext in settings.TESTABLE_PARAMETERS_LIST) and not settings.INJECT_TAG in parameter:
    if settings.SKIP_NON_CUSTOM_PARAMS:
      settings.IGNORE_USER_DEFINED_POST_DATA = True

  if settings.IGNORE_USER_DEFINED_POST_DATA and settings.SKIP_NON_CUSTOM_PARAMS:
    return None
  return parameter

"""
The document cut after each argument it carries, so that the pieces joined again are the document.

Everything between two arguments travels with the one before it, and whatever follows the last one
travels with it - so every piece holds exactly one argument, which is what the rest of the run tests.
"""
def graphql_fragments(document):
  matches = list(re.finditer(settings.GRAPHQL_ARGUMENT_REGEX, document))
  if not matches:
    return [document]
  fragments = []
  start = 0
  for position, match in enumerate(matches):
    end = len(document) if position == len(matches) - 1 else match.end()
    fragments.append(document[start:end])
    start = end
  return fragments

"""
The string an argument is given, taken from the piece of the document that carries it.
"""
def graphql_value(fragment):
  match = re.search(settings.GRAPHQL_ARGUMENT_REGEX, fragment)
  return match.group(2) if match else ""

"""
A JSON, XML or GraphQL piece of the body written as 'name=value', the way a form pair reads, so that
a parameter set aside by its name is set aside by its own name - not by everything the piece holds,
its value included. Any other piece, and one no name can be read from, is returned as it is.
"""
def named_fragment(fragment):
  if settings.IS_GRAPHQL:
    match = re.search(settings.GRAPHQL_ARGUMENT_REGEX, fragment)
    if match:
      return match.group(1) + "=" + match.group(2)
  elif settings.IS_JSON:
    # A document carried inside the envelope is tested at its argument, so it is named by it.
    match = re.search(settings.GRAPHQL_ARGUMENT_ESCAPED_REGEX, fragment)
    if match:
      return match.group(1) + "=" + match.group(2)
    keys = list(re.finditer(r'"((?:[^"\\]|\\.)*)"\s*:', fragment))
    if keys:
      value = fragment[keys[-1].end():].strip().rstrip("}]").strip()
      if len(value) > 1 and value.startswith("\"") and value.endswith("\""):
        value = value[1:-1]
      return keys[-1].group(1) + "=" + value.replace(settings.RANDOM_TAG, "")
  elif settings.IS_XML:
    element = re.search(r'<([^\s>/]+)[^>]*>(.*)</\1>', fragment, re.S)
    if element:
      return element.group(1) + "=" + unwrap_cdata(element.group(2))
  return fragment

"""
The argument a document carried inside a JSON envelope gives, as the body itself spells it.

A payload put at the end of the envelope's 'query' lands past the document's last brace and only
breaks it, so what is tested is the argument inside rather than the document around it.
"""
def graphql_in_json_value(body):
  match = re.search(settings.GRAPHQL_ARGUMENT_ESCAPED_REGEX, body or "")
  return match.group(2) if match else None

"""
Split a POST body into its individual parameter fragments.
"""
def split_post_parameters(parameter):
  if settings.IS_GRAPHQL:
    multi_parameters = graphql_fragments(parameter)
  elif settings.IS_XML:
    # Expand self-closing tags; keep menu.options.data in sync.
    expanded_parameter = re.sub(settings.XML_SELF_CLOSING_REGEX, r"<\1\2></\1>", parameter)
    if expanded_parameter != parameter:
      parameter = expanded_parameter
      menu.options.data = expanded_parameter
    # The split below replaces the whitespace between tags, so keep it to rebuild the body later.
    # It is read from the body as supplied, since by now the parameter may already carry delimiters.
    settings.XML_TAG_SEPARATORS = re.findall(r">(\s*)<", settings.USER_DEFINED_POST_DATA or parameter)
    # Shield leaf elements before the ">"/"<" split below.
    parameter, _shielded = shield_xml_leaves(parameter)
    # Handed over as a function rather than as a string: a replacement string reads a backslash in
    # the delimiter as an escape of its own, and a value such as "\1" is answered with an error
    # about a group that was never asked for.
    parameter = re.sub(r">\s*<", lambda match: ">" + settings.POST_DATA_PARAM_DELIMITER + "<", parameter)
    kept = []
    parameters = re.findall(r'(.*)', parameter)
    parameters = [param for param in parameters if param]
    for value in range(0,len(parameters)):
      kept.append(parameters[value])
    multi_parameters = kept
    # Restore per entry (elements may contain newlines).
    if _shielded:
      multi_parameters = restore_xml_shields(multi_parameters, _shielded)
      parameter = settings.POST_DATA_PARAM_DELIMITER.join(multi_parameters)
  else:
    try:
      multi_parameters = parameter.split(settings.POST_DATA_PARAM_DELIMITER)
    except ValueError as err_msg:
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
      raise SystemExit(settings.EXIT_FAILURE)

  if len([s for s in multi_parameters if "=" in s]) == 0 and \
     not any((settings.IS_JSON, settings.IS_XML, settings.IS_GRAPHQL)):
    # A body with nothing to test in it is plain data sent along, and the run goes on with the places that have something.
    if other_places_to_test():
      return [], parameter
    checks.no_parameters_found()

  return multi_parameters, parameter

"""
Whether the request has a place to test besides its body: a URL parameter, or one named or marked elsewhere.
"""
def other_places_to_test():
  url = menu.options.url or ""
  query = url.split("?", 1)[1].split("#", 1)[0] if "?" in url else ""
  return "=" in query or \
         len(settings.TESTABLE_PARAMETERS_LIST) != 0 or \
         len(settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST) != 0 or \
         bool(settings.JWT_KID_COOKIE) or \
         bool(settings.JWT_KID_HEADER) or \
         settings.INJECTION_LEVEL == settings.HTTP_HEADER_INJECTION_LEVEL or \
         (settings.INJECTION_LEVEL == settings.COOKIE_INJECTION_LEVEL and bool(menu.options.cookie))

"""
The text fields of a multipart body, as (name, where its value starts, where it ends).

A part is a field when it names one and is neither a file ('filename=') nor a multipart body of its
own ('boundary='): those carry an upload rather than a value typed into a form. The value runs from
the blank line under the part's headers to the line ending in front of the next boundary, so a value
that spans several lines is read whole, and the body's own line endings are kept as they are.
"""
def multipart_fields(body):
  boundary = checks.multipart_boundary(body)
  if not boundary:
    return []
  pattern = r'(?i)Content-Disposition:[ \t]*form-data[^\r\n]*?;[ \t]*name="([^"]*)"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n(.*?)(?=\r?\n--' + re.escape(boundary) + r')'
  fields = []
  for match in re.finditer(pattern, body, re.S):
    if re.search(r'(?i)\bfilename\*?=|\bboundary=', body[match.start():match.start(2)]):
      continue
    fields.append((match.group(1), match.start(2), match.end(2)))
  return fields

"""
One candidate for each field of a multipart body: the whole body with the tag where that field's
value ends, the parts, their headers and the boundaries left as they are. Where the user marked
fields, only those are candidates; a field is skipped for the same reasons a form field is.
"""
def multipart_candidates(body):
  fields = multipart_fields(body)
  marked = settings.CUSTOM_INJECTION_MARKER and settings.ASTERISK_MARKER in body
  candidates = []
  for name, start, end in fields:
    value = body[start:end]
    if marked:
      if settings.ASTERISK_MARKER not in value:
        continue
      candidate = body[:start] + value.replace(settings.ASTERISK_MARKER, settings.INJECT_TAG) + body[end:]
    else:
      pair = name + "=" + value
      if (menu.options.skip_empty and not value) or checks.ignore_anticsrf_parameter(pair) or \
         checks.ignore_stateful_parameter(pair) or checks.ignore_randomized_parameter(pair):
        continue
      candidate = body[:start] + value + settings.INJECT_TAG + body[end:]
    candidates.append(candidate.replace(settings.ASTERISK_MARKER, ""))
  return candidates

"""
Handle a POST body that split into exactly one parameter fragment.
"""
def handle_single_post_parameter(parameter, multi_parameters, http_request_method):
  if settings.INJECT_TAG not in multi_parameters[0]:
    # Grab the value of parameter.
    if settings.IS_GRAPHQL:
      value = graphql_value(multi_parameters[0])
    elif settings.IS_JSON:
      value = multi_params_get_value(0, checks.check_similarities([multi_parameters[0]]))
      inline = graphql_in_json_value(parameter)
      if inline:
        value = inline
    elif settings.IS_XML:
      # Grab the value of parameter (unwrap CDATA).
      value = unwrap_cdata(''.join(re.findall(r'>(.*)</', parameter, re.S)))
    else:
      value = get_kv_value(parameter)

    if checks.is_empty(multi_parameters, http_request_method):
      return parameter
    else:
      # Ignoring the anti-CSRF parameter(s).
      pair = named_fragment(parameter)
      if checks.ignore_anticsrf_parameter(pair) or checks.ignore_stateful_parameter(pair) or checks.ignore_randomized_parameter(pair):
        return parameter
      # Replace the value of parameter with INJECT_HERE tag
      if len(value) == 0:
        if settings.IS_JSON:
          parameter = tag_empty_json_value(parameter)
        else:
          parameter = parameter + settings.INJECT_TAG
      else:
        if settings.CUSTOM_INJECTION_MARKER:
          if settings.ASTERISK_MARKER in value:
            parameter = parameter.replace(value, value.replace(settings.ASTERISK_MARKER, settings.INJECT_TAG))
        else:
          if not settings.ASTERISK_MARKER in value and not settings.CUSTOM_INJECTION_MARKER_CHAR in value:
            anchor = ":" + settings.SINGLE_WHITESPACE + value
            if settings.IS_JSON and anchor not in parameter:
              anchor = ":" + value
            if settings.IS_JSON and anchor in parameter:
              # A tag appended after the closing quote leaves the value untouched and the body
              # invalid, so a quoted value takes the tag inside its own quotes.
              if len(value) > 1 and value.startswith("\"") and value.endswith("\""):
                parameter = parameter.replace(anchor, anchor[:-1] + settings.INJECT_TAG + "\"", 1)
              else:
                parameter = parameter.replace(anchor, anchor + settings.INJECT_TAG, 1)
            else:
              parameter = parameter.replace(value, value + settings.INJECT_TAG)

      if settings.IS_JSON:
        parameter = json_int_check(parameter, value)
      parameter = parameter.replace(settings.RANDOM_TAG, "").replace(settings.ASTERISK_MARKER,"")
      return parameter
  else:
    for param in range(0, len(multi_parameters)):
      # Grab the value of parameter.
      value = multi_params_get_value(param, multi_parameters)
      parameter = settings.POST_DATA_PARAM_DELIMITER.join(multi_parameters)
      parameter = parameter.replace(settings.RANDOM_TAG, "")
      if settings.IS_JSON and settings.INJECT_TAG in value:
        parameter = json_int_check(parameter, value)
        break
    return parameter

"""
Handle a POST body that split into more than one parameter fragment.
"""
def handle_multiple_post_parameters(parameter, multi_parameters, http_request_method):
  parameters_list = []
  # Multiple parameters without the INJECT_HERE tag.
  if settings.IS_XML:
    all_params = multi_parameters
  else:
    # Check for similarity in provided parameter name and value.
    all_params = list(multi_parameters)
  all_params = checks.check_similarities(all_params)
  original_json_text = settings.POST_DATA_PARAM_DELIMITER.join(all_params) if settings.IS_JSON else None
  # Check if not defined the "INJECT_HERE" tag in parameter
  if settings.INJECT_TAG not in parameter:
    if checks.is_empty(multi_parameters, http_request_method):
      return parameter
    depths = json_fragment_depths(all_params) if original_json_text else []
    expanded = False
    for param in range(0, len(all_params)):
      original_fragment = all_params[param]
      # A nested object is expanded leaf by leaf at the fragment that opens it, and the fragments inside it are covered by that.
      if depths:
        if depths[param] <= 1:
          nested = json_nested_leaf_candidates(original_fragment, original_json_text)
          expanded = nested is not None
          if expanded:
            parameters_list.extend(_ for _ in nested if _ not in parameters_list)
        if expanded:
          if param > 0:
            all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
          parameter = parameters_list
          continue
      # Grab the value of parameter.
      value = multi_params_get_value(param, all_params)
      # Ignoring the anti-CSRF parameter(s).
      pair = named_fragment(all_params[param])
      if checks.ignore_anticsrf_parameter(pair) or checks.ignore_stateful_parameter(pair) or checks.ignore_randomized_parameter(pair):
        if param > 0:
          all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
        continue
      # An empty value is backfilled with RANDOM_TAG upstream, so measure it with that stripped.
      if len(str(value).replace(settings.RANDOM_TAG, "")) == 0:
        if menu.options.skip_empty:
          # Mirror the anti-CSRF skip above: drop the previous tag and add no candidate of its own.
          if param > 0:
            all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
          continue
        if settings.IS_JSON:
          all_params[param] = tag_empty_json_value(''.join(all_params[param]))
        elif settings.IS_XML:
          # Measured with the backfill stripped, and tagged with it stripped too, or there is no '></' left to tag.
          all_params[param] = ''.join(all_params[param]).replace(settings.RANDOM_TAG, "").replace("></", ">" + settings.INJECT_TAG + "</")
        else:
          all_params[param] = ''.join(all_params[param] + settings.INJECT_TAG)
      else:
        all_params[param] = apply_tag_to_value(''.join(all_params[param]), value)
        if settings.IS_JSON and len(all_params[param].split("\":")) == 2:
          check_parameter = all_params[param].split("\":")[0]
          if settings.INJECT_TAG in check_parameter:
            all_params[param] = all_params[param].replace(check_parameter, check_parameter.replace(settings.INJECT_TAG, ""))

      if param > 0:
        all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
      parameter = settings.POST_DATA_PARAM_DELIMITER.join(all_params)
      parameter = parameter.replace(settings.RANDOM_TAG, "").replace(settings.ASTERISK_MARKER,"")
      if settings.IS_JSON:
        if (len(all_params)) == 1 and settings.INJECT_TAG not in all_params[param]:
          parameter = parameter.replace(value, value + settings.INJECT_TAG)
        parameter = json_int_check(parameter, value)
      # Skip candidates where no tag actually got placed (e.g. an XML
      # wrapper line, or a JSON fragment whose value is itself nested).
      if type(parameter) != list and settings.INJECT_TAG in parameter:
        parameters_list.append(parameter)
      parameter = parameters_list
  else:
    for param in range(0, len(multi_parameters)):
      # Grab the value of parameter.
      value = multi_params_get_value(param, multi_parameters)
      parameter = settings.POST_DATA_PARAM_DELIMITER.join(multi_parameters)
      parameter = parameter.replace(settings.RANDOM_TAG, "")
      if settings.IS_JSON and settings.INJECT_TAG in multi_parameters[param]:
        parameter = json_int_check(parameter, value)
        break
  return parameter

"""
The attribute values of an XML body, each a candidate of its own; a namespace declaration is not a value.
"""
def xml_attribute_candidates(body):
  candidates = []
  for element in re.finditer(r"<([^\s/>!?]+)([^>]*)>", body):
    for attribute in re.finditer(r"\s([\w:.\-]+)\s*=\s*(\"[^\"]*\"|'[^']*')", element.group(2)):
      name, value = attribute.group(1), attribute.group(2)[1:-1]
      if name.lower() == "xmlns" or name.lower().startswith("xmlns:"):
        continue
      pair = name + "=" + value
      # Named with '-p' as 'element@attribute' it is asked for as surely as by its bare name.
      named = checks.explicitly_testable(element.group(1) + "@" + pair)
      if (menu.options.skip_empty and not value) or \
         (not named and (checks.ignore_anticsrf_parameter(pair) or checks.ignore_stateful_parameter(pair))) or \
         checks.ignore_randomized_parameter(pair):
        continue
      end = element.start(2) + attribute.end(2) - 1
      candidates.append(body[:end] + settings.INJECT_TAG + body[end:])
  return candidates

"""
Check if the 'INJECT_HERE' tag, is specified on POST Requests.
"""
def do_POST_check(parameter, http_request_method):
  parameter = configure_post_data_format(parameter, http_request_method)
  if parameter is None:
    return ""

  # A JSON document is read for its values rather than cut at its commas; a candidate already
  # carrying the tag is the one under test. A body that does not parse is read as before.
  if settings.IS_JSON:
    if settings.INJECT_TAG in parameter and checks.is_JSON_check(parameter):
      return parameter
    if settings.INJECT_TAG not in parameter:
      candidates = json_candidates(parameter)
      if candidates is not None:
        if not candidates:
          checks.no_parameters_found()
        return candidates

  # A multipart body is not a list of pairs: its fields are found in the parts, and a candidate
  # already carrying the tag is the one under test.
  if settings.IS_MULTIPART:
    if settings.INJECT_TAG in parameter:
      return parameter
    candidates = multipart_candidates(parameter)
    if not candidates:
      checks.no_parameters_found()
    return candidates

  multi_parameters, parameter = split_post_parameters(parameter)
  if not multi_parameters:
    return []
  # The body the element candidates are built on, read before any of them is tagged.
  untagged = settings.POST_DATA_PARAM_DELIMITER.join(multi_parameters).replace(settings.RANDOM_TAG, "")

  single = []
  single.append(parameter)
  parameter = ''.join(checks.check_similarities(single))
  # Check if single parameter is supplied.
  if len(multi_parameters) == 1:
    found = handle_single_post_parameter(parameter, multi_parameters, http_request_method)
  else:
    found = handle_multiple_post_parameters(parameter, multi_parameters, http_request_method)
  # An attribute value is tested after the elements, named 'element@attribute'.
  if settings.IS_XML and not settings.CUSTOM_INJECTION_MARKER and settings.INJECT_TAG not in untagged:
    attributes = xml_attribute_candidates(untagged)
    if attributes:
      found = ([found] if isinstance(found, str) else list(found)) + attributes
  return found

"""
Define the vulnerable POST parameter.
"""
def vuln_POST_param(parameter, url):
  if isinstance(parameter, list):
    parameter = " ".join(parameter)
  vuln_parameter = None
  point = settings.VALUE_INJECTION_POINTS.get(parameter, "")

  # JSON data format.
  if settings.IS_JSON:
    try:
      document = json.loads(parameter, object_pairs_hook=OrderedDict)
    except Exception:
      # Return unchanged if the value is not valid JSON.
      return parameter
    # A top-level array is named by its index first, as an array anywhere else is.
    elements = list(enumerate(document)) if isinstance(document, list) else [(None, document)]
    vuln_key = index = None
    for index, element in elements:
      flat = flatten(element) if isinstance(element, (dict, list)) else {"": element}
      for key in flat:
        if settings.INJECT_TAG in str(flat[key]):
          vuln_key = key
          break
      if vuln_key is not None:
        break
    if vuln_key is None:
      return parameter
    # Convert key to dot notation.
    key_parts = [_ for _ in vuln_key.split(settings.FLATTEN_JSON_SEPARATOR) if _ != ""]
    vuln_parameter = "" if index is not None else key_parts.pop(0)
    if index is not None:
      vuln_parameter = "[" + str(index) + "]"
    for key_part in key_parts:
      vuln_parameter += "[" + key_part + "]" if key_part.isdigit() else "." + key_part
    vuln_parameter = vuln_parameter + point
    value = str(flat[vuln_key])
    # In a GraphQL document the tag sits in an argument's string, and the value is that string's own -
    # the text after its opening quote - not the document up to it, which in front of the payload is a
    # second copy of the document's head.
    if checks.is_GraphQL_check(value):
      value = value.split(settings.INJECT_TAG)[0].rsplit('"', 1)[-1] + settings.INJECT_TAG + value.split(settings.INJECT_TAG)[1].split('"', 1)[0]
    settings.TESTABLE_VALUE = value.split(settings.INJECT_TAG)[0]
    # The text on both sides of a marker is kept, as it is for a form's value.
    if settings.CUSTOM_INJECTION_MARKER:
      register_custom_injection_marker(vuln_parameter, value)
      settings.TESTABLE_VALUE = value.replace(settings.INJECT_TAG, "")

  # Multipart data format: the field whose value carries the tag.
  elif settings.IS_MULTIPART:
    for name, start, end in multipart_fields(parameter):
      value = parameter[start:end]
      if settings.INJECT_TAG in value:
        vuln_parameter = name + point
        settings.TESTABLE_VALUE = value.split(settings.INJECT_TAG)[0]
        # The text on both sides of a marker is kept once, as it is for a form's value.
        if settings.CUSTOM_INJECTION_MARKER:
          register_custom_injection_marker(vuln_parameter, value)
          settings.TESTABLE_VALUE = value.replace(settings.INJECT_TAG, "")
        break

  # GraphQL data format.
  elif settings.IS_GRAPHQL:
    for name, value in re.findall(settings.GRAPHQL_ARGUMENT_REGEX, parameter):
      if settings.INJECT_TAG in value:
        vuln_parameter = name + point
        settings.TESTABLE_VALUE = value.split(settings.INJECT_TAG)[0]
        # The text on both sides of a marker is kept, as it is for a form's value.
        if settings.CUSTOM_INJECTION_MARKER:
          register_custom_injection_marker(vuln_parameter, value)
          settings.TESTABLE_VALUE = value.replace(settings.INJECT_TAG, "")
        break
    if vuln_parameter is None:
      return parameter

  # XML data format.
  elif settings.IS_XML:
    # A tag inside a start tag is an attribute's value, named by its element and attribute.
    attribute = re.search(r"<([^\s/>!?]+)[^<>]*\s([\w:.\-]+)\s*=\s*[\"']([^\"'<>]*)\Z", parameter.split(settings.INJECT_TAG)[0])
    if attribute and settings.INJECT_TAG in parameter:
      vuln_parameter = attribute.group(1) + "@" + attribute.group(2)
      settings.TESTABLE_VALUE = attribute.group(3)
      return vuln_parameter
    # Shield leaf elements before splitting into lines below.
    shielded_parameter, _shielded = shield_xml_leaves(parameter)
    # Split on element boundaries, but not inside "...]]></tag>".
    parameters = list(re.sub(r"(?<!\])></", ">" + settings.END_LINE.LF + "</", shielded_parameter).split(settings.END_LINE.LF))
    parameters = restore_xml_shields(parameters, _shielded)
    for item in parameters:
      if settings.INJECT_TAG in item:
        if not settings.CUSTOM_INJECTION_MARKER and settings.CUSTOM_INJECTION_MARKER_CHAR in item:
          item = item.replace(settings.CUSTOM_INJECTION_MARKER_CHAR,"")
        # Match tag name (tolerating attributes) against its closing tag.
        element = re.search(r'<([^\s>/]+)[^>]*>(.*)</([^\s>]+)>', item, re.S)
        if element and (element.groups()[0]) == (element.groups()[2]):
          vuln_parameter = ''.join(element.groups()[0]) + point
          result = unwrap_cdata(element.groups()[1])
          settings.TESTABLE_VALUE = result.split(settings.INJECT_TAG)[0]
          # The text on both sides of a marker is kept once, as it is for a form's value.
          if settings.CUSTOM_INJECTION_MARKER:
            register_custom_injection_marker(vuln_parameter, result)
            settings.TESTABLE_VALUE = result.replace(settings.INJECT_TAG, "")

  # Regular POST data format.
  else:
    # Allow a value with a space, and escape the delimiter (--pdel).
    if re.search(re.escape(settings.POST_DATA_PARAM_DELIMITER) + r"(.*)=.*" + settings.INJECT_TAG, parameter) or \
       re.search(r"(.*)=.*" + settings.INJECT_TAG , parameter, re.S):
      # The body is sent as written, so a name written after a delimiter's space is read without it.
      vuln_parameter = extract_vuln_param_from_pairs(parameter, settings.POST_DATA_PARAM_DELIMITER, strip_leading_space=True, check_base64_padding=True, point=point)

  if vuln_parameter is None:
    return parameter

  return vuln_parameter

"""
Define the injection prefixes.
"""
def prefixes(payload, prefix):
  parameter = ""
  if settings.COOKIE_INJECTION:
    if not settings.LOAD_SESSION:
      parameter = menu.options.cookie
    specify_cookie_parameter(parameter)
  # One place is being tested at a time, and each of these settles the same values for the prefix
  # below - so a second branch running would settle them again over the first one's answer.
  elif settings.CUSTOM_HEADER_INJECTION:
    if not settings.LOAD_SESSION:
      parameter = settings.CUSTOM_HEADER_VALUE
    specify_custom_header_parameter(parameter)
  elif settings.USER_AGENT_INJECTION:
    if not settings.LOAD_SESSION:
      parameter = menu.options.agent
    specify_user_agent_parameter(parameter)
  elif settings.REFERER_INJECTION:
    if not settings.LOAD_SESSION:
      parameter = menu.options.referer
    specify_referer_parameter(parameter)
  elif settings.HOST_INJECTION:
    if not settings.LOAD_SESSION:
      parameter = menu.options.host
    specify_host_parameter(parameter)

  # Skipped where the user named a prefix of their own - that is the one place meant to override
  # what the parameter's own required value would otherwise glue on, not stack in front of it, and
  # a filter anchored on the shape of the value as a whole has no other way to be satisfied.
  pre_custom = resolve_marker_component(settings.TESTABLE_VALUE, settings.PRE_CUSTOM_INJECTION_MARKER_CHAR)
  # The value the parameter arrived with is glued on here, in front of the boundary's own prefix, so
  # that the payload reaches the sink behind it. Standing in its place instead is simply that glue
  # left off: the carrier itself already drops the value it is replacing, which is what makes the
  # payload the whole of what the parameter now carries.
  if settings.REPLACE_VALUE:
    pre_custom = ""
  if pre_custom is not None and pre_custom not in prefix and not menu.options.prefix:
    # A number followed at once by a '.' is read as a decimal point rather than as a concatenation.
    if settings.EVAL_BASED_STATE and pre_custom[-1:].isdigit() and (prefix + payload).startswith("."):
      prefix = settings.SINGLE_WHITESPACE + prefix
    prefix = pre_custom + prefix
  """
  Named with '--prefix', which stands in place of the boundary's own rather than beside it.

  Appended instead, the prefix the user asked for arrives behind whatever each boundary already
  carried - ';' and '&' and a quote in turn - so the sweep sends combinations nobody asked for and
  never once sends the one that was. Naming it settles the question the sweep exists to ask, the
  same way naming a technique settles which techniques run.
  """
  if menu.options.prefix is not None and not settings.LOAD_SESSION:
    prefix = menu.options.prefix

  payload = prefix + payload
  # Fixation for specific payload.
  if ")%3B" + ")}" in payload:
    payload = payload.replace(")%3B" + ")}", ")" + ")}")

  return payload, prefix

"""
Define the injection suffixes.
"""
def suffixes(payload, suffix):

  if settings.COOKIE_INJECTION and suffix == settings.COOKIE_PARAM_DELIMITER:
    suffix = ""

  post_custom = resolve_marker_component("", settings.POST_CUSTOM_INJECTION_MARKER_CHAR)
  if post_custom:
    if post_custom not in suffix:
      suffix = suffix + post_custom
  # Named with '--suffix', standing in place of the boundary's own, the way a prefix does above.
  if menu.options.suffix is not None and not settings.LOAD_SESSION:
    suffix = menu.options.suffix

  payload = payload + suffix

  return payload, suffix

"""
The cookie based injection.
"""
def do_cookie_check(cookie):
  multi_params_get_value = get_kv_value

  # Replace with INJECT_HERE, honoring the custom marker character.
  cookie = checks.process_custom_injection_data(cookie)
  try:
    # Strip only the leading space left by the "; " convention.
    multi_parameters = [param.lstrip(settings.SINGLE_WHITESPACE) for param in cookie.split(settings.COOKIE_PARAM_DELIMITER)]
  except ValueError as err_msg:
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  if len([s for s in multi_parameters if "=" in s]) == 0 and not menu.options.shellshock:
    checks.no_parameters_found()

  single = []
  single.append(cookie)
  cookie = ''.join(checks.check_similarities(single))
  # Grab the value of parameter.
  value = multi_params_get_value(cookie)
  # Replace the value of parameter with INJECT tag
  # Check if single paramerter is supplied.
  if len(multi_parameters) == 1:
    # Ignoring the anti-CSRF parameter(s).
    if checks.ignore_anticsrf_parameter(cookie) or checks.ignore_stateful_parameter(cookie) or checks.ignore_randomized_parameter(cookie):
      return cookie
    # Ignoring the Google analytics cookie parameter.
    if cookies.ignore_google_analytics_cookie(cookie):
      return cookie
    # Check for empty values (in provided parameters).
    if checks.is_empty(multi_parameters, http_request_method=settings.COOKIE):
      return cookie
    # Check if defined the INJECT_TAG
    if settings.INJECT_TAG not in cookie:
      if len(value) == 0:
        cookie = cookie + settings.INJECT_TAG
      else:
        cookie = apply_tag_to_value(cookie, value)

    cookie = cookie.replace(settings.RANDOM_TAG, "").replace(settings.ASTERISK_MARKER,"")
    return cookie

  # Check if multiple parameters are supplied.
  else:
    cookies_list = []
    all_params = list(multi_parameters)
    all_params = checks.check_similarities(all_params)
    # Check if not defined the "INJECT_HERE" tag in parameter
    if settings.INJECT_TAG not in cookie:
      # Check for empty values (in provided parameters).
      if checks.is_empty(multi_parameters, http_request_method=settings.COOKIE):
        return cookie
      for param in range(0, len(all_params)):
        # Grab the value of cookie.
        value = multi_params_get_value(all_params[param])
        # Ignoring the anti-CSRF parameter(s).
        if checks.ignore_anticsrf_parameter(all_params[param]) or checks.ignore_stateful_parameter(all_params[param]) or checks.ignore_randomized_parameter(all_params[param]):
          if param > 0:
            all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
          continue
        # Ignoring the Google analytics cookie parameter.
        if cookies.ignore_google_analytics_cookie(all_params[param]):
          # The one before it still carries the tag this pass would have replaced. Skipped without
          # taking it back, two cookies arrive tagged, the payload is written into both, and the
          # finding is reported against whichever comes first rather than the one that answered.
          if param > 0:
            all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
          continue
        # An empty value is backfilled with RANDOM_TAG upstream, so measure it with that stripped.
        if len(value.replace(settings.RANDOM_TAG, "")) == 0:
          if menu.options.skip_empty:
            # Mirror the skips above: drop the previous tag and add no untagged candidate.
            if param > 0:
              all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
            continue
          all_params[param] = ''.join(all_params[param] + settings.INJECT_TAG)
        else:
          all_params[param] = apply_tag_to_value(''.join(all_params[param]), value)
        if param > 0:
          all_params[param - 1] = ''.join(all_params[param - 1]).replace(settings.INJECT_TAG, "")
        cookie = settings.COOKIE_PARAM_DELIMITER.join(all_params)
        cookie = cookie.replace(settings.RANDOM_TAG, "").replace(settings.ASTERISK_MARKER,"")
        if type(cookie) != list:
          cookies_list.append(cookie)
        cookie = cookies_list
    else:
      cookie = settings.COOKIE_PARAM_DELIMITER.join(multi_parameters)
      cookie = cookie.replace(settings.RANDOM_TAG, "")

    return cookie

"""
Specify the cookie parameter(s).
"""
def specify_cookie_parameter(cookie):
  # Specify the vulnerable cookie parameter
  vuln_parameter = None
  # Allow a value with a space, and escape the delimiter (--cdel).
  if re.search(re.escape(settings.COOKIE_PARAM_DELIMITER) + r"(.*)=.*" + settings.INJECT_TAG, cookie) or \
     re.search(r"(.*)=.*" + settings.INJECT_TAG , cookie):
    vuln_parameter = extract_vuln_param_from_pairs(cookie, settings.COOKIE_PARAM_DELIMITER, strip_leading_space=True, point=settings.VALUE_INJECTION_POINTS.get(cookie, ""))
  else:
    vuln_parameter = cookie

  if vuln_parameter is None:
    return cookie
    
  return vuln_parameter

"""
Process a given HTTP header value for custom injection.
"""
def specify_header_injection_parameter(header_value, header_name):
  try:
    settings.TESTABLE_VALUE = checks.process_custom_injection_data(header_value).replace(settings.ASTERISK_MARKER, settings.INJECT_TAG)

    if settings.CUSTOM_INJECTION_MARKER and settings.INJECT_TAG in settings.TESTABLE_VALUE:
      # Listed by the place it is tested as ('user-agent', 'user-agent#2'), never by its value.
      place = header_point_name(header_name.lower(), header_value)
      if place not in settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST:
        settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST.append(place)

      if place not in settings.TESTABLE_PARAMETERS_LIST:
        settings.TESTABLE_PARAMETERS_LIST.append(place)

      split_value = settings.TESTABLE_VALUE.split(settings.INJECT_TAG)
      settings.PRE_CUSTOM_INJECTION_MARKER_CHAR = split_value[0] if len(split_value) > 0 else ''
      settings.POST_CUSTOM_INJECTION_MARKER_CHAR = split_value[1] if len(split_value) > 1 else ''

  except (AttributeError, IndexError):
    pass

  return header_value

"""
Wrapper for processing User-Agent header injection.
"""
def specify_user_agent_parameter(user_agent):
  return specify_header_injection_parameter(user_agent, settings.USER_AGENT)

"""
Wrapper for processing Referer header injection.
"""
def specify_referer_parameter(referer):
  return specify_header_injection_parameter(referer, settings.REFERER)

"""
Wrapper for processing Host header injection.
"""
def specify_host_parameter(host):
  return specify_header_injection_parameter(host, settings.HOST)

"""
Wrapper for processing a custom-defined HTTP header injection.
"""
def specify_custom_header_parameter(custom_header_value):
  return specify_header_injection_parameter(custom_header_value, settings.CUSTOM_HEADER_NAME)

# eof
