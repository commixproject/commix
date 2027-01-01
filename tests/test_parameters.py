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

"""
How a parameter is read out of a request and put back with the marker in it. Everything here is
string work, done before anything is sent - and getting it wrong moves the injection point rather
than failing outright, which is the kind of mistake a scan reports as 'not injectable'.
"""

import re
import unittest

from src.core.requests import parameters
from src.utils import settings
from src.core.parse import cmdline as menu

class UrlParts(unittest.TestCase):
  def test_the_query_is_cut_from_the_path(self):
    self.assertEqual("http://h/a/b.php", parameters.get_url_part("http://h/a/b.php?x=1&y=2"))

  def test_a_url_without_a_query_is_left_whole(self):
    self.assertEqual("http://h/a/b.php", parameters.get_url_part("http://h/a/b.php"))

class KeyValues(unittest.TestCase):
  def test_the_value_is_what_follows_the_first_equals(self):
    self.assertEqual("1", parameters.get_kv_value("a=1"))

  def test_a_pair_without_a_value_answers_empty(self):
    self.assertEqual("", parameters.get_kv_value("a"))

  def test_an_equals_inside_the_value_is_kept(self):
    self.assertEqual("1=2", parameters.get_kv_value("a=1=2"))

  def test_a_value_over_several_lines_is_read_to_its_end(self):
    self.assertEqual("1\nb=2", parameters.get_kv_value("a=1\nb=2"))

class CdataWrapping(unittest.TestCase):
  def test_the_wrapper_comes_off(self):
    self.assertEqual("v", parameters.unwrap_cdata("<![CDATA[v]]>"))

  def test_a_bare_value_is_left_alone(self):
    self.assertEqual("v", parameters.unwrap_cdata("v"))

class MarkerPlacement(unittest.TestCase):
  def test_the_marker_lands_after_the_value_it_names(self):
    tagged = parameters.apply_tag_to_value("a=1&b=2", "1")
    self.assertEqual("a=1" + settings.INJECT_TAG + "&b=2", tagged)

  def test_the_other_values_are_untouched(self):
    self.assertIn("b=2", parameters.apply_tag_to_value("a=1&b=2", "1"))

class XmlShields(unittest.TestCase):
  """
  The leaves are lifted out so the payload cannot be read as markup, then put back. What matters is
  that putting them back returns exactly what was lifted - a drift here corrupts the request body.
  """
  def test_a_shielded_document_comes_back_whole(self):
    for document in ("<a><b>v</b></a>",
                     "<a><b>1</b><c>2</c></a>",
                     "<root><x>a&amp;b</x></root>",
                     "<a/>"):
      shielded, lifted = parameters.shield_xml_leaves(document)
      self.assertEqual(document, parameters.restore_xml_shields(shielded, lifted), document)

  def test_the_shielded_form_holds_none_of_the_leaf_text(self):
    shielded, lifted = parameters.shield_xml_leaves("<a><b>SECRET</b></a>")
    self.assertNotIn("SECRET", shielded)
    self.assertTrue(any("SECRET" in _ for _ in lifted))

class JsonShapes(unittest.TestCase):
  def test_an_empty_object_is_recognised(self):
    self.assertTrue(parameters.is_empty_json_object("{}"))
    self.assertTrue(parameters.is_empty_json_object(' { } '))

  def test_an_object_with_a_member_is_not(self):
    self.assertFalse(parameters.is_empty_json_object('{"a":1}'))

  def test_json_is_parsed_in_the_order_it_was_written(self):
    parsed = parameters.json_format('{"b":1,"a":2}')
    self.assertEqual(["b", "a"], list(parsed.keys()))

  def test_something_that_is_not_json_is_refused(self):
    # The callers decide what to do about it; answering a half-parse would be worse.
    self.assertRaises(Exception, parameters.json_format, "a=1&b=2")

class PostSplitting(unittest.TestCase):
  def test_a_form_body_splits_on_the_ampersand(self):
    split, original = parameters.split_post_parameters("a=1&b=2")
    self.assertEqual(["a=1", "b=2"], split)
    self.assertEqual("a=1&b=2", original)

  def test_a_single_pair_stays_one(self):
    split, _ = parameters.split_post_parameters("a=1")
    self.assertEqual(["a=1"], split)

  def test_a_delimiter_carrying_a_backslash_splits_an_xml_body_as_it_stands(self):
    # The split puts the delimiter between the tags, where a backslash would otherwise be read as
    # an escape and "\1" as a group that was never asked for.
    state = (settings.IS_XML, settings.POST_DATA_PARAM_DELIMITER, settings.XML_TAG_SEPARATORS,
             menu.options.data, settings.USER_DEFINED_POST_DATA)
    settings.IS_XML = True
    settings.POST_DATA_PARAM_DELIMITER = "\\1"
    menu.options.data = settings.USER_DEFINED_POST_DATA = "<a>1</a><b>2</b>"
    try:
      split, _ = parameters.split_post_parameters("<a>1</a><b>2</b>")
      self.assertTrue(split)
    finally:
      (settings.IS_XML, settings.POST_DATA_PARAM_DELIMITER, settings.XML_TAG_SEPARATORS,
       menu.options.data, settings.USER_DEFINED_POST_DATA) = state

class NamedBoundary(unittest.TestCase):
  """
  What '--prefix' and '--suffix' do to the boundary the sweep was going to send.
  """
  def setUp(self):
    self.prefix, self.suffix = menu.options.prefix, menu.options.suffix
    self.load_session, self.testable_value = settings.LOAD_SESSION, settings.TESTABLE_VALUE
    settings.LOAD_SESSION, settings.TESTABLE_VALUE = False, ""

  def tearDown(self):
    menu.options.prefix, menu.options.suffix = self.prefix, self.suffix
    settings.LOAD_SESSION, settings.TESTABLE_VALUE = self.load_session, self.testable_value

  def test_a_named_boundary_stands_in_place_of_the_one_being_tried(self):
    """
    Added to it instead, what the user named arrives behind whatever each boundary already carried,
    so the sweep sends combinations nobody asked for and never once sends the one that was.
    """
    menu.options.prefix, menu.options.suffix = "'", "'"
    _, prefix = parameters.prefixes("payload", ";")
    _, suffix = parameters.suffixes("payload", "&")
    self.assertEqual("'", prefix)
    self.assertEqual("'", suffix)

  def test_an_unnamed_boundary_is_left_as_it_was(self):
    menu.options.prefix = menu.options.suffix = None
    _, prefix = parameters.prefixes("payload", ";")
    _, suffix = parameters.suffixes("payload", "&")
    self.assertEqual(";", prefix)
    self.assertEqual("&", suffix)

class TheParametersOwnValueInFrontOfAPayload(unittest.TestCase):
  """
  What 'prefixes' glues in front of a payload so that it reaches the sink behind the value the parameter arrived with - for a JSON body as for a form.
  """
  NAMES = ("IS_JSON", "TESTABLE_VALUE", "LOAD_SESSION", "REPLACE_VALUE")

  def setUp(self):
    self._saved = dict((name, getattr(settings, name)) for name in self.NAMES)
    self._prefix = menu.options.prefix
    menu.options.prefix = None
    settings.TESTABLE_VALUE = "127.0.0.1"
    settings.LOAD_SESSION = settings.REPLACE_VALUE = False

  def tearDown(self):
    for name, value in self._saved.items():
      setattr(settings, name, value)
    menu.options.prefix = self._prefix

  def test_a_json_payload_follows_the_value_as_a_form_one_does(self):
    for is_json in (True, False):
      settings.IS_JSON = is_json
      payload, prefix = parameters.prefixes(";echo", "")
      self.assertEqual(("127.0.0.1;echo", "127.0.0.1"), (payload, prefix))

  def test_standing_in_place_of_the_value_leaves_it_off_for_json_too(self):
    settings.IS_JSON = settings.REPLACE_VALUE = True
    self.assertEqual((";echo", ""), parameters.prefixes(";echo", ""))

  def test_a_resumed_session_leaves_it_off(self):
    settings.IS_JSON = settings.LOAD_SESSION = True
    self.assertEqual((";echo", ""), parameters.prefixes(";echo", ""))

class TestableValue(unittest.TestCase):
  """
  Whether the parameter's own value is handed to the target, or a placeholder put in its place.
  """
  def setUp(self):
    from src.core.controller import controller
    self.controller = controller
    self.testable_value = settings.TESTABLE_VALUE
    self.load_session = settings.LOAD_SESSION
    settings.TESTABLE_VALUE = "127.0.0.1"
    settings.LOAD_SESSION = False

  def tearDown(self):
    settings.TESTABLE_VALUE = self.testable_value
    settings.LOAD_SESSION = self.load_session

  def test_the_real_value_is_what_the_target_is_asked_with(self):
    """
    The command before the payload is given this value, so a placeholder the target was not
    answering on makes that command fail - and a separator that chains on it having succeeded then
    never fires, whatever the target would have carried.
    """
    url = "http://127.0.0.1/x.php?addr=127.0.0.1" + settings.INJECT_TAG
    self.assertEqual(url, self.controller.attempt_skip_testable_value(url, "GET", "addr"))
    self.assertEqual("127.0.0.1", settings.TESTABLE_VALUE)
    self.assertFalse(settings.TESTABLE_VALUE_OPTIMIZED)

  def test_a_placeholder_an_earlier_run_confirmed_is_taken_up_again(self):
    """
    The one exchange still made: a resumed run is handed what the run that stored it had already
    asked the payload's own question through, so it is taken as it stands rather than measured for
    again. Without this the stored answer is read and nothing is done with it.
    """
    stored = self.controller.session_handler.check_stored_testable_value
    try:
      self.controller.session_handler.check_stored_testable_value = lambda *_: "ABC"
      settings.LOAD_SESSION = True
      url = "http://127.0.0.1/x.php?addr=127.0.0.1" + settings.INJECT_TAG
      rewritten = self.controller.attempt_skip_testable_value(url, "GET", "addr")
      self.assertEqual("http://127.0.0.1/x.php?addr=ABC" + settings.INJECT_TAG, rewritten)
      self.assertEqual("ABC", settings.TESTABLE_VALUE)
      self.assertTrue(settings.TESTABLE_VALUE_OPTIMIZED)
    finally:
      self.controller.session_handler.check_stored_testable_value = stored
      settings.TESTABLE_VALUE_OPTIMIZED = False

class APathParameterIsKept(unittest.TestCase):
  """
  A parameter carried in the path (';jsessionid=') is part of the address every request goes to.
  """
  def test_the_url_part_keeps_a_path_parameter(self):
    self.assertEqual("http://h/p;jsessionid=1", parameters.get_url_part("http://h/p;jsessionid=1?a=1"))

if __name__ == "__main__":
  unittest.main()

class ReplacedValue(unittest.TestCase):
  """
  Where the payload goes relative to the value the parameter arrived with.

  Behind it is what nearly every sink wants. A sink reading the value's own first byte is the
  exception, and there the value has to go rather than sit in front of the payload - an
  interpreter's two-argument open() handed a leading '|' runs what follows, while the same pipe with
  a value before it is read as a filename and nothing runs at all.
  """
  def setUp(self):
    self.testable_value = settings.TESTABLE_VALUE
    self.replace_value = settings.REPLACE_VALUE
    self.prefix = menu.options.prefix
    menu.options.prefix = None
    settings.TESTABLE_VALUE = "127.0.0.1"

  def tearDown(self):
    settings.TESTABLE_VALUE = self.testable_value
    settings.REPLACE_VALUE = self.replace_value
    menu.options.prefix = self.prefix

  def test_the_value_is_carried_in_front_of_the_payload_by_default(self):
    settings.REPLACE_VALUE = False
    payload, prefix = parameters.prefixes(";echo Hello", "")
    self.assertTrue(payload.startswith("127.0.0.1"), repr(payload) + " drops the value")

  def test_the_payload_stands_alone_where_it_replaces_the_value(self):
    settings.REPLACE_VALUE = True
    payload, prefix = parameters.prefixes("|echo Hello", "")
    self.assertEqual("|echo Hello", payload)
    self.assertTrue(payload.startswith("|"), "the separator is not the value's first byte")

  def test_a_boundary_prefix_is_still_carried_when_the_value_is_replaced(self):
    settings.REPLACE_VALUE = True
    payload, prefix = parameters.prefixes(";echo Hello", "'")
    self.assertEqual("';echo Hello", payload)

class AMultipartBodyIsTestedFieldByField(unittest.TestCase):
  """
  A multipart form carries its fields in parts, each named in its own headers. Every field is a
  parameter of its own, named as the form names it, with the payload placed where its value ends and
  every boundary, header and other part left as it was; a file being uploaded is not one of them.
  """
  BODY = ('--BB\r\nContent-Disposition: form-data; name="host"\r\n\r\n127.0.0.1\r\n'
          '--BB\r\nContent-Disposition: form-data; name="note"\r\n\r\nline one\r\nline two\r\n'
          '--BB\r\nContent-Disposition: form-data; name="empty"\r\n\r\n\r\n'
          '--BB\r\nContent-Disposition: form-data; name="upload"; filename="a.txt"\r\nContent-Type: text/plain\r\n\r\nfile body\r\n'
          '--BB\r\nContent-Disposition: form-data; name="nested"\r\nContent-Type: multipart/mixed; boundary=CC\r\n\r\n--CC--\r\n'
          '--BB--\r\n')

  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _fields(self, body):
    return [(name, body[start:end]) for name, start, end in parameters.multipart_fields(body)]

  def test_each_field_is_read_with_its_whole_value(self):
    self.assertEqual([("host", "127.0.0.1"), ("note", "line one\r\nline two"), ("empty", "")], self._fields(self.BODY))

  def test_a_body_written_with_bare_line_feeds_is_read_alike(self):
    expected = [(name, value.replace("\r\n", "\n")) for name, value in self._fields(self.BODY)]
    self.assertEqual(expected, self._fields(self.BODY.replace("\r\n", "\n")))

  def test_one_candidate_per_field_with_the_tag_where_its_value_ends(self):
    candidates = parameters.multipart_candidates(self.BODY)
    self.assertEqual(3, len(candidates))
    for candidate in candidates:
      self.assertEqual(1, candidate.count(settings.INJECT_TAG))
      self.assertEqual(self.BODY, candidate.replace(settings.INJECT_TAG, ""))
    self.assertIn('name="host"\r\n\r\n127.0.0.1' + settings.INJECT_TAG + "\r\n--BB", candidates[0])

  def test_the_file_and_the_nested_body_are_never_candidates(self):
    for candidate in parameters.multipart_candidates(self.BODY):
      self.assertNotIn("file body" + settings.INJECT_TAG, candidate)
      self.assertNotIn("--CC--" + settings.INJECT_TAG, candidate)

  def test_only_the_marked_field_is_a_candidate_where_the_user_marked_one(self):
    settings.CUSTOM_INJECTION_MARKER = True
    marked = self.BODY.replace("127.0.0.1", "127.0.0.1" + settings.ASTERISK_MARKER)
    self.assertEqual([self.BODY.replace("127.0.0.1", "127.0.0.1" + settings.INJECT_TAG)], parameters.multipart_candidates(marked))

  def test_an_empty_field_is_left_out_on_request(self):
    menu.options.skip_empty = True
    self.assertEqual(2, len(parameters.multipart_candidates(self.BODY)))

  def test_a_candidate_is_named_after_its_field(self):
    settings.IS_MULTIPART = True
    candidate = parameters.multipart_candidates(self.BODY)[1]
    self.assertEqual("note", parameters.vuln_POST_param(candidate, "http://t/"))
    self.assertEqual("line one\r\nline two", settings.TESTABLE_VALUE)

  def test_the_body_is_recognised_and_split_into_its_fields(self):
    found = parameters.do_POST_check(self.BODY, "POST")
    self.assertTrue(settings.IS_MULTIPART)
    self.assertEqual(3, len(found))

  def test_a_form_body_is_not_taken_for_one(self):
    found = parameters.do_POST_check("host=127.0.0.1&name=form-data", "POST")
    self.assertFalse(settings.IS_MULTIPART)
    self.assertTrue(found)

class AMultipartBodyGoesOutAsOne(unittest.TestCase):
  """
  A part is cut at the boundary the Content-Type names, so a multipart body is sent under that type
  with its own boundary; a type the user names for the request is the one that goes out.
  """
  def setUp(self):
    import copy
    from src.core.requests import headers
    self.headers = headers
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("data", "header", "headers", "requestfile", "logfile", "url"))
    menu.options.header = menu.options.headers = menu.options.requestfile = menu.options.logfile = None
    menu.options.url = "http://t/upload.php"
    menu.options.data = AMultipartBodyIsTestedFieldByField.BODY
    settings.IS_MULTIPART, settings.EXTRA_HTTP_HEADERS, settings.RAW_HTTP_HEADERS = True, False, ""

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _type(self):
    from src.thirdparty.six.moves import urllib as _urllib
    request = _urllib.request.Request(menu.options.url, b"x", method="POST")
    self.headers.do_check(request, safe=True)
    return request.get_header("Content-type")

  def test_it_is_sent_as_multipart_with_its_own_boundary(self):
    self.assertEqual("multipart/form-data; boundary=BB", self._type())

  def test_it_is_sent_as_multipart_before_the_body_is_processed(self):
    # The first requests go out before the body is recognised as multipart; a target parsing by type refuses any other.
    settings.IS_MULTIPART = False
    self.assertEqual("multipart/form-data; boundary=BB", self._type())

  def test_a_form_body_is_not_taken_for_multipart(self):
    settings.IS_MULTIPART = False
    menu.options.data = "addr=1&name=a"
    self.assertEqual(settings.DEFAULT_HTTP_CONTENT_TYPE_VALUE, self._type())

  def test_a_type_the_user_names_is_the_one_sent(self):
    menu.options.header = "Content-Type: multipart/form-data; boundary=BB; charset=UTF-8"
    settings.EXTRA_HTTP_HEADERS = True
    self.assertEqual("multipart/form-data; boundary=BB; charset=UTF-8", self._type())

class AStructuredFieldIsSetAsideByItsOwnName(unittest.TestCase):
  """
  A field is set aside for what its name says - an anti-CSRF token, session state, a value
  '--randomize' refreshes - and never for what its value happens to hold. A JSON, XML or GraphQL
  piece carries its name and value together, so it is read for its name first, the way a form
  pair is; a value holding 'token' is ordinary input, and naming a field with '-p' tests it.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None
    settings.CSRF_TOKEN, settings.LOAD_SESSION = None, False
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _tested(self, body):
    import io, contextlib
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
      found = parameters.do_POST_check(body, "POST")
      found = [found] if isinstance(found, str) else found
      names = [parameters.vuln_POST_param(_, "http://t/") for _ in found if settings.INJECT_TAG in _]
    return names, [_ for _ in said.getvalue().splitlines() if "Ignoring" in _ or "Skipping" in _]

  def test_each_format_names_a_piece_by_its_key(self):
    settings.IS_JSON = True
    self.assertEqual("host=mytoken.example.com", parameters.named_fragment('{"a":{"host":"mytoken.example.com"'))
    self.assertEqual("b=2", parameters.named_fragment(' "b": "2"}}'))
    self.assertEqual("host=1.2.3.4", parameters.named_fragment('{"query":"query { s(host: \\"1.2.3.4\\") }"}'))
    settings.IS_JSON, settings.IS_XML = False, True
    self.assertEqual("host=nonce", parameters.named_fragment("<host><![CDATA[nonce]]></host>"))
    self.assertEqual("<r>", parameters.named_fragment("<r>"))
    settings.IS_XML, settings.IS_GRAPHQL = False, True
    self.assertEqual("host=token", parameters.named_fragment('query { s(host: "token"'))

  def test_a_form_pair_is_left_as_it_is(self):
    self.assertEqual("csrf_token=a=b", parameters.named_fragment("csrf_token=a=b"))

  def test_a_value_holding_a_token_word_is_tested(self):
    for body in ('{"host":"mytoken.example.com","b":"2"}', "<r><host>nonce.example.com</host><b>2</b></r>",
                 'query { s(host: "xsrf.example.com", b: "2") { id } }'):
      for flag in ("IS_JSON", "IS_XML", "IS_GRAPHQL"):
        setattr(settings, flag, False)
      self.assertEqual((["host", "b"], []), self._tested(body), body)

  def test_a_key_naming_a_token_is_set_aside_with_a_word_said(self):
    names, said = self._tested('{"csrf_token":"abc","host":"1"}')
    self.assertEqual(["host"], names)
    self.assertEqual(1, len(said))
    self.assertIn("'csrf_token'", said[0])

  def test_naming_the_field_tests_it(self):
    settings.TESTABLE_PARAMETERS_LIST = ["csrf_token"]
    self.assertIn("csrf_token", self._tested("<r><csrf_token>abc</csrf_token><host>1</host></r>")[0])

  def test_a_nested_field_is_asked_for_by_its_path(self):
    from src.core.controller import checks
    settings.TESTABLE_PARAMETERS_LIST = ["a.csrf_token"]
    self.assertTrue(checks.explicitly_testable("csrf_token=abc"))
    settings.TESTABLE_PARAMETERS_LIST = ["a.host"]
    self.assertFalse(checks.explicitly_testable("csrf_token=abc"))

  def test_session_state_and_a_randomized_field_are_set_aside_by_name(self):
    settings.RANDOMIZE_PARAMETERS_LIST = ["b"]
    names, said = self._tested('{"__VIEWSTATE":"abc","host":"1","b":"2"}')
    self.assertEqual(["host"], names)
    self.assertEqual(2, len(said))

  def test_the_question_names_the_key(self):
    from src.utils import common
    asked, read_input = [], common.read_input
    common.read_input = lambda message, default=None, check_batch=True: "Y" if "process it" in message else (asked.append(message), "N")[1]
    menu.options.batch = False
    try:
      self._tested('{"csrf_token":"abc","host":"mytoken.example.com"}')
    finally:
      common.read_input = read_input
    self.assertEqual(1, len(asked))
    self.assertIn("'csrf_token'", asked[0])

class ABodyIsSentAsItIsWritten(unittest.TestCase):
  """
  A form, raw or GraphQL body goes out with every space the user wrote - in a value, in a name, in a
  document - and a name written after a delimiter's space is reported without it, the way a cookie's is.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _sent(self, body):
    import io, contextlib
    from src.core.controller import controller
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    captured, do_injection = [], controller.do_injection
    controller.do_injection = lambda found, *args: captured.extend(found)
    try:
      with contextlib.redirect_stdout(io.StringIO()):
        controller.post_request("http://t/", "POST", None, 0)
    finally:
      controller.do_injection = do_injection
    return [_ for _ in captured if settings.INJECT_TAG in _]

  def test_a_value_keeps_its_spaces(self):
    sent = self._sent("q=hello world&b=2")
    self.assertEqual(2, len(sent))
    for candidate in sent:
      self.assertIn("q=hello world", candidate)

  def test_a_name_keeps_its_space_and_is_reported_with_it(self):
    sent = self._sent("my field=1&b=2")
    self.assertIn("my field=1" + settings.INJECT_TAG, sent[0])
    self.assertEqual("my field", parameters.vuln_POST_param(sent[0], "http://t/"))

  def test_a_named_graphql_operation_is_left_valid(self):
    sent = self._sent('query GetUser { user(name: "x") { id } }')
    self.assertTrue(sent)
    self.assertTrue(all(_.startswith("query GetUser { user(") for _ in sent))

  def test_a_name_after_a_delimiters_space_is_read_without_it(self):
    sent = self._sent("a=1& b=2")
    self.assertIn("& b=2" + settings.INJECT_TAG, sent[1])
    self.assertEqual("b", parameters.vuln_POST_param(sent[1], "http://t/"))
    self.assertEqual("2", settings.TESTABLE_VALUE)

class ANestedJsonFieldIsHeldToTheSameRules(unittest.TestCase):
  """
  A field inside a nested JSON object is a parameter like any other: where the user marked one, it
  alone is tested, with the payload where the mark stood; one named like a token or session state is
  set aside, without taking its neighbours with it; and each field is tested once.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _tested(self, body, marked=False):
    import io, contextlib
    settings.CUSTOM_INJECTION_MARKER = marked
    body = body.replace("*", settings.ASTERISK_MARKER)
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
      found = parameters.do_POST_check(body, "POST")
      found = [found] if isinstance(found, str) else found
      found = [_ for _ in found if settings.INJECT_TAG in _]
      names = [parameters.vuln_POST_param(_, "http://t/") for _ in found]
    return names, found, [_ for _ in said.getvalue().splitlines() if "Ignoring" in _]

  def test_the_marked_field_alone_is_tested_where_the_mark_stood(self):
    names, found, _ = self._tested('{"a":{"b":"x*","d":"z"},"c":"y"}', marked=True)
    self.assertEqual(["a.b"], names)
    self.assertIn('"b":"x' + settings.INJECT_TAG + '"', found[0])
    self.assertNotIn(settings.ASTERISK_MARKER, found[0])

  def test_each_marked_field_is_a_candidate_of_its_own(self):
    names, found, _ = self._tested('{"a":{"b":"x*","d":"z*"}}', marked=True)
    self.assertEqual(["a.b", "a.d"], names)
    self.assertFalse(any(settings.ASTERISK_MARKER in _ for _ in found))

  def test_a_token_field_is_set_aside_without_its_neighbours(self):
    for body in ('{"a":{"csrf_token":"abc","host":"1"}}', '{"a":{"host":"1","csrf_token":"abc"}}'):
      names, _, said = self._tested(body)
      self.assertEqual(["a.host"], names, body)
      self.assertEqual(1, len(said), body)

  def test_each_field_is_tested_once(self):
    self.assertEqual(["a.x", "a.host", "c"], self._tested('{"a":{"x":"abc","host":"1"},"c":"2"}')[0])

  def test_other_shapes_are_read_as_before(self):
    self.assertEqual(["a", "e.f", "e.g"], self._tested('{"a":"1","e":{"f":"1","g":"2"}}')[0])
    self.assertEqual(["a.x", "a.d.e"], self._tested('{"a":{"x":"1","d":{"e":"1"}}}')[0])
    self.assertEqual(["a[0]", "a[1]", "e"], self._tested('{"a":["p","q"],"e":"y"}')[0])

  def test_a_bracket_inside_a_string_does_not_count_as_depth(self):
    self.assertEqual([0, 2, 1], parameters.json_fragment_depths(['{"a":{"x":"}{\\""', ' "y":"]"}', ' "c":"2"}']))

  def test_only_marked_leaves_come_back_from_a_nested_object(self):
    settings.CUSTOM_INJECTION_MARKER = True
    body = '{"a":{"b":"x' + settings.ASTERISK_MARKER + '","d":"z"}}'
    self.assertEqual(['{"a":{"b":"x' + settings.INJECT_TAG + '","d":"z"}}'], parameters.json_nested_leaf_candidates('{"a":{"b":"x' + settings.ASTERISK_MARKER + '"', body))

  def test_a_mark_inside_a_value_takes_the_payload_there(self):
    names, found, _ = self._tested('{"a":{"b":"x*y"},"c":"z"}', marked=True)
    self.assertIn('"b":"x' + settings.INJECT_TAG + 'y"', found[0])

  def test_no_field_is_tested_twice(self):
    names = self._tested('{"a":{"k":"1"},"b":{"k":"1"}}')[0]
    self.assertEqual(len(names), len(set(names)))

class AJsonDocumentIsReadForEveryValue(unittest.TestCase):
  """
  A JSON body is read as the document it is: every member of every object and every element of every
  array is a parameter of its own, an empty one included, named by its path; a comma inside a string
  belongs to that string, so the value is sent as it was written; and a body that already is JSON is
  never rewritten on its way in.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _tested(self, body, marked=False):
    import io, contextlib
    from src.core.controller import checks
    settings.CUSTOM_INJECTION_MARKER = marked
    body = body.replace("*", settings.ASTERISK_MARKER)
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    names, sent = [], {}
    with contextlib.redirect_stdout(io.StringIO()):
      found = parameters.do_POST_check(body, "POST")
      for candidate in ([found] if isinstance(found, str) else found):
        if settings.INJECT_TAG not in candidate:
          continue
        name = parameters.vuln_POST_param(candidate, "http://t/")
        names.append(name)
        if settings.IS_JSON:
          sent[name] = checks.json_data(checks.process_injectable_value(checks.escape_json_value("PAYLOAD"), candidate))
    return names, sent

  def test_every_element_of_an_array_is_a_parameter(self):
    self.assertEqual(["a[0]", "a[1]", "e"], self._tested('{"a":["p","q"],"e":"y"}')[0])
    self.assertEqual(["l[0].k", "l[0].m", "z"], self._tested('{"l":[{"k":"1","m":"2"}],"z":"3"}')[0])

  def test_a_top_level_array_is_named_by_its_index(self):
    names, sent = self._tested('[{"addr":"1"},{"addr":"2"}]')
    self.assertEqual(["[0].addr", "[1].addr"], names)
    self.assertEqual('[{"addr":"1"},{"addr":"PAYLOAD"}]', sent["[1].addr"])

  def test_a_marker_in_an_array_marks_that_element_alone(self):
    names, sent = self._tested('{"a":["x","y*"],"b":"z"}', marked=True)
    self.assertEqual(["a[1]"], names)
    self.assertNotIn(settings.ASTERISK_MARKER, sent["a[1]"])

  def test_a_marker_after_a_value_without_quotes(self):
    for value in ("1", "-1.5", "1e5", "0", "true", "false", "null"):
      names, sent = self._tested('{"a":' + value + '*, "b": 2,"c":"x"}', marked=True)
      self.assertEqual({"a": '{"a":"PAYLOAD", "b": 2,"c":"x"}'}, sent, value)
      self.assertEqual(["a"], names, value)
    self.assertEqual(["a[1]"], self._tested('{"a":[1,2*],"b":"z"}', marked=True)[0])
    self.assertEqual(["a.b[0].c"], self._tested('{"a":{"b":[{"c":1*}]},"d":4}', marked=True)[0])
    self.assertEqual(["a"], self._tested("{'a':1*,'b':2}", marked=True)[0])

  def test_a_marked_value_keeps_its_spelling_while_another_is_tested(self):
    body = '{"a":1*,"b":[2,3*],"c":"s*","d":"4*, 5*"}'
    names, sent = self._tested(body, marked=True)
    self.assertEqual(["a", "b[1]", "c", "d"], names)
    self.assertEqual('{"a":"PAYLOAD","b":[2,3],"c":"s","d":"4, 5"}', sent["a"])
    self.assertEqual('{"a":1,"b":[2,3],"c":"PAYLOAD","d":"4, 5"}', sent["c"])

  def test_the_pass_after_the_marked_ones_reads_every_value(self):
    names, sent = self._tested('{"a":1*,"b":2}')
    self.assertEqual(["a", "b"], names)
    self.assertEqual('{"a":1,"b":"PAYLOAD"}', sent["b"])

  def test_what_only_looks_like_a_marked_value_is_left_as_it_was(self):
    from src.core.controller import checks
    for body in ('{"a":"1*"}', '{"a":"x, 1*, y"}', '{"a":"\\"1*"}', '{a*:1}', "[abc*]", '{user(id:5*){name}}', "a=1*&b=2", "1*", '{"a":1}'):
      body = body.replace("*", settings.ASTERISK_MARKER)
      self.assertEqual(body, checks.quote_marked_json_values(body))
    for body in ("a=1*&b=2", "[abc*]", '{user(id:5*){name}}'):
      self.assertFalse(checks.is_JSON_check(body.replace("*", settings.ASTERISK_MARKER)), body)

  def test_a_marker_in_place_of_a_value_is_an_empty_string(self):
    from src.core.controller import checks
    for body, expected in (('{"a":*}', '{"a":"*"}'), ('{"a": * , "b":[*,1]}', '{"a": "*" , "b":["*",1]}'), ('[*]', '["*"]'), ('{"a":*,"b":1*}', '{"a":"*","b":1*}'), ('{"a":"x, *, y","b":*}', '{"a":"x, *, y","b":"*"}')):
      self.assertEqual(expected, checks.quote_lone_json_markers(body))
    names, sent = self._tested(checks.quote_lone_json_markers('{"a":*,"b":2}'))
    self.assertEqual(("a", '{"a":"PAYLOAD","b":2}'), (names[0], sent["a"]))

  def test_a_marker_anywhere_else_is_left_as_it_was(self):
    from src.core.controller import checks
    for body in ('{"a":"*"}', '{"a":1*}', '{"a":"x"*}', '{"a":*"x"}', '{"a":1,*}', '{user(id:*){name}}', '{user(id:*,b:1){name}}', "a=*", "*", '{"a":**}', '{"a":', "", None, False):
      self.assertEqual(body, checks.quote_lone_json_markers(body))

  def test_an_empty_value_is_tested_unless_asked_not_to(self):
    self.assertEqual(["x", "y"], self._tested('{"x":"","y":"1"}')[0])
    menu.options.skip_empty = True
    self.assertEqual(["y"], self._tested('{"x":"","y":"1"}')[0])

  def test_a_comma_in_a_string_is_part_of_the_value_and_not_of_the_layout(self):
    names, sent = self._tested('{"a":"x","b":"Smith, Jane"}')
    self.assertEqual(["a", "b"], names)
    self.assertEqual('{"a":"PAYLOAD","b":"Smith, Jane"}', sent["a"])

  def test_a_body_that_is_json_is_not_rewritten_on_the_way_in(self):
    body = '{"a":"x","b":"Smith, Jane"}'
    self.assertEqual(body, parameters.configure_post_data_format(body, "POST"))

  def test_a_single_quoted_body_is_still_read(self):
    self.assertEqual(["a"], self._tested("{'a':'x'}")[0])

  def test_a_value_holding_escaped_quotes_is_tested(self):
    self.assertEqual(["s", "t"], self._tested('{"s":"say \\"hi\\"","t":"1"}')[0])

  def test_a_graphql_document_in_a_string_is_tested_at_its_argument(self):
    names, sent = self._tested('{"query":"query { ping(host: \\"127.0.0.1\\") }"}')
    self.assertEqual(["query"], names)
    # The argument's own value is the parameter's, replaced as a plain value is - the run puts it back
    # in front of the payload, rather than the document's head a second time.
    self.assertIn('ping(host: \\"PAYLOAD\\")', sent["query"])

  def test_a_number_is_sent_as_the_string_it_becomes(self):
    self.assertEqual('{"n":"PAYLOAD","s":"1"}', self._tested('{"n":5,"s":"1"}')[1]["n"])

  def test_an_empty_xml_element_is_tested(self):
    self.assertEqual(["a", "b"], self._tested("<r><a></a><b>2</b></r>")[0])
    self.assertEqual(["a", "b"], self._tested("<r><a/><b>2</b></r>")[0])

  def test_every_candidate_carries_the_tag_once(self):
    settings.IS_JSON, settings.CUSTOM_INJECTION_MARKER = True, True
    body = '{"a":["x","y' + settings.ASTERISK_MARKER + '"],"b":"z"}'
    candidates = parameters.json_candidates(body)
    self.assertEqual(1, len(candidates))
    self.assertTrue(all(_.count(settings.INJECT_TAG) == 1 for _ in candidates))

class AJsonBodyIsSentAsTheUserWroteIt(unittest.TestCase):
  """
  Only the value under test changes: the rest of the body reaches the target as it was written, as
  it does where the body is marked by hand. Written out again from what a parse made of it, an
  object with the keys 0 and 1 became a list, 1E5 became 100000.0, and a key written twice was
  sent once.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []
    settings.IS_JSON, settings.CUSTOM_INJECTION_MARKER = True, False

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _candidate(self, body, tested):
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()):
      candidates = parameters.json_candidates(body)
    return [_ for _ in candidates if tested in _][0]

  def test_an_object_with_the_keys_0_and_1_stays_an_object(self):
    body = '{"user":"abc","map":{"0":"x","1":"y"}}'
    self.assertEqual('{"user":"abc' + settings.INJECT_TAG + '","map":{"0":"x","1":"y"}}', self._candidate(body, 'abc' + settings.INJECT_TAG))

  def test_a_number_keeps_its_spelling(self):
    body = '{"user":"abc","big":1E5,"p":1.50,"q":-0,"r":0.10}'
    self.assertEqual(body.replace('"abc"', '"abc' + settings.INJECT_TAG + '"'), self._candidate(body, 'abc' + settings.INJECT_TAG))

  def test_a_key_written_twice_is_sent_twice(self):
    body = '{"dup":"a","dup":"b","user":"abc"}'
    self.assertEqual(body.replace('"abc"', '"abc' + settings.INJECT_TAG + '"'), self._candidate(body, 'abc' + settings.INJECT_TAG))

  def test_the_layout_and_the_escapes_are_kept(self):
    body = '{\n    "user": "abc",\n    "t": "caf\\u00e9 \\/ \\"q\\"",\n    "n": [ 1 ,  2 ]\n}'
    self.assertEqual(body.replace('"abc"', '"abc' + settings.INJECT_TAG + '"'), self._candidate(body, 'abc' + settings.INJECT_TAG))

  def test_the_escapes_of_the_value_under_test_are_kept_too(self):
    body = '{"t":"caf\\u00e9","n":1}'
    self.assertEqual('{"t":"caf\\u00e9' + settings.INJECT_TAG + '","n":1}', self._candidate(body, 'caf'))

  def test_a_number_under_test_is_a_string_spelt_as_it_was(self):
    self.assertEqual('{"n":"1E5' + settings.INJECT_TAG + '","m":2}', self._candidate('{"n":1E5,"m":2}', '"1E5'))

  def test_a_value_is_found_where_it_was_written(self):
    body = '{"k":"a\\"}]","m":[1, 2],"o":{"0":true,"1":null},"x":-1.5e3}'
    spans = parameters.json_value_spans(body)
    self.assertEqual('"a\\"}]"', body[slice(*spans[("k",)])])
    self.assertEqual('2', body[slice(*spans[("m", 1)])])
    self.assertEqual('true', body[slice(*spans[("o", "0")])])
    self.assertEqual('null', body[slice(*spans[("o", "1")])])
    self.assertEqual('-1.5e3', body[slice(*spans[("x",)])])

  def _warned(self, body):
    from src.core.controller import checks
    said, original = [], settings.print_data_to_stdout
    settings.DUPLICATE_JSON_KEYS_WARNED = False
    settings.print_data_to_stdout = said.append
    try:
      checks.warn_on_duplicate_json_keys(body)
    finally:
      settings.print_data_to_stdout = original
    return " ".join(said)

  def test_a_key_written_twice_in_one_object_is_said_to_be(self):
    said = self._warned('{"a":{"dup":1,"dup":2},"b":3}')
    self.assertIn("'dup'", said)
    self.assertIn("only the last of each is tested", said)

  def test_the_same_name_in_two_objects_is_not_a_repeat(self):
    self.assertEqual("", self._warned('[{"id":1},{"id":2}]'))
    self.assertEqual("", self._warned('{"user":"a","n":{"user":"b"}}'))

class APathMarkerIsAPlaceOfItsOwn(unittest.TestCase):
  """
  A marker in the path of a URL - where a REST-style address carries its values - is a place to test
  of its own, with or without a query beside it: one per marker, named by its place among them, its
  value the segment it sits in. A candidate that carries no tag is never handed on to be tested.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "shellshock", "test_parameter", "tamper", "skip_urlencode"))
    menu.options.batch, menu.options.skip_empty, menu.options.shellshock, menu.options.test_parameter = True, False, False, None
    settings.TESTABLE_PARAMETERS_LIST, settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST = [], []
    settings.USER_DEFINED_POST_DATA, settings.SKIP_NON_CUSTOM_PARAMS, settings.PATH_INJECTION_POINTS = None, None, {}

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _tested(self, address, marked=None):
    import io, contextlib
    settings.CUSTOM_INJECTION_MARKER = "*" in address if marked is None else marked
    with contextlib.redirect_stdout(io.StringIO()):
      found = parameters.do_GET_check("http://t/api/" + address, "GET")
    if found is False:
      return False
    tested = []
    for candidate in found:
      name = parameters.vuln_GET_param(candidate)
      tested.append((name, settings.TESTABLE_VALUE, candidate.replace("http://t/api/", "").replace(settings.INJECT_TAG, "<T>")))
    return tested

  def test_a_marker_in_a_path_without_a_query_is_tested(self):
    self.assertEqual([("#1", "127.0.0.1", "127.0.0.1<T>")], self._tested("127.0.0.1*"))
    self.assertEqual([("#1", "", "do/cmd/<T>")], self._tested("do/cmd/*"))

  def test_a_marker_in_the_path_is_tested_beside_a_query_that_carries_none(self):
    self.assertEqual([("#1", "127.0.0.1", "127.0.0.1<T>?a=1")], self._tested("127.0.0.1*?a=1"))

  def test_a_marker_in_the_path_and_one_in_the_query_are_two_places(self):
    self.assertEqual([("#1", "127.0.0.1", "127.0.0.1<T>?a=1"), ("a", "1", "127.0.0.1?a=1<T>")], self._tested("127.0.0.1*?a=1*"))

  def test_every_marker_in_a_path_is_a_place_named_by_its_order(self):
    self.assertEqual([("#1", "1", "x/1<T>/y/2"), ("#2", "2", "x/1/y/2<T>")], self._tested("x/1*/y/2*"))
    self.assertEqual([("#1", "7", "x/7<T>/y")], self._tested("x/7*/y"))

  def test_the_tag_written_out_in_the_path_is_tested_where_it_is(self):
    self.assertEqual([("#1", "127.0.0.1", "127.0.0.1<T>")], self._tested("127.0.0.1" + settings.INJECT_TAG))
    self.assertEqual([("#1", "", "<T>?a=1"), ("a", "1", "?a=1<T>")], self._tested(settings.INJECT_TAG + "?a=1"))

  def test_a_query_without_a_value_does_not_end_a_marked_path(self):
    self.assertEqual([("#1", "", "<T>?debug")], self._tested("*?debug"))

  def test_a_path_marker_tested_in_its_own_pass_leaves_nothing_else_behind(self):
    self.assertIs(False, self._tested("127.0.0.1*", marked=False))
    self.assertEqual([("a", "1", "127.0.0.1?a=1<T>")], self._tested("127.0.0.1*?a=1", marked=False))

  def test_a_query_is_tested_as_before(self):
    self.assertEqual([("a", "1", "x?a=1<T>&b=2"), ("b", "2", "x?a=1&b=2<T>")], self._tested("x?a=1&b=2"))
    self.assertEqual([("a", "1", "x?a=1<T>&b=2")], self._tested("x?a=1*&b=2"))
    self.assertEqual([("a", "1", "x?a=1<T>")], self._tested("x?a=1*"))
    # Tested in its own pass, the marked value is not handed on again without a tag.
    self.assertEqual([], self._tested("x?a=1*", marked=False))

  def test_a_payload_in_the_path_carries_no_stray_per_cent_sign_whatever_the_tampers(self):
    from src.core.controller import checks
    menu.options.tamper, menu.options.skip_urlencode = "space2ifs", False
    path, query = "http://t/api/127.0.0.1" + settings.INJECT_TAG, "http://t/api?a=1" + settings.INJECT_TAG
    self.assertEqual("printf%20%25s%09x", checks.encode_payload("printf %s%09x", path))
    self.assertEqual("printf%20%25s%09x", checks.encode_payload("printf %s%09x", query))
    self.assertEqual("printf%20%25s%09x", checks.encode_payload("printf %s%09x"))
    menu.options.tamper = None
    self.assertEqual("printf%20%25s", checks.encode_payload("printf %s", query))

class AStrayPerCentSignIsEscapedWhateverTheTampers(unittest.TestCase):
  """
  A '%' with no two hex digits behind it is a per-cent sign, not an escape, and a strict server
  refuses it - so it goes as '%25' with a tamper script named as without one; no script writes it
  as an escape of its own.
  """
  def setUp(self):
    self._options = dict((name, getattr(menu.options, name)) for name in ("tamper", "skip_urlencode"))
    menu.options.skip_urlencode = False

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def test_a_per_cent_sign_a_tamper_wrote_is_escaped_in_the_query(self):
    from src.core.controller import checks
    query = "http://t/api?a=1" + settings.INJECT_TAG
    for tamper in ("slash2env", "space2ifs", "dashlesstest,space2htab"):
      menu.options.tamper = tamper
      encoded = checks.encode_payload(settings.SLASH_EXPANSION + " %d", query)
      self.assertEqual([], re.findall(r"%(?![0-9a-fA-F]{2})", encoded), tamper)
      self.assertEqual(3, encoded.count("%25"), tamper)

  def test_an_escape_the_payload_wrote_is_left_as_it_is(self):
    from src.core.controller import checks
    menu.options.tamper = "space2ifs"
    self.assertEqual("a%0ab%09c", checks.encode_payload("a%0ab%09c"))

class AGraphQLArgumentIsItsOwnValue(unittest.TestCase):
  """
  The value put in front of a payload in a GraphQL argument was the document up to it, so the default
  pass sent the document's head twice and only the pass that replaces the value reached the sink.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "data"))
    menu.options.batch = True

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _values(self, body):
    import io, contextlib
    settings.IS_JSON, settings.CUSTOM_INJECTION_MARKER = True, False
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    values = []
    with contextlib.redirect_stdout(io.StringIO()):
      for candidate in parameters.json_candidates(body):
        if settings.INJECT_TAG in candidate:
          parameters.vuln_POST_param(candidate, "http://t/")
          values.append(settings.TESTABLE_VALUE)
    return values

  def test_the_argument_s_own_text_is_the_value(self):
    self.assertEqual(["127.0.0.1"], self._values('{"query":"query { ping(host: \\"127.0.0.1\\") }"}'))

  def test_a_plain_value_holding_a_quote_is_left_whole(self):
    self.assertEqual(['say "hi"'], self._values('{"msg":"say \\"hi\\""}'))

class AMarkerAtTheStartOfAValue(unittest.TestCase):
  """
  '?a=*abc': nothing stands in front of the payload, and the text behind the marker is sent once -
  it went out three times, glued in front as the value, behind as the suffix and left in place.
  """
  def setUp(self):
    self._state = (settings.CUSTOM_INJECTION_MARKER, settings.PRE_CUSTOM_INJECTION_MARKER_CHAR,
                   settings.POST_CUSTOM_INJECTION_MARKER_CHAR, settings.TESTABLE_VALUE, settings.LOAD_SESSION)
    settings.CUSTOM_INJECTION_MARKER, settings.LOAD_SESSION = True, False

  def tearDown(self):
    (settings.CUSTOM_INJECTION_MARKER, settings.PRE_CUSTOM_INJECTION_MARKER_CHAR,
     settings.POST_CUSTOM_INJECTION_MARKER_CHAR, settings.TESTABLE_VALUE, settings.LOAD_SESSION) = self._state

  def test_nothing_in_front_of_the_marker_is_nothing_in_front_of_the_payload(self):
    self.assertEqual("", parameters.resolve_marker_component("abc", ""))
    self.assertEqual("ab", parameters.resolve_marker_component("abc", "ab"))

  def test_the_text_behind_the_marker_is_not_left_beside_the_payload(self):
    from src.core.controller import checks
    settings.TESTABLE_VALUE = "abc"
    self.assertEqual("a=P&b=2", checks.process_injectable_value("P", "a=" + settings.INJECT_TAG + "abc&b=2"))
    self.assertEqual("a=P&b=2", checks.process_injectable_value("P", "a=abc" + settings.INJECT_TAG + "&b=2"))

class AnXmlAttributeValueIsAParameterOfItsOwn(unittest.TestCase):
  """
  An attribute's value is read by the target as any element's text is, so it is tested too, named by
  its element and attribute; a namespace declaration names a schema, not a value, and is left alone.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter", "skip_xmlencode"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter, menu.options.skip_xmlencode = True, False, None, False
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []
    settings.CUSTOM_INJECTION_MARKER = False

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _candidates(self, body):
    import io, contextlib
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    with contextlib.redirect_stdout(io.StringIO()):
      found = parameters.do_POST_check(body, "POST")
      found = [_ for _ in ([found] if isinstance(found, str) else found) if settings.INJECT_TAG in _]
      return [(parameters.vuln_POST_param(_, "http://t/"), _) for _ in found]

  def test_an_attribute_is_named_by_its_element(self):
    self.assertEqual(["item", "item@id"], [name for name, _ in self._candidates('<root><item id="7">x</item></root>')])

  def test_a_namespace_declaration_is_not_a_value(self):
    body = '<root xmlns="urn:a" xmlns:s="urn:s"><item s:id=\'7\'>x</item></root>'
    self.assertEqual(["item", "item@s:id"], [name for name, _ in self._candidates(body)])

  def test_a_quote_in_the_payload_keeps_the_document_well_formed(self):
    import xml.etree.ElementTree as ElementTree
    from src.core.controller import checks
    name, candidate = self._candidates('<root><item id="7">x</item></root>')[1]
    self.assertEqual("7", settings.TESTABLE_VALUE)
    sent = checks.process_injectable_value(checks.xml_encode_payload("7\";echo <b>&"), candidate)
    item = ElementTree.fromstring(sent).find("item")
    self.assertEqual(("7\";echo <b>&", "x"), (item.get("id"), item.text))

class AnXmlElementKeepsItsAttributesWhileTheOthersAreTested(unittest.TestCase):
  """
  An element whose text is part of its own name - every empty or self-closing one - is marked so it
  is not mistaken for its name. Marked by rebuilding it, it lost its opening tag's attributes in every
  request that tested another element, and a target that needs them refused all of those requests.
  """
  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter", "skip_xmlencode"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter, menu.options.skip_xmlencode = True, False, None, False
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []
    settings.CUSTOM_INJECTION_MARKER = False
    # Set as a run sets it, so the mark an element gets is a real one.
    settings.RANDOM_TAG = "zQwErTyUi"

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  # The element candidates of a body, by name; an attribute candidate carries its own tag in the tag.
  def _elements(self, body):
    import io, contextlib
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    with contextlib.redirect_stdout(io.StringIO()):
      found = parameters.do_POST_check(body, "POST")
      found = [_ for _ in ([found] if isinstance(found, str) else found) if settings.INJECT_TAG in _]
      return dict((name, _) for name, _ in ((parameters.vuln_POST_param(_, "http://t/"), _) for _ in found) if "@" not in name)

  def _assert_kept(self, body, opening, text):
    elements = self._elements(body)
    self.assertEqual(["addr", "auth"], sorted(elements))
    self.assertIn(opening + text + settings.INJECT_TAG + "</auth>", elements["auth"])
    self.assertIn(opening + text + "</auth>", elements["addr"])
    self.assertIn("<addr>127.0.0.1" + settings.INJECT_TAG + "</addr>", elements["addr"])

  def test_an_empty_element(self):
    self._assert_kept('<r><auth token="abc" k=\'v\'></auth><addr>127.0.0.1</addr></r>', '<auth token="abc" k=\'v\'>', "")

  def test_a_self_closing_element(self):
    self._assert_kept('<r><auth token="abc" k=\'v\'/><addr>127.0.0.1</addr></r>', '<auth token="abc" k=\'v\'>', "")

  def test_an_element_whose_text_is_part_of_its_name(self):
    self._assert_kept('<r><auth token="abc" k=\'v\'>au</auth><addr>127.0.0.1</addr></r>', '<auth token="abc" k=\'v\'>', "au")

class AnXmlBodyIsSentAsItWasWritten(unittest.TestCase):
  """
  Only the value under test changes. A self-closing element is written out as an empty pair to be
  tested; one nothing was put into went out as that pair, and the extra boundary it made kept the
  layout from being put back - so a body given on one line was sent with an element to a line, and an
  indented one lost its indentation.
  """
  PAYLOAD = "PAYLOAD"

  def setUp(self):
    import copy
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter", "skip_xmlencode"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter, menu.options.skip_xmlencode = True, False, None, False
    settings.TESTABLE_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], []
    settings.CUSTOM_INJECTION_MARKER = False
    settings.RANDOM_TAG = "zQwErTyUi"

  def tearDown(self):
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  # What each candidate of the body is sent as, in the order they are tested, with the name it is tested under.
  def _sent(self, body):
    import io, contextlib
    from src.core.controller import checks
    settings.IS_XML, settings.XML_TAG_SEPARATORS = False, []
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    sent = []
    with contextlib.redirect_stdout(io.StringIO()):
      found = parameters.do_POST_check(body, "POST")
      for candidate in [_ for _ in ([found] if isinstance(found, str) else found) if settings.INJECT_TAG in _]:
        name = parameters.vuln_POST_param(candidate, "http://t/")
        menu.options.data = candidate
        sent.append((name, checks.restore_xml_layout(checks.process_injectable_value(self.PAYLOAD, menu.options.data))))
    return sent

  def _without(self, text, name):
    # The same text with the element under test, however it is written, set aside.
    return re.sub(r"<" + name + r"\b[^>]*?/>|<" + name + r"\b[^>]*>[^<]*</" + name + ">", "<" + name + "/>", text)

  def _assert_as_written(self, body, tested):
    sent = [_ for name, _ in self._sent(body) if name == tested]
    self.assertEqual(1, len(sent))
    self.assertEqual(self._without(body, tested), self._without(sent[0], tested))
    self.assertIn(self.PAYLOAD, sent[0])

  def test_a_body_on_one_line_stays_on_one_line(self):
    self._assert_as_written("<r><flag/><b>1</b></r>", "b")

  def test_an_indented_body_keeps_its_indentation(self):
    self._assert_as_written("<r>\n  <flag/>\n  <b>1</b>\n</r>", "b")

  def test_every_self_closing_element_goes_out_self_closing(self):
    self._assert_as_written("<r><a/><b>1</b><c/><d/></r>", "b")

  def test_the_attributes_and_the_spacing_of_one_are_kept(self):
    self._assert_as_written('<r><a x="1" /><c  y=\'2\'/><b>1</b></r>', "b")

  def test_an_element_written_as_a_pair_stays_a_pair(self):
    sent = [_ for name, _ in self._sent("<r><x></x><y/><b>1</b></r>") if name == "b"][0]
    self.assertIn("<x></x><y/>", sent)

  def test_the_element_under_test_is_the_only_one_that_is_filled(self):
    sent = dict(self._sent("<r><a/><flag/><b>1</b></r>"))
    self.assertEqual("<r><a/><flag>PAYLOAD</flag><b>1</b></r>", sent["flag"])
    # One after it takes the place of the one in front: each is told by where it stands, not by what it is called.
    sent = dict(self._sent("<r><flag/><a x=\"1\"/><b>1</b></r>"))
    self.assertEqual("<r><flag>PAYLOAD</flag><a x=\"1\"/><b>1</b></r>", sent["flag"])

  def test_two_empty_elements_of_a_name_are_told_apart_by_their_place(self):
    sent = [_ for name, _ in self._sent("<r><x/><x></x><b>1</b></r>") if name == "x"]
    self.assertIn("<r><x>PAYLOAD</x><x></x><b>1</b></r>", sent)
    self.assertIn("<r><x/><x>PAYLOAD</x><b>1</b></r>", sent)

  def test_an_empty_pair_under_test_keeps_the_line_it_is_on(self):
    sent = dict(self._sent("<r><x></x><b>1</b></r>"))
    self.assertEqual("<r><x>PAYLOAD</x><b>1</b></r>", sent["x"])

  def test_an_empty_pair_under_test_keeps_the_indentation(self):
    sent = dict(self._sent("<r>\n  <x></x>\n  <b>1</b>\n</r>"))
    self.assertEqual("<r>\n  <x>PAYLOAD</x>\n  <b>1</b>\n</r>", sent["x"])

  def test_an_empty_pair_with_attributes_among_self_closing_ones(self):
    sent = dict(self._sent("<r>\n <a/>\n <x k=\"1\"></x>\n <b>1</b>\n <c/>\n</r>"))
    self.assertEqual("<r>\n <a/>\n <x k=\"1\">PAYLOAD</x>\n <b>1</b>\n <c/>\n</r>", sent["x"])

  def test_the_second_of_two_empty_pairs_is_found_by_its_place(self):
    sent = [_ for name, _ in self._sent("<r>\n<x></x>\n\t<x></x>\n<b>1</b></r>") if name == "x"]
    self.assertIn("<r>\n<x>PAYLOAD</x>\n\t<x></x>\n<b>1</b></r>", sent)
    self.assertIn("<r>\n<x></x>\n\t<x>PAYLOAD</x>\n<b>1</b></r>", sent)

  def test_no_boundary_is_taken_out_where_none_was_lost(self):
    from src.core.controller import checks
    settings.IS_XML = True
    settings.USER_DEFINED_POST_DATA = "<r><x></x><b>1</b></r>"
    menu.options.data = "<r><x></x><b>" + settings.INJECT_TAG + "</b></r>"
    self.assertIsNone(checks.filled_empty_pair(settings.USER_DEFINED_POST_DATA))
    menu.options.data = "<r><x>" + settings.INJECT_TAG + "</x><b>1</b></r>"
    self.assertEqual(1, checks.filled_empty_pair(settings.USER_DEFINED_POST_DATA))

  def test_a_body_with_nothing_self_closing_is_not_touched(self):
    self._assert_as_written("<r>\n  <a>x</a>\n  <b>1</b>\n</r>", "b")

  def test_data_that_does_not_match_the_body_is_left_alone(self):
    from src.core.controller import checks
    settings.IS_XML = True
    settings.USER_DEFINED_POST_DATA = "<r><a/><b>1</b></r>"
    # More empty pairs than the body had, or one fewer with nothing tagged to say which: not this body's.
    self.assertEqual("<r><a></a><c></c></r>", checks.restore_self_closing("<r><a></a><c></c></r>"))
    menu.options.data = "<r><a></a></r>"
    self.assertEqual("<r><b>1</b></r>", checks.restore_self_closing("<r><b>1</b></r>"))
    settings.USER_DEFINED_POST_DATA = None
    self.assertEqual("<r><a></a><b>1</b></r>", checks.restore_self_closing("<r><a></a><b>1</b></r>"))

class AMarkedHeaderIsNamedByItsPlaceNotItsValue(unittest.TestCase):
  """
  A marker in a header put the header's value ('zqz*') among the names '-p' lists, so the next pass
  said "Provided parameter 'zqz*' is not inside the GET" - and the header was not marked as custom.
  """
  def setUp(self):
    self._state = (settings.CUSTOM_INJECTION_MARKER, list(settings.TESTABLE_PARAMETERS_LIST), list(settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST),
                   dict(settings.VALUE_INJECTION_POINTS), settings.TESTABLE_VALUE, settings.PRE_CUSTOM_INJECTION_MARKER_CHAR, settings.POST_CUSTOM_INJECTION_MARKER_CHAR,
                   settings.print_data_to_stdout, settings.SKIP_PARAMETERS_LIST)
    settings.CUSTOM_INJECTION_MARKER = True
    settings.TESTABLE_PARAMETERS_LIST, settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST, settings.VALUE_INJECTION_POINTS = [], [], {}
    settings.SKIP_PARAMETERS_LIST = []
    self.said = []
    settings.print_data_to_stdout = self.said.append

  def tearDown(self):
    (settings.CUSTOM_INJECTION_MARKER, settings.TESTABLE_PARAMETERS_LIST, settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST,
     settings.VALUE_INJECTION_POINTS, settings.TESTABLE_VALUE, settings.PRE_CUSTOM_INJECTION_MARKER_CHAR, settings.POST_CUSTOM_INJECTION_MARKER_CHAR,
     settings.print_data_to_stdout, settings.SKIP_PARAMETERS_LIST) = self._state

  def test_the_header_is_listed_by_its_name(self):
    parameters.specify_user_agent_parameter("zqz" + settings.INJECT_TAG)
    self.assertEqual(["user-agent"], settings.TESTABLE_PARAMETERS_LIST)
    self.assertIn("user-agent", settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST)

  def test_a_place_of_a_header_is_listed_by_its_place(self):
    value = "zqz" + settings.INJECT_TAG + "x"
    settings.VALUE_INJECTION_POINTS[value] = "#2"
    parameters.specify_user_agent_parameter(value)
    self.assertEqual(["user-agent#2"], settings.TESTABLE_PARAMETERS_LIST)

  def test_a_later_pass_does_not_name_its_value_as_missing(self):
    from src.core.controller import checks
    parameters.specify_user_agent_parameter("zqz" + settings.INJECT_TAG)
    checks.testable_parameters("http://t/?addr=1", ["addr"])
    self.assertEqual([], [_ for _ in self.said if "not inside" in _])

class AnXmlAttributeIsNamedByItsBareNameToo(unittest.TestCase):
  """
  An attribute is a place of its own, named 'element@attribute', and '-p'/'--skip' matched that whole
  name alone: '-p id' on '<addr id="5">' was told the parameter is not in the request and tested
  nothing. Its bare name names it as well - in an XML body only, where no element name holds an '@'.
  """
  BODY = '<root><addr id="5">127.0.0.1</addr><count>1</count></root>'

  def setUp(self):
    import copy
    from src.core.controller import controller, checks
    self.controller, self.checks = controller, checks
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = copy.deepcopy(vars(menu.options))
    self._kept = (controller.injection_process, settings.print_data_to_stdout)
    menu.options.batch, menu.options.skip_empty, menu.options.skip_xmlencode, menu.options.ignore_session = True, False, False, True
    menu.options.test_parameter = menu.options.skip_parameter = None
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST, settings.RANDOMIZE_PARAMETERS_LIST = [], [], []
    settings.CUSTOM_INJECTION_MARKER, settings.TESTED_PARAMETERS_LIST, settings.METHODS_WITH_NON_LISTED_PARAMS = False, [], []
    self.tested, self.said = [], []
    controller.injection_process = lambda url, check_param, *args: self.tested.append(check_param)
    settings.print_data_to_stdout = lambda text: self.said.append(str(text))

  def tearDown(self):
    self.controller.injection_process, settings.print_data_to_stdout = self._kept
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def _tested(self, body=None, tested=(), skipped=()):
    body = body or self.BODY
    settings.TESTABLE_PARAMETERS_LIST, settings.SKIP_PARAMETERS_LIST = list(tested), list(skipped)
    settings.TESTED_PARAMETERS_LIST, self.tested[:] = [], []
    settings.USER_DEFINED_POST_DATA = menu.options.data = body
    found = parameters.do_POST_check(body, "POST")
    self.controller.do_injection(found, settings.HTTPMETHOD.POST, "http://t/", "POST", "f", 1)
    return self.tested

  def test_the_bare_name_given_to_p_tests_the_attribute(self):
    self.assertEqual(["addr@id"], self._tested(tested=["id"]))
    self.assertEqual([], [_ for _ in self.said if "not inside" in _])

  def test_the_whole_name_still_does(self):
    self.assertEqual(["addr@id"], self._tested(tested=["addr@id"]))

  def test_the_bare_name_given_to_skip_leaves_it_alone(self):
    self.assertEqual(["addr", "count"], self._tested(skipped=["id"]))

  def test_a_name_holding_an_at_sign_outside_an_xml_body_is_not_matched_by_its_end(self):
    settings.TESTABLE_PARAMETERS_LIST = ["id"]
    self.assertFalse(self.checks.is_parameter_testable("a@id"))
    self.assertTrue(self.checks.is_parameter_testable("a@id", xml_attribute=True))

  def test_a_token_attribute_named_either_way_is_tested(self):
    body = '<root><item csrf_token="abc">1</item></root>'
    for name in ("item@csrf_token", "csrf_token"):
      self.assertEqual(["item@csrf_token"], self._tested(body=body, tested=[name]), name)

class ABodyTheUserTurnsDownIsLeftAsPlainData(unittest.TestCase):
  """
  Answering "n" to processing a JSON, XML, multipart or GraphQL body leaves it as plain data, sent as
  written and cut where plain data is cut, and the question is not asked again: the run goes on with
  the places that are left rather than ending at the split.
  """
  MULTIPART = ('--BB\r\nContent-Disposition: form-data; name="x"\r\n\r\ny\r\n'
               '--BB\r\nContent-Disposition: form-data; name="host"\r\n\r\n127.0.0.1\r\n--BB--\r\n')
  GRAPHQL = 'query { ping(addr: "1") { out } }'

  def setUp(self):
    import copy
    from unittest import mock
    self._settings = dict((name, copy.deepcopy(value)) for name, value in vars(settings).items()
                          if name.isupper() and isinstance(value, (str, int, float, bool, type(None), list, dict, set, tuple)))
    self._options = dict((name, getattr(menu.options, name)) for name in ("batch", "skip_empty", "data", "test_parameter"))
    menu.options.batch, menu.options.skip_empty, menu.options.test_parameter = True, False, None
    settings.IS_MULTIPART = settings.IS_GRAPHQL = settings.IS_JSON = settings.IS_XML = False
    settings.IGNORE_USER_DEFINED_POST_DATA = False
    settings.POST_DATA_PARAM_DELIMITER = "&"
    settings.DECLINED_BODY_FORMATS = []
    self.answer = "n"
    # The question as the run asks it, answered here.
    def process_data(data_type, http_request_method):
      if self.answer == "n":
        settings.IGNORE_USER_DEFINED_POST_DATA = True
        return False
      return True
    self._patch = mock.patch.object(parameters.checks, "process_data", side_effect=process_data)
    self._patch.start()

  def tearDown(self):
    self._patch.stop()
    for name, value in self._options.items():
      setattr(menu.options, name, value)
    for name, value in self._settings.items():
      setattr(settings, name, value)

  def test_a_declined_multipart_body_is_cut_as_plain_data(self):
    try:
      parameters.do_POST_check(self.MULTIPART, "POST")
    except SystemExit:
      self.fail("a declined multipart body ended the run")
    self.assertFalse(settings.IS_MULTIPART)
    self.assertEqual("&", settings.POST_DATA_PARAM_DELIMITER)

  def test_a_declined_graphql_body_keeps_the_plain_delimiter(self):
    parameters.configure_post_data_format(self.GRAPHQL, "POST")
    self.assertFalse(settings.IS_GRAPHQL)
    self.assertEqual("&", settings.POST_DATA_PARAM_DELIMITER)

  def _declined(self, body, url):
    kept = (menu.options.url, menu.options.cookie, settings.INJECTION_LEVEL, list(settings.TESTABLE_PARAMETERS_LIST), list(settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST))
    menu.options.url, menu.options.cookie, settings.INJECTION_LEVEL = url, None, 1
    del settings.TESTABLE_PARAMETERS_LIST[:], settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST[:]
    try:
      return parameters.do_POST_check(body, "POST")
    finally:
      menu.options.url, menu.options.cookie, settings.INJECTION_LEVEL, settings.TESTABLE_PARAMETERS_LIST[:], settings.CUSTOM_INJECTION_MARKER_PARAMETERS_LIST[:] = kept

  def test_a_declined_body_leaves_the_url_parameters_to_test(self):
    for body in ('{"addr":"1"}', '<r><addr>1</addr></r>', self.GRAPHQL):
      try:
        found = self._declined(body, "http://h.example/x.php?q=x")
      except SystemExit:
        self.fail("a declined body ended the run with URL parameters left")
      self.assertEqual([], found)

  def test_a_declined_body_with_no_other_place_still_ends_the_run(self):
    with self.assertRaises(SystemExit):
      self._declined('{"addr":"1"}', "http://h.example/x.php")

  def test_an_accepted_multipart_body_is_still_cut_at_its_parts(self):
    self.answer = "y"
    parameters.configure_post_data_format(self.MULTIPART, "POST")
    self.assertTrue(settings.IS_MULTIPART)
    self.assertEqual("", settings.POST_DATA_PARAM_DELIMITER)

  def test_a_declined_json_or_xml_body_keeps_the_plain_delimiter(self):
    for body in ('{"a":"x=1","b":"y=2"}', '<?xml version="1.0"?>\n<r a="1">\n<x>1</x>\n</r>'):
      settings.IS_JSON = settings.IS_XML = False
      settings.POST_DATA_PARAM_DELIMITER = "&"
      parameters.configure_post_data_format(body, "POST")
      self.assertFalse(settings.IS_JSON or settings.IS_XML)
      self.assertEqual("&", settings.POST_DATA_PARAM_DELIMITER)

  def test_a_declined_json_body_is_sent_as_written(self):
    self.assertEqual("{'x':'a=b'}", parameters.configure_post_data_format("{'x':'a=b'}", "POST"))

  def test_the_question_is_asked_once_for_a_declined_body(self):
    for _ in range(3):
      parameters.configure_post_data_format('{"a":"x=1"}', "POST")
    self.assertEqual(1, parameters.checks.process_data.call_count)

  def test_an_accepted_json_body_is_still_cut_at_its_members(self):
    self.answer = "y"
    self.assertEqual('{"x":"a=b"}', parameters.configure_post_data_format("{'x':'a=b'}", "POST"))
    self.assertTrue(settings.IS_JSON)
    self.assertEqual(",", settings.POST_DATA_PARAM_DELIMITER)

  def test_a_declined_xml_body_is_one_value_from_its_first_equals(self):
    body = '<?xml version="1.0"?>\n<r a="1">\n<x b="2">1</x>\n</r>'
    menu.options.data = body
    found = parameters.do_POST_check(body, "POST")
    self.assertEqual(body + settings.INJECT_TAG, found)
    self.assertEqual("<?xml version", parameters.vuln_POST_param(found, "http://h/"))
    self.assertEqual(body.split("=", 1)[1], settings.TESTABLE_VALUE)

  def test_a_pair_over_several_lines_is_tagged_at_its_end(self):
    body = "a=1\nb=2&c=3"
    menu.options.data = body
    found = parameters.do_POST_check(body, "POST")
    self.assertEqual(["a=1\nb=2" + settings.INJECT_TAG + "&c=3", "a=1\nb=2&c=3" + settings.INJECT_TAG], found)
    self.assertEqual("a", parameters.vuln_POST_param(found[0], "http://h/"))
