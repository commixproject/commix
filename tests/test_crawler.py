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

import unittest

from src.utils import crawler
from src.utils import settings
from src.core.controller import checks
from src.core.requests import mining
from src.core.parse import cmdline as menu

SETTINGS_STATE = ("DEFAULT_CRAWLING_DEPTH", "SITEMAP_CHECK", "MULTI_TARGETS", "CRAWLING", "CRAWLED_URLS_NUM",
                  "CRAWLED_SKIPPED_URLS_NUM", "SKIPPED_OUT_OF_SCOPE", "VERBOSITY_LEVEL")
OPTIONS_STATE = ("crawldepth", "forms", "crawl_exclude", "scope", "mine_endpoints", "batch")

class _ASite(unittest.TestCase):
  """
  A site of pages held in memory, crawled the way a run crawls one, with every address asked for noted.
  """
  pages = {}

  def setUp(self):
    self._settings = dict((name, getattr(settings, name)) for name in SETTINGS_STATE)
    self._options = dict((name, getattr(menu.options, name, None)) for name in OPTIONS_STATE)
    self._saved = (settings.print_data_to_stdout, crawler.request, checks.process_page_content, mining.mine_endpoints)
    settings.print_data_to_stdout = lambda *args: None
    settings.DEFAULT_CRAWLING_DEPTH, settings.SITEMAP_CHECK, settings.MULTI_TARGETS = 1, False, False
    settings.CRAWLING, settings.CRAWLED_URLS_NUM, settings.CRAWLED_SKIPPED_URLS_NUM = True, 0, 0
    settings.SKIPPED_OUT_OF_SCOPE, settings.VERBOSITY_LEVEL = set(), 0
    menu.options.crawldepth, menu.options.forms, menu.options.crawl_exclude = 1, True, None
    menu.options.scope, menu.options.mine_endpoints, menu.options.batch = None, False, True
    self.requested = []
    def request(url, http_request_method):
      self.requested.append(url)
      return url if url in self.pages else None
    crawler.request = request
    checks.process_page_content = lambda response, action=None: self.pages.get(response, "")

  def tearDown(self):
    (settings.print_data_to_stdout, crawler.request, checks.process_page_content, mining.mine_endpoints) = self._saved
    for name, value in self._settings.items():
      setattr(settings, name, value)
    for name, value in self._options.items():
      setattr(menu.options, name, value)

  def _crawl(self, url="http://h/index.html", depth=1):
    menu.options.crawldepth = depth
    return crawler.crawler(url, 1, 1, settings.HTTPMETHOD.GET)

class AnOffSiteLinkIsNotFollowed(_ASite):
  """
  A link was followed wherever the target's host appeared in it, so one that only carried the host in
  its query was fetched and tested as well - and a dead one ended the run.
  """
  pages = {
    "http://h:8765/index.html": "<html><a href='p.php?id=1'>a</a><a href='http://evil.example/?next=h:8765'>b</a>"
                                "<form action='http://evil.example/h:8765/f.php'><input name='x' value='1'></form></html>",
  }

  def test_a_link_naming_the_host_elsewhere_is_left_alone(self):
    found = self._crawl("http://h:8765/index.html")
    self.assertEqual(["http://h:8765/p.php?id=1"], found)
    self.assertFalse([url for url in self.requested if "evil.example" in url])

  def test_the_same_host_is_the_same_whatever_way_it_is_written(self):
    self.assertTrue(crawler.same_host("http://h/a", "http://H:80/b"))
    self.assertTrue(crawler.same_host("https://h:443/a", "https://h/b"))
    self.assertFalse(crawler.same_host("http://h/a", "http://h:8080/b"))
    self.assertFalse(crawler.same_host("http://h/a", "http://h.evil.example/b"))
    self.assertFalse(crawler.same_host("http://h/a", "mailto:h"))

class EachCrawlDepthReachesOneLevelFurther(_ASite):
  """
  '--crawl=2' fetched what '--crawl=1' did, and every depth past it one level fewer than it named.
  """
  pages = {
    "http://h/index.html": "<html><a href='p1.php?a=1'>1</a></html>",
    "http://h/p1.php?a=1": "<html><a href='p2.php?b=1'>2</a></html>",
    "http://h/p2.php?b=1": "<html><a href='p3.php?c=1'>3</a></html>",
    "http://h/p3.php?c=1": "<html><a href='p4.php?d=1'>4</a></html>",
    "http://h/p4.php?d=1": "<html>end</html>",
  }

  def _fetched(self, depth):
    settings.DEFAULT_CRAWLING_DEPTH = 1
    self.requested = []
    self._crawl(depth=depth)
    return set(url for url in self.requested if url != "http://h/index.html")

  def test_each_depth_adds_the_next_page(self):
    self.assertEqual(set(["http://h/p1.php?a=1"]), self._fetched(1))
    self.assertEqual(set(["http://h/p1.php?a=1", "http://h/p2.php?b=1"]), self._fetched(2))
    self.assertEqual(set(["http://h/p1.php?a=1", "http://h/p2.php?b=1", "http://h/p3.php?c=1"]), self._fetched(3))

class TheStartPageIsAskedForOnce(_ASite):
  """
  The page a crawl starts from was asked for twice: once to see it answers, and again to read its links.
  """
  pages = {
    "http://h/index.html": "<html><a href='p.php?a=1'>1</a></html>",
  }

  def test_the_answer_it_gave_is_read_for_its_links(self):
    self.assertEqual(["http://h/p.php?a=1"], self._crawl())
    self.assertEqual(1, self.requested.count("http://h/index.html"))

class WhatASitemapNamesIsKept(_ASite):
  """
  The addresses a sitemap listed were thrown away at the end of the crawl, so '-x' always ended on
  "No usable links found" - and with '--crawl' it was looked for under the page the crawl started from.
  """
  pages = {
    "http://h/sitemap.xml": "<urlset><url><loc>http://h/s.php?id=1</loc></url></urlset>",
    "http://h/dir/index.html": "<html><a href='p.php?a=1'>1</a></html>",
  }

  def setUp(self):
    super(WhatASitemapNamesIsKept, self).setUp()
    settings.SITEMAP_CHECK = True

  def test_a_sitemap_given_on_its_own(self):
    self.assertEqual(["http://h/s.php?id=1"], self._crawl("http://h/sitemap.xml", depth=0))

  def test_a_sitemap_given_on_its_own_is_asked_for_once(self):
    self._crawl("http://h/sitemap.xml", depth=0)
    self.assertEqual(1, self.requested.count("http://h/sitemap.xml"))

  def test_the_sitemap_is_looked_for_at_the_root(self):
    crawler.init_global_vars()
    crawler.sitemap("http://h/dir/index.html", settings.HTTPMETHOD.GET)
    self.assertEqual(["http://h/sitemap.xml"], self.requested)

  def test_a_crawl_asked_for_adds_to_it(self):
    self.assertEqual(["http://h/s.php?id=1", "http://h/dir/p.php?a=1"], self._crawl("http://h/dir/index.html", depth=1))

class ALinkIsKeptAsItWasWritten(_ASite):
  """
  A link was percent-decoded before it was stored, so an escaped '&' or '/' in a value became a
  separator of its own and the parameters tested were not the ones the page links to.
  """
  pages = {
    "http://h/index.html": "<html><a href='s.php?q=a%26b&amp;x=%2Fetc'>s</a></html>",
  }

  def test_escapes_are_kept_and_entities_read(self):
    self.assertEqual(["http://h/s.php?q=a%26b&x=%2Fetc"], self._crawl())

  def test_the_same_on_a_page_with_no_anchor(self):
    self.pages = {"http://h/index.html": "<html><link href='s.php?q=a%26b&amp;x=%2Fetc'></html>"}
    self.assertEqual(["http://h/s.php?q=a%26b&x=%2Fetc"], self._crawl())

  def test_the_same_in_a_sitemap(self):
    self.pages = {"http://h/sitemap.xml": "<urlset><url><loc>http://h/s.php?q=a%26b&amp;x=%2Fetc</loc></url></urlset>"}
    settings.SITEMAP_CHECK = True
    self.assertEqual(["http://h/s.php?q=a%26b&x=%2Fetc"], self._crawl("http://h/sitemap.xml", depth=0))

class AFrameIsFollowedBesideAnAnchor(_ASite):
  """
  Frames and the rest of what a page names were read only where it had no anchor at all.
  """
  PAGE = ("<html><a href='a.php?id=1'>a</a><a href='a.php?id=1'>again</a><iframe src='frame.php?id=2'></iframe><frame src=\"f2.php?x=1&amp;y=2\">"
          "<img src='i.png?id=3'><script src='s.js?id=4'></script><link href='c.css?id=5'><script src='v?v=12'></script>"
          "<iframe src='http://evil.example/e.php?id=6'></iframe><iframe src='http://[bad/'></iframe><script>window.open('pop.php?id=7')</script>%s</html>")
  pages = {
    "http://h/index.html": PAGE % "",
    "http://h/noanchor.html": PAGE.replace("<a href='a.php?id=1'>a</a><a href='a.php?id=1'>again</a>", "") % "",
  }
  FOUND = ["http://h/frame.php?id=2", "http://h/f2.php?x=1&y=2", "http://h/pop.php?id=7"]

  def test_each_link_is_found_once_and_what_was_left_out_still_is(self):
    self.assertEqual(["http://h/a.php?id=1"] + self.FOUND, self._crawl())

  def test_a_frame_written_without_quotes(self):
    self.pages = {"http://h/index.html": "<html><a href=a.php?id=1>a</a><IFRAME SRC=frame.php?id=2></IFRAME><!-- <iframe src=old.php?id=3> --></html>"}
    self.assertEqual(["http://h/a.php?id=1", "http://h/frame.php?id=2"], self._crawl())

  def test_what_neither_is_an_anchor_nor_a_frame(self):
    self.pages = {"http://h/index.html": "<html><a href='a.php?id=1'>a</a><embed src='e.php?id=2'></html>"}
    self.assertEqual(["http://h/a.php?id=1", "http://h/e.php?id=2"], self._crawl())

  def test_the_same_without_an_anchor(self):
    self.assertEqual(self.FOUND, self._crawl("http://h/noanchor.html"))

  def test_what_is_excluded_or_out_of_scope_is_left_out(self):
    menu.options.crawl_exclude = "frame"
    self.assertNotIn("http://h/frame.php?id=2", self._crawl())
    menu.options.crawl_exclude, menu.options.scope = None, "frame"
    self.assertEqual(["http://h/frame.php?id=2"], self._crawl())

class ARelativeLinkIsResolvedAgainstTheBaseAPageNames(_ASite):
  """
  A page naming a '<base>' had its links and forms looked for beside the page instead.
  """
  BODY = "<a href='rel.php?id=1'>a</a><a href='/abs.php?id=2'>b</a><form action='f.php' method='post'><input name='x' value='1'></form><form method='post'><input name='y' value='1'></form></html>"
  pages = {
    "http://h/dir/base.html": "<html><head><base href='/app/'></head>" + BODY,
    "http://h/dir/full.html": "<html><head><base target='_top'><base href='http://h/app/x.html'></head>" + BODY,
    "http://h/dir/other.html": "<html><head><base href='http://evil.example/app/'></head>" + BODY,
    "http://h/dir/bad.html": "<html><head><base href='http://[bad/'></head>" + BODY,
    "http://h/dir/none.html": "<html>" + BODY,
    "http://h/dir/deep.html": "<html><a href='../up/x.php'>c</a>" + BODY,
    "http://h/dir/comment.html": "<html><!-- <base href='/app/'> -->" + BODY,
  }

  def _found(self, name):
    del crawler.crawled_forms[:]
    links = self._crawl("http://h/dir/" + name)
    return links, [action for action, _ in crawler.crawled_forms]

  def test_links_and_forms_follow_it(self):
    for name in ("base.html", "full.html"):
      self.assertEqual((["http://h/app/rel.php?id=1", "http://h/abs.php?id=2"], ["http://h/app/f.php", "http://h/dir/" + name]), self._found(name))

  def test_one_that_is_missing_unusable_or_on_another_host_does_not_count(self):
    for name in ("other.html", "bad.html", "none.html", "comment.html"):
      self.assertEqual((["http://h/dir/rel.php?id=1", "http://h/abs.php?id=2"], ["http://h/dir/f.php", "http://h/dir/" + name]), self._found(name))

  def test_an_anchor_is_not_taken_for_a_base(self):
    self.assertEqual((["http://h/up/x.php", "http://h/dir/rel.php?id=1", "http://h/abs.php?id=2"], ["http://h/dir/f.php", "http://h/dir/deep.html"]), self._found("deep.html"))

  def test_scripts_are_looked_for_there_and_never_on_another_host(self):
    asked = []
    mining.mine_endpoints = lambda url, content, http_request_method: asked.append(url) or []
    menu.options.mine_endpoints = True
    self._crawl("http://h/dir/base.html")
    self.assertEqual("http://h/app/", asked[0])
    del asked[:]
    menu.options.scope = "evil|//h/"
    self._crawl("http://h/dir/other.html")
    self.assertEqual("http://h/dir/other.html", asked[0])
    self.assertFalse([_ for _ in asked if "evil" in _])

class CrawlExcludeAppliesToEveryLinkFound(_ASite):
  """
  '--crawl-exclude' was only read for links, so a form's action and an endpoint mined from a script
  that it named were fetched and tested all the same.
  """
  pages = {
    "http://h/index.html": "<html><a href='p.php?a=1'>p</a>"
                           "<form action='/logout.php' method='get'><input name='x' value='1'></form>"
                           "<form action='/logout.php' method='post'><input name='y' value='1'></form>"
                           "<form action='/keep.php' method='post'><input name='z' value='1'></form></html>",
  }

  def test_a_form_action(self):
    menu.options.crawl_exclude = "logout"
    found = self._crawl()
    self.assertEqual(["http://h/p.php?a=1"], found)
    self.assertEqual([("http://h/keep.php", "z=1")], crawler.crawled_forms)
    self.assertFalse([url for url in self.requested if "logout" in url])

  def test_a_form_action_out_of_scope(self):
    menu.options.scope = r"p\.php|keep"
    self._crawl()
    self.assertEqual([("http://h/keep.php", "z=1")], crawler.crawled_forms)

  def test_a_mined_endpoint(self):
    menu.options.crawl_exclude, menu.options.mine_endpoints = "logout", True
    mining.mine_endpoints = lambda url, content, http_request_method: ["http://h/api/logout?u=1", "http://h/api/x?u=1"]
    found = self._crawl()
    self.assertIn("http://h/api/x?u=1", found)
    self.assertNotIn("http://h/api/logout?u=1", found)

class ASitemapIsHeldToWhatALinkIsHeldTo(_ASite):
  """
  Once kept, what a sitemap names is tested - so it is held to the same site, '--scope' and
  '--crawl-exclude' as a link a page carries, or an address on another host listed there is scanned.
  """
  pages = {
    "http://h/sitemap.xml": "<urlset>"
                            "<url><loc>http://h/s.php?id=1</loc></url>"
                            "<url><loc>http://evil.example/x.php?id=1</loc></url>"
                            "<url><loc>http://h.evil.example/y.php?id=1</loc></url>"
                            "<url><loc>http://h/logout.php?id=1</loc></url>"
                            "<url><loc>http://evil.example/sitemap2.xml</loc></url>"
                            "</urlset>",
  }

  def setUp(self):
    super(ASitemapIsHeldToWhatALinkIsHeldTo, self).setUp()
    settings.SITEMAP_CHECK = True

  def test_an_address_on_another_host_is_not_kept(self):
    self.assertEqual(["http://h/s.php?id=1", "http://h/logout.php?id=1"], self._crawl("http://h/sitemap.xml", depth=0))

  def test_a_nested_sitemap_on_another_host_is_not_requested(self):
    self._crawl("http://h/sitemap.xml", depth=0)
    self.assertEqual([], [_ for _ in self.requested if not _.startswith("http://h/")])

  def test_crawl_exclude_leaves_one_out(self):
    menu.options.crawl_exclude = "logout"
    self.assertEqual(["http://h/s.php?id=1"], self._crawl("http://h/sitemap.xml", depth=0))

  def test_scope_leaves_one_out(self):
    menu.options.scope = r"s\.php"
    self.assertEqual(["http://h/s.php?id=1"], self._crawl("http://h/sitemap.xml", depth=0))

class _ASitemap(_ASite):
  def setUp(self):
    super(_ASitemap, self).setUp()
    settings.SITEMAP_CHECK = True

class ACommentedOutEntryIsNotListed(_ASitemap):
  """
  An entry a sitemap has commented out is not one the site lists.
  """
  pages = {"http://h/sitemap.xml": "<urlset><url><loc>http://h/s.php?id=1</loc></url>"
                                   "<!-- <url><loc>http://h/old.php?id=1</loc></url> --></urlset>"}

  def test_a_commented_out_loc_is_not_harvested(self):
    self.assertEqual(["http://h/s.php?id=1"], self._crawl("http://h/sitemap.xml", depth=0))

class TheSitemapGivenIsTheOneRead(_ASitemap):
  """
  A sitemap named with '-x' is read from where it was named, whatever its name ends in.
  """
  pages = {"http://h/map.php": "<urlset><url><loc>http://h/s.php?id=1</loc></url></urlset>"}

  def setUp(self):
    super(TheSitemapGivenIsTheOneRead, self).setUp()
    self._sitemap_url = menu.options.sitemap_url
    menu.options.sitemap_url = "http://h/map.php"

  def tearDown(self):
    menu.options.sitemap_url = self._sitemap_url
    super(TheSitemapGivenIsTheOneRead, self).tearDown()

  def test_a_sitemap_not_ending_in_xml_is_read_as_given(self):
    self.assertEqual(["http://h/s.php?id=1"], self._crawl("http://h/map.php", depth=0))
    self.assertNotIn("http://h/sitemap.xml", self.requested)

class AFormIsSentWithTheButtonItIsSubmittedThrough(_ASite):
  """
  A handler that asks for its button (e.g. "isset($_POST['Submit'])") runs nothing for a form sent without it.
  """
  FIELD = '<input name="a" value="1">'
  CASES = (('<input type="submit" name="Submit" value="Go">', "a=1&Submit=Go"),
           ('<button name="go" value="1">Go</button>', "a=1&go=1"),
           ('<button type="submit" name="go">Go</button>', "a=1&go="),
           ('<input type="submit" name="s" value="Go &amp; see+">', "a=1&s=Go%20%26%20see%2B"),
           ('<input type="image" name="i" src="x">', "a=1&i.x=1&i.y=1"),
           ('<input type="image" name="i" value="v">', "a=1&i.x=1&i.y=1&i=v"),
           # Only the first one is what the form is submitted through.
           ('<input type="submit" name="save" value="1"><input type="submit" name="delete" value="1">', "a=1&save=1"),
           ('<input type="submit" value="Go"><input type="submit" name="delete" value="1">', "a=1"),
           ('<input type="submit" name="save" value="1" disabled><input type="submit" name="delete" value="1">', "a=1"),
           # Neither of these submits anything.
           ('<button type="button" name="x" value="1">x</button>', "a=1"),
           ('<input type="button" name="x" value="1"><input type="reset" name="r" value="1">', "a=1"))

  def _form(self, controls, method="post"):
    self.pages = {"http://h/index.html": '<html><form action="/p" method="' + method + '">' + controls + "</form></html>"}
    found = self._crawl()
    return crawler.crawled_forms, found

  def test_a_posted_form_carries_it(self):
    for controls, expected in self.CASES:
      with self.subTest(controls=controls):
        self.assertEqual([("http://h/p", expected)], self._form(self.FIELD + controls)[0])

  def test_a_form_sent_in_the_query_carries_it(self):
    for controls, expected in self.CASES:
      with self.subTest(controls=controls):
        self.assertIn("http://h/p?" + expected, self._form(self.FIELD + controls, "get")[1])

  def test_the_order_of_the_form_is_kept(self):
    self.assertEqual([("http://h/p", "s=1&a=1")], self._form('<input type="submit" name="s" value="1">' + self.FIELD)[0])

  def test_a_form_of_buttons_alone_is_not_a_target(self):
    form = crawler.BeautifulSoup('<form><input type="submit" name="logout" value="1"></form>')("form")[0]
    self.assertEqual([], crawler.extract_form_params(form))

class MinedNamesAreJoinedByTheRunsDelimiter(unittest.TestCase):
  """
  Names tried as parameters follow the query with the delimiter the run was given.
  """
  def setUp(self):
    self._delimiter = settings.URL_PARAM_DELIMITER
    settings.URL_PARAM_DELIMITER = ";"

  def tearDown(self):
    settings.URL_PARAM_DELIMITER = self._delimiter

  def test_the_names_follow_the_query_with_its_own_delimiter(self):
    url = mining._with("http://h/?a=1;b=2", ["debug", "cmd"])
    self.assertEqual(3, url.partition("?")[2].count(";"))
    self.assertNotIn("&", url)

if __name__ == '__main__':
  unittest.main()

# eof
