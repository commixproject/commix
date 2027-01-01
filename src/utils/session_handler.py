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
import time
import base64
import json
import sqlite3
import hashlib
import contextlib
from src.core.parse import cmdline as menu
from src.utils import settings
from src.core.controller import checks
from src.thirdparty.six.moves import urllib as _urllib

"""
A value of a captured request holding bytes that are no text is stored as those bytes, and read back as it was.
"""
class _SessionCursor(sqlite3.Cursor):
  def execute(self, query, params=()):
    params = [_.encode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if isinstance(_, str) and re.search(settings.RAW_BYTE_REGEX, _) else _ for _ in params]
    return sqlite3.Cursor.execute(self, query, params)

class _SessionDatabase(sqlite3.Connection):
  def cursor(self, factory=_SessionCursor):
    return sqlite3.Connection.cursor(self, factory)

  def execute(self, query, params=()):
    return self.cursor().execute(query, params)

def _session_row(cursor, row):
  return tuple(_.decode(settings.DEFAULT_CODEC, errors=settings.RAW_BYTE_HANDLER) if isinstance(_, bytes) else _ for _ in row)

"""
Open the session DB and always close it; retry after recreating a deleted directory.
"""
_SECURED_SESSION_FILES = set()

@contextlib.contextmanager
def _session_connection(session_file=None):
  if session_file is None:
    session_file = settings.SESSION_FILE
  conn = None
  last_err = None
  for attempt in range(5):
    try:
      session_dir = os.path.dirname(session_file)
      if session_dir and not os.path.isdir(session_dir):
        os.makedirs(session_dir, exist_ok=True)
      conn = sqlite3.connect(session_file, timeout=10, factory=_SessionDatabase)
      conn.row_factory = _session_row
      # The session holds cookies and credentials, so it is the owner's alone - set once per file.
      if session_file not in _SECURED_SESSION_FILES:
        _SECURED_SESSION_FILES.add(session_file)
        try:
          os.chmod(session_file, 0o600)
        except OSError:
          pass
      break
    except sqlite3.OperationalError as err:
      last_err = err
      time.sleep(0.3 * (attempt + 1))
  if conn is None:
    raise last_err
  try:
    yield conn
  finally:
    conn.close()

"""
Split the URL and return only the base part without any query parameters.
"""
def split_url(url):
  return url.split("?")[0]

"""
The address a stored row was written with, up to its query, as SQL says it.

Which is how a resumed run matches a stored point: the value under test is stood in for by a
placeholder made fresh every run, so the full address differs from one run to the next for the very
same point.
"""
URL_UP_TO_QUERY = "CASE WHEN instr(url, '?') > 0 THEN substr(url, 1, instr(url, '?') - 1) ELSE url END"

"""
Check whether the given table exists in the session database.
"""
def table_exists(conn, table):
  return conn.execute("SELECT name FROM sqlite_master WHERE name = ? AND type = 'table';", (table,)).fetchone() is not None

"""
Return SHA1 hash of the given text (UTF-8 encoded).
Used for obfuscating hostnames in SQLite table names.
"""
def sha1_hash(text):
  return hashlib.sha1(text.encode('utf-8')).hexdigest()

"""
How a stored row is matched to a URL: the address without its query string, letter for letter - so a
row kept for '/abc' is not handed back for '/a', nor one kept for '/App' for '/app'.
"""
def url_match(url):
  return "(" + URL_UP_TO_QUERY + " = ?)", (split_url(url),)

"""
Restore a value the session stored, unless this run was given one of its own on the command line -
what the user asked for now outranks what a previous run happened to be using.
"""
def restore_option(stored, applied, label, placeholder=None):
  # Written as 'False' by a run that had none, in a session from before that was stored as empty.
  if not stored or stored in ("None", "False"):
    return None
  # A value the previous run shortened to a placeholder of its own is that same value, written the
  # way that run was sending it. The difference is commix's own doing, so there is nothing to report
  # and nothing to restore: what was given now stands.
  if placeholder and placeholder in stored:
    return None
  # What was stored carries the marker saying where the injection point is, and what is given now
  # does not - so the two are compared by what they hold rather than by how they are written.
  if applied and checks.remove_tags(applied) != checks.remove_tags(stored):
    warn_msg = ("The stored session was found using the " + label + " '" + checks.remove_tags(stored) + "', which differs "
                "from the one provided now ('" + applied + "'). Keeping the one provided now.")
    say_once_about_session(warn_msg)
    return None
  return stored

"""
Said once for the run.

Every technique that resumes reads the same stored row back, so a single fact about that session
would otherwise be reported once per technique - four times over for a target that resumed four.
"""
def say_once_about_session(warn_msg):
  if warn_msg in settings.REPLAY_NOTICES_SAID:
    return
  settings.REPLAY_NOTICES_SAID.add(warn_msg)
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
A stored value as it is shown: the middle of a long run of characters is left out, as the cookies the
target hands back are shown elsewhere in the run - what a session holds can be a login, and the
terminal it is printed on is kept, copied and screen-shared.
"""
def masked_session_value(value):
  return re.sub(r"(=[^=;&]{10}[^=;&])[^=;&]+([^=;&]{10})", r"\g<1>...\g<2>", checks.remove_tags(value))

"""
Said once for the run, as a plain notice rather than a warning: a value put back that the run was
not given is nothing to be concerned about, only to know.
"""
def say_once_that_a_stored_value_is_used(label, stored):
  info_msg = "Resuming " + label + " '" + masked_session_value(stored) + "' from stored session."
  if info_msg in settings.REPLAY_NOTICES_SAID:
    return
  settings.REPLAY_NOTICES_SAID.add(info_msg)
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Say when a stored finding was made with something other than what this run was given.

These are the values a replay cannot honour: the stored payload was built around them, so the one
given now would only appear to be in use. Announced and then left alone, rather than applied.
"""
def announce_replay_conflict(stored, applied, label, switch):
  if not applied or str(applied) == str(stored):
    return
  warn_msg = ("The stored session was found using the " + label + " '" + str(stored) + "', which "
              "differs from the '" + switch + "' value provided now ('" + str(applied) + "'). "
              "Using the stored value to replay this technique consistently.")
  say_once_about_session(warn_msg)

"""
How a stored technique is selected today: the technique letter it is reached by, and whether it
reaches the evaluation sink. What was stored as its own technique letter is now a sink reached by
one of the others, so a finding kept under the old spelling still resumes under the new one.
"""
def technique_selection(technique_info, injection_type=None):
  if technique_info == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    return settings.EVAL_CAPABLE_TECHNIQUES[0], True
  # Which sink was found is the stored type's to say: every other technique reaches either one.
  return technique_letter(technique_info), stored_injection_type(injection_type) in settings.EVAL_INJECTION_TYPES

"""
The type a stored finding is read back as: a spelling this version no longer writes is mapped to
the one that replaced it, so an older session reports what this run would have reported itself.
"""
def stored_injection_type(injection_type):
  return settings.LEGACY_INJECTION_TYPES.get(injection_type, injection_type)

"""
Map stored technique names to their "--technique" menu letters.
"""
def technique_letter(technique_info):
  technique_info = settings.LEGACY_TECHNIQUE_NAMES.get(technique_info, technique_info)
  if technique_info == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
    return technique_info.split()[2][0]
  if technique_info == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    return settings.INJECTION_TECHNIQUE.FILE_BASED[0]
  if technique_info in (settings.INJECTION_TECHNIQUE.RESULTS_BASED, settings.INJECTION_TECHNIQUE.BOOLEAN_BASED, settings.INJECTION_TECHNIQUE.TIME_BASED, settings.INJECTION_TECHNIQUE.FILE_BASED, settings.INJECTION_TECHNIQUE.OOB):
    return technique_info[0]
  return None

"""
Extract the host from a full URL string.
Example: from 'http://example.com/path' returns 'example.com'
"""
def get_host_from_url(url):
  # The site the address names, as the one name however it was written: case, credentials in front of it, a default port and a query straight after it do not make another.
  parsed = _urllib.parse.urlparse(url if "//" in url else "//" + url)
  host = (parsed.hostname or "").lower()
  if not host:
    return url.split("//", 1)[-1].split("/", 1)[0]
  if ":" in host:
    host = "[" + host + "]"
  try:
    port = parsed.port
  except ValueError:
    port = None
  if port and port != {"http": 80, "https": 443}.get(parsed.scheme.lower()):
    host += ":" + str(port)
  return host

"""
Generate a SQLite table name based on the SHA1 hash of the URL's host.
This prevents leaking raw hostnames in session files and ensures
safe table names (hex digits only).
"""
def table_name(url):
  host = get_host_from_url(url)
  # The layout stamp is hashed in with the host, so a table left by an earlier layout is not found.
  hashed_host = sha1_hash(host + "|" + settings.SESSION_MILESTONE_VALUE)
  # Prefix 'session_' to identify session-related tables
  return "session_" + hashed_host

"""
Handle the scenario where the user requests to ignore any stored session data.
Logs debug or warning messages depending on session file presence.
"""
def ignore():
  if os.path.isfile(settings.SESSION_FILE):
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Ignoring the stored session from the session file due to '--ignore-session' switch."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
  else:
    if settings.VERBOSITY_LEVEL != 0:
      warn_msg = "Skipping ignoring the stored session, as the session file does not exist."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Remove all stored session data by dropping every table in the session database file.
Logs progress and errors appropriately.
"""
def flush():
  if os.path.isfile(settings.SESSION_FILE):
    if settings.VERBOSITY_LEVEL != 0:
      debug_msg = "Flushing the stored session from the session file."
      settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
    try:
      with _session_connection() as conn:
        tables = [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for table in tables:
          conn.execute("DROP TABLE IF EXISTS " + table)
        conn.commit()
    except (sqlite3.OperationalError, sqlite3.DatabaseError) as err_msg:
      # A file that cannot be read as a session holds nothing to keep: removed, a new one is started in its place.
      try:
        os.remove(settings.SESSION_FILE)
        _SECURED_SESSION_FILES.discard(settings.SESSION_FILE)
        warn_msg = "The session file ('" + settings.SESSION_FILE + "') could not be read (" + str(err_msg) + "), so it was removed and a new one is started."
        settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
      except OSError:
        err_msg = "Unable to flush the session file. " + str(err_msg)
        settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  else:
    if settings.VERBOSITY_LEVEL != 0:
      warn_msg = "Skipping flushing the stored session, as the session file does not exist."
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

"""
Take back the records of findings that were written and then discarded as false positives, so that a
later run does not resume what this one rejected.

Only those rows: an address answering to several parameters or techniques keeps the ones that stood.
The stand-in recorded for a parameter goes with its last finding, as it is recorded with its first.
"""
def discard_injection_points(url, http_request_method, points, after_row=None):
  # A run that ignores the session still writes its findings there, so it takes back what it rejects.
  if not os.path.isfile(settings.SESSION_FILE):
    return
  emptied = []
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return
      clause, url_params = url_match(url)
      _ensure_place(conn, table)
      in_place, place_params = place_clause()
      # Given a row to start after, only what was written since then is taken back.
      since, since_params = (" AND rowid > ?", (after_row,)) if after_row is not None else ("", ())
      for point in points:
        technique, vuln_parameter = point[0], point[2] or ""
        conn.execute("DELETE FROM \"" + table + "\" WHERE " + clause + " AND technique = ? AND vuln_parameter = ? AND http_request_method = ?" + in_place + since + ";",
                     url_params + (str(technique), str(vuln_parameter), str(http_request_method)) + place_params + since_params)
        left = conn.execute("SELECT 1 FROM \"" + table + "\" WHERE " + clause + " AND vuln_parameter = ? AND http_request_method = ?" + in_place + " LIMIT 1;",
                            url_params + (str(vuln_parameter), str(http_request_method)) + place_params).fetchone()
        if left is None and vuln_parameter not in emptied:
          emptied.append(vuln_parameter)
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return
  for vuln_parameter in emptied:
    clear_testable_value_status(url, vuln_parameter, http_request_method)

"""
The last injection point row written for the target, so what a pass writes after it can be told apart.
"""
def last_point_row(url):
  if not os.path.isfile(settings.SESSION_FILE):
    return 0
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return 0
      return conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM \"" + table + "\";").fetchone()[0]
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return 0

"""
Remove every injection point record but the one a resumed run would use, for each address,
technique and place a point was found at.

Grouped by the address up to its query rather than by the whole of it. The value under test is
stood in for by a placeholder made fresh every run, so the whole of it differs from one run to the
next for the same point: grouped on that, every row was a group of its own and this removed
nothing, leaving the table a row longer after every run that found the same point again.

The latest is kept rather than the earliest. A resumed run reads these rows in order and keeps the
last of them, so that is the one it was already using - and it is the only one whose stored payload
was built with the options this session was given, an older row carrying whatever the run that
wrote it had been given instead.
"""
def clear(url):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"

      # Nothing to clear if the table hasn't been created yet.
      if conn.execute("SELECT name FROM sqlite_master WHERE name = ? AND type = 'table';", (table,)).fetchone() is None:
        return

      # The same name in the address and in the body are two points, which the address up to its query does not tell apart; command and code injection found through one technique are two findings.
      _ensure_place(conn, table)
      _ensure_columns(conn, table, (("injection_type", "VARCHAR"),))
      query = ("SELECT MAX(id) FROM \"" + table + "\" GROUP BY " + URL_UP_TO_QUERY +
               ", technique, injection_type, vuln_parameter, http_header, http_request_method, place;")
      cursor = conn.execute(query)

      # Collect the ids to keep as strings
      latest_ids = [str(row[0]) for row in cursor.fetchall()]

      # If no records found, nothing more to do
      if not latest_ids:
        return

      # Create a comma-separated string of ids to keep
      ids_to_keep = ",".join(latest_ids)

      # Delete all records that do NOT have an id in the earliest_ids list
      delete_query = "DELETE FROM \"" + table + "\" WHERE id NOT IN (" + ids_to_keep + ");"
      conn.execute(delete_query)
      conn.commit()

  except sqlite3.OperationalError as err_msg:
    # Log SQLite operational errors critically
    settings.print_data_to_stdout(settings.print_critical_msg("SQLite error: " + str(err_msg)))
  except Exception as e:
    # Log any other unexpected errors critically
    settings.print_data_to_stdout(settings.print_critical_msg("Error in clear(): " + str(e)))

"""
Add any column a stored table was written before, so an older session file takes a newer row.
"""
def _ensure_columns(conn, table, columns):
  existing = set(row[1] for row in conn.execute("PRAGMA table_info(\"" + table + "\");"))
  for name, declaration in columns:
    if name not in existing:
      conn.execute("ALTER TABLE \"" + table + "\" ADD COLUMN " + name + " " + declaration + ";")

"""
Where a stored point was found, for a row that does not record it: a cookie or a header names itself
in it, and a parameter is the address's where the address carries the marker, else the body's.
"""
def derived_place(url, http_header):
  if http_header:
    if http_header == settings.COOKIE.lower():
      return settings.COOKIE
    for place in (settings.USER_AGENT, settings.REFERER, settings.HOST):
      if http_header.split("#")[0] == place.lower():
        return place
    return settings.CUSTOM_HEADER_PLACE
  return settings.HTTPMETHOD.GET if settings.INJECT_TAG in str(url or "") else settings.HTTPMETHOD.POST

"""
Add the place to a table of stored points, filled in for the rows written before it was recorded, so
every lookup can match on it.
"""
def _ensure_place(conn, table):
  _ensure_columns(conn, table, (("place", "VARCHAR DEFAULT ''"),))
  rows = conn.execute("SELECT rowid, url, http_header FROM \"" + table + "\" WHERE place IS NULL OR place = '';").fetchall()
  for rowid, url, http_header in rows:
    conn.execute("UPDATE \"" + table + "\" SET place = ? WHERE rowid = ?;", (derived_place(url, http_header), rowid))
  if rows:
    conn.commit()

"""
The condition that keeps a lookup to the place being tested, where one is known.
"""
def place_clause(place=None, unrecorded=False):
  place = settings.INJECTION_PLACE if place is None else place
  if not place:
    return "", ()
  # A row from before the place was recorded holds nothing to tell it by, so it answers to any place.
  if unrecorded:
    return " AND (place = ? OR place = '')", (str(place),)
  return " AND place = ?", (str(place),)

"""
Store details of a successful injection point into the session database.
Includes various metadata such as technique, payload, timing, vulnerability status, HTTP method, headers, and cookies.
"""
def _stored_tmp_path(technique):
  # A finding that fell back to a temporary directory has to record which one, or the resumed run
  # has no name for the file its stored payload reads back.
  if technique == settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED:
    return menu.options.tmp_path or settings.TMP_PATH or ""
  return menu.options.tmp_path or ""

def import_injection_points(url, technique, injection_type, filename, separator, shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_request_method, url_time_response, timesec, exec_time, output_length, is_vulnerable):
  
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"

      # Create the table if it does not exist
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" "
                   "(id INTEGER PRIMARY KEY, url VARCHAR, technique VARCHAR, injection_type VARCHAR, separator VARCHAR, "
                   "shell VARCHAR, vuln_parameter VARCHAR, prefix VARCHAR, suffix VARCHAR, "
                   "TAG VARCHAR, interpreter VARCHAR, payload VARCHAR, http_header VARCHAR, http_request_method VARCHAR, url_time_response INTEGER, "
                   "timesec INTEGER, exec_time INTEGER, output_length INTEGER, is_vulnerable VARCHAR, data VARCHAR, cookie VARCHAR, tamper VARCHAR, "
                   "target_os VARCHAR, file_deleted VARCHAR DEFAULT '', web_root VARCHAR DEFAULT '', tmp_path VARCHAR DEFAULT '', "
                   "second_url VARCHAR DEFAULT '', second_req VARCHAR DEFAULT '', csrf_token VARCHAR DEFAULT '', "
                   "csrf_url VARCHAR DEFAULT '', csrf_method VARCHAR DEFAULT '', csrf_data VARCHAR DEFAULT '', "
                   "value_encoding VARCHAR DEFAULT '', value_replaced VARCHAR DEFAULT '', tamper_state VARCHAR DEFAULT '', place VARCHAR DEFAULT '', "
                   "eval_language VARCHAR DEFAULT '');")

      # The options a stored payload was made with, for a session file that predates them.
      _ensure_columns(conn, table, (("second_url", "VARCHAR DEFAULT ''"), ("second_req", "VARCHAR DEFAULT ''"), ("csrf_token", "VARCHAR DEFAULT ''"),
                                    ("csrf_url", "VARCHAR DEFAULT ''"), ("csrf_method", "VARCHAR DEFAULT ''"), ("csrf_data", "VARCHAR DEFAULT ''"),
                                    ("value_encoding", "VARCHAR DEFAULT ''"), ("value_replaced", "VARCHAR DEFAULT ''"),
                                    ("tamper_state", "VARCHAR DEFAULT ''")))
      _ensure_place(conn, table)
      # The language a code sink was found in, for a session file that predates it.
      _ensure_columns(conn, table, (("eval_language", "VARCHAR DEFAULT ''"),))

      # Check if an exact matching record already exists to avoid duplicates
      query_check = ("SELECT 1 FROM \"" + table + "\" WHERE url = ? AND technique = ? AND injection_type = ? AND separator = ? AND "
                     "shell = ? AND vuln_parameter = ? AND prefix = ? AND suffix = ? AND TAG = ? AND interpreter = ? AND payload = ? AND "
                     "http_header = ? AND http_request_method = ? AND url_time_response = ? AND timesec = ? AND exec_time = ? AND "
                     "output_length = ? AND is_vulnerable = ? AND data = ? AND cookie = ? AND tamper = ? AND target_os = ? AND web_root = ? AND tmp_path = ? AND "
                     "second_url = ? AND second_req = ? AND csrf_token = ? AND csrf_url = ? AND csrf_method = ? AND csrf_data = ? AND value_encoding = ? AND value_replaced = ? AND tamper_state = ? AND place = ? AND eval_language = ? LIMIT 1;")

      params = (str(url), str(technique), str(injection_type), str(separator), str(shell), str(vuln_parameter or ""),
                str(prefix), str(suffix), str(TAG), str(interpreter), str(payload), str(settings.HTTP_HEADER),
                str(http_request_method), int(url_time_response), int(timesec), int(exec_time),
                int(output_length), str(is_vulnerable), str(menu.options.data or ""), str(menu.options.cookie or ""),
                str(menu.options.tamper or ""), str(settings.TARGET_OS), str(settings.WEB_ROOT or ""), str(_stored_tmp_path(technique)),
                str(menu.options.second_url or ""), str(menu.options.second_req or ""), str(settings.CSRF_TOKEN_ORIGINAL or ""),
                str(menu.options.csrf_url or ""), str(menu.options.csrf_method or ""), str(menu.options.csrf_data or ""),
                json.dumps(settings.VALUE_ENCODING) if settings.VALUE_ENCODING else "", "1" if settings.REPLACE_VALUE else "",
                checks.finding_tamper_state(), str(settings.INJECTION_PLACE or derived_place(url, settings.HTTP_HEADER)),
                settings.EVAL_GRAMMAR.NAME if stored_injection_type(injection_type) in settings.EVAL_INJECTION_TYPES else "")

      if settings.BASE64_PADDING in params[0]:
        params = (params[0].replace(settings.BASE64_PADDING, _urllib.parse.quote(settings.BASE64_PADDING)),) + params[1:]

      cursor = conn.execute(query_check, params)

      # Insert new record only if no identical record exists
      if cursor.fetchone() is None:
        conn.execute("INSERT INTO \"" + table + "\" (url, technique, injection_type, separator, "
                     "shell, vuln_parameter, prefix, suffix, TAG, interpreter, payload, http_header, http_request_method, "
                     "url_time_response, timesec, exec_time, output_length, is_vulnerable, data, cookie, tamper, target_os, web_root, tmp_path, "
                     "second_url, second_req, csrf_token, csrf_url, csrf_method, csrf_data, value_encoding, value_replaced, tamper_state, place, eval_language) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", params)
        conn.commit()

    # Found by writing its output file, which no deletion recorded by an earlier run covers.
    mark_file_written(url, technique, vuln_parameter, http_request_method)

    # Any stand-in for the parameter's value is recorded with the finding rather than before it, so
    # the two cannot disagree on a replay: a run that dropped the value, confirmed nothing and put
    # it back arrives here un-optimised, and the row is cleared instead of outliving its refusal.
    if vuln_parameter:
      if settings.TESTABLE_VALUE_OPTIMIZED and settings.TESTABLE_VALUE:
        import_testable_value_status(url, vuln_parameter, http_request_method, settings.TESTABLE_VALUE)
      else:
        clear_testable_value_status(url, vuln_parameter, http_request_method)

    # Mark injection checker as True to indicate session contains injection data
    if not settings.INJECTION_CHECKER:
      settings.INJECTION_CHECKER = True

  except sqlite3.OperationalError as err_msg:
    err_msg = str(err_msg)[:1].upper() + str(err_msg)[1:] + "."
    err_msg += " Re-run with switch '--flush-session'."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    checks.quit(filename, url, hard_exit=False)

  except sqlite3.DatabaseError:
    checks.error_loading_session_file()

"""
All stored shellshock findings for this URL, one (header, payload) pair per header - resumes everything at once, mirroring the core engine's LOAD_SESSION behavior instead of the technique-letter-keyed model the other 4 techniques use.
"""
def get_all_stored_shellshock(url, http_request_method):
  found = []
  if menu.options.ignore_session or menu.options.flush_session:
    return found
  try:
    table = table_name(url) + "_ip"
    with _session_connection() as conn:
      if not table_exists(conn, table):
        return found
      clause, url_params = url_match(url)
      query = ("SELECT http_header, payload FROM \"" + table + "\" WHERE " + clause + " AND "
               "technique = ? AND http_request_method = ?;")
      cursor = conn.execute(query, url_params + (settings.SHELLSHOCK_TECHNIQUE, http_request_method))
      found = [(row[0], row[1]) for row in cursor.fetchall()]
    return found
  except Exception:
    return found

"""
Whether this URL already has any stored shellshock finding, regardless of header - skips re-asking to test for it.
"""
def has_stored_shellshock(url):
  if menu.options.ignore_session or menu.options.flush_session:
    return False
  try:
    table = table_name(url) + "_ip"
    with _session_connection() as conn:
      if not table_exists(conn, table):
        return False
      clause, url_params = url_match(url)
      query = "SELECT 1 FROM \"" + table + "\" WHERE " + clause + " AND technique = ? LIMIT 1;"
      cursor = conn.execute(query, url_params + (settings.SHELLSHOCK_TECHNIQUE,))
      return cursor.fetchone() is not None
  except Exception:
    return False

"""
Retrieve a summary string of all unique injection techniques that have been successfully applied
and stored in the session for the given URL.
"""
def applied_techniques(url, http_request_method, check_parameter=None, place=None):
  techniques = []
  code_sink_stored = False
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if table_exists(conn, table):
        clause, url_params = url_match(url)
        _ensure_place(conn, table)
        # Narrowed by the parameter's own place along with its name, as a parameter's findings are.
        in_place, place_params = place_clause(place) if check_parameter is not None else ("", ())
        query = "SELECT technique, vuln_parameter, http_header FROM \"" + table + "\" WHERE " + clause + " AND http_request_method = ?" + in_place + ";"
        cursor = conn.execute(query, url_params + (http_request_method,) + place_params).fetchall()
        for session in cursor:
          # What one parameter was found injectable through says nothing about another one's.
          if check_parameter is not None and check_parameter not in session[1:3]:
            continue
          technique_info = session[0]
          letter = technique_letter(technique_info)
          # Only a letter '--technique' takes narrows the run; out-of-band is reached through its own switch.
          if letter and letter in settings.AVAILABLE_TECHNIQUES:
            techniques.append(letter)
          elif settings.LEGACY_TECHNIQUE_NAMES.get(technique_info, technique_info) == settings.INJECTION_TECHNIQUE.DYNAMIC_CODE:
            code_sink_stored = True
        # The code sink's results-based technique is asked for by the letter of the results-based one - its own is not
        # a letter '--technique' takes - so beside other narrowed techniques it must be named, or the run drops it.
        # Alone it narrows nothing, as before: every technique stays selected.
        if techniques and code_sink_stored:
          techniques.append(settings.INJECTION_TECHNIQUE.RESULTS_BASED[0])
        techniques = list(set(techniques))
        techniques = "".join(str(x) for x in techniques)
    return techniques
  except Exception:
    settings.LOAD_SESSION = None
    return techniques

"""
Retrieve the injection level stored in the session for the given URL, considering HTTP headers or cookies.
Returns the default injection level if no stored data is found.
"""
def applied_levels(url, http_request_method):
  level = settings.DEFAULT_INJECTION_LEVEL
  # A session set aside is not read for its level either, as it is not for the target's system.
  if menu.options.ignore_session or menu.options.flush_session:
    return level
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if table_exists(conn, table):
        clause, url_params = url_match(url)
        query = "SELECT http_header, is_vulnerable FROM \"" + table + "\" WHERE " + clause + " AND http_request_method = ?;"
        cursor = conn.execute(query, url_params + (http_request_method,)).fetchall()
        # The highest any stored point was reached at, since testing there covers the ones below it.
        for session in cursor:
          http_header = session[0]
          if http_header:
            if http_header == settings.COOKIE.lower():
              stored_level = settings.COOKIE_INJECTION_LEVEL
            else:
              stored_level = settings.HTTP_HEADER_INJECTION_LEVEL
          elif str(session[1]).isdigit():
            stored_level = int(session[1])
          else:
            stored_level = settings.DEFAULT_INJECTION_LEVEL
          level = max(level, stored_level)
    return level
  except Exception:
    settings.LOAD_SESSION = None
    return level


"""
Where the session file for this URL would live - settings.SESSION_FILE isn't set this early.
"""
def compute_expected_session_file(url):
  if menu.options.session_file:
    return menu.options.session_file
  output_dir = menu.options.output_dir or settings.OUTPUT_DIR
  host = _urllib.parse.urlparse(url).netloc.replace(":", "_")
  return os.path.join(output_dir, host, "session.db")

"""
Cheap, coarse (no parameter match yet) check for any stored injection point for this (host, method).
"""
def has_any_stored_technique(url, http_request_method):
  if menu.options.ignore_session or menu.options.flush_session:
    return False
  session_file = compute_expected_session_file(url)
  if not os.path.isfile(session_file):
    return False
  try:
    with _session_connection(session_file) as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return False
      cursor = conn.cursor()
      clause, url_params = url_match(url)
      columns = set(row[1] for row in conn.execute("PRAGMA table_info(\"" + table + "\");"))
      with_language = "eval_language" in columns
      query = "SELECT technique, injection_type" + (", eval_language" if with_language else "") + " FROM \"" + table + "\" WHERE " + clause + " AND http_request_method = ?;"
      cursor.execute(query, url_params + (http_request_method,))
      for row in cursor.fetchall():
        letter, eval_sink = technique_selection(row[0], row[1])
        if not letter:
          continue
        # A code sink whose language was stored is resumed in it where '--eval' names none, so it counts as chosen then.
        if eval_sink and not menu.options.eval_sink and with_language and row[2] in settings.SUPPORTED_EVAL_LANGUAGES:
          if len(menu.options.tech) == 0 or letter in menu.options.tech:
            return True
        elif checks.technique_selected(letter, eval_sink):
          return True
      return False
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return False

"""
Find a stored injection point matching the URL, parameter, and HTTP method, then restore its settings.
"""
def check_stored_injection_points(url, check_parameter, http_request_method, place=None):
  try:
    found = False
    vuln_parameter = check_parameter
    session_url = url
    table = table_name(url) + "_ip"

    # Ensure table name is safe (only alphanumeric + underscore)
    if not table.isidentifier():
      raise ValueError("Unsafe table name")

    with _session_connection() as conn:
      # Check if the table exists
      if not table_exists(conn, table):
        settings.LOAD_SESSION = None
        return url, check_parameter

      cursor = conn.cursor()

      # Fetch stored sessions for matching URL, in the place being tested: one of the same name elsewhere is another point.
      _ensure_place(conn, table)
      in_place, place_params = place_clause(place)
      base_url = split_url(url)
      query = "SELECT * FROM \"" + table + "\" WHERE (" + URL_UP_TO_QUERY + " = ?)" + in_place + ";"
      cursor.execute(query, (base_url,) + place_params)
      sessions = cursor.fetchall()

      for session in sessions:
        technique_info = session[2]
        vuln_param = session[6]
        http_header = session[12]
        stored_method = session[13]

        # A stored point only applies to the exact parameter/method being tested.
        if check_parameter not in (vuln_param, http_header) or stored_method != http_request_method:
          continue

        technique, technique_is_eval = technique_selection(technique_info, session[3])

        if technique and checks.technique_selected(technique, technique_is_eval):
          found = True
          # Prefer more specific vulnerable parameter (e.g. HTTP header), if available
          vuln_parameter = vuln_param or http_header
          # The address the finding was made on, but with what the query holds today - a token or a session
          # value written into it last time is stale by now, and is not the stored point's to replay.
          session_url = current_with_stored_point(session[1], url)

          cookie = restore_option(session[20] if len(session) > 20 else None, settings.USER_APPLIED_COOKIE, "cookie")
          if cookie:
            # Remembered before it is replaced, so the next parameter is given back what this run was given.
            checks.remember_before_replay(menu.options, "cookie")
            if settings.INJECT_TAG in cookie:
              checks.remember_before_replay(settings, "COOKIE_INJECTION")
              settings.COOKIE_INJECTION = True
            menu.options.cookie = cookie

    if found:
      settings.LOAD_SESSION = True
      settings.INJECTION_CHECKER = True
      # Said where it happens, as the '--ignore-session' switch says the opposite where it happens.
      if settings.VERBOSITY_LEVEL != 0:
        debug_msg = "Resuming the injection point for '" + str(vuln_parameter) + "' from the stored session."
        settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))
      if not settings.MULTI_TARGETS and vuln_parameter not in settings.TESTABLE_PARAMETERS_LIST:
        settings.TESTABLE_PARAMETERS_LIST.append(vuln_parameter)
      return session_url, vuln_parameter

    settings.LOAD_SESSION = False
    return url, check_parameter

  except Exception:
    settings.LOAD_SESSION = None
    return url, check_parameter


"""
The language a stored code sink of this parameter was found in, where one of its findings is a technique this run tests.
"""
def stored_eval_language(url, check_parameter, http_request_method, place=None, unless_command=False):
  language, command = None, False
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return None
      _ensure_place(conn, table)
      columns = set(row[1] for row in conn.execute("PRAGMA table_info(\"" + table + "\");"))
      if "eval_language" not in columns:
        return None
      in_place, place_params = place_clause(place)
      base_url = split_url(url)
      query = "SELECT technique, injection_type, vuln_parameter, http_header, eval_language FROM \"" + table + "\" WHERE (" + URL_UP_TO_QUERY + " = ?) AND http_request_method = ?" + in_place + ";"
      for technique, injection_type, vuln_parameter, http_header, stored in conn.execute(query, (base_url, http_request_method) + place_params).fetchall():
        if check_parameter not in (vuln_parameter, http_header):
          continue
        letter, letter_is_eval = technique_selection(technique, injection_type)
        if letter_is_eval and (len(menu.options.tech) == 0 or letter in menu.options.tech) and stored in settings.SUPPORTED_EVAL_LANGUAGES:
          language = language or stored
        elif not letter_is_eval and letter and (bool(menu.options.oob) if letter == settings.OOB_TECHNIQUE_LETTER else len(menu.options.tech) == 0 or letter in menu.options.tech):
          command = True
  except Exception:
    pass
  # Where a command injection finding is kept for the parameter too, a run not naming '--eval' resumes that one.
  return None if unless_command and command else language

"""
Fetch all stored injection points in one query, keyed by technique.
"""
def load_stored_techniques(url, check_parameter, http_request_method, place=None):
  stored = {}
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return stored

      cursor = conn.cursor()
      _ensure_place(conn, table)
      in_place, place_params = place_clause(place)
      base_url = split_url(url)
      query = "SELECT * FROM \"" + table + "\" WHERE (" + URL_UP_TO_QUERY + " = ?) AND http_request_method = ?" + in_place + ";"
      cursor.execute(query, (base_url, http_request_method) + place_params)

      for session in cursor.fetchall():
        row = session[1:]
        technique, vuln_parameter, http_header = row[1], row[5], row[11]
        letter, letter_is_eval = technique_selection(technique, row[2])
        if check_parameter not in (vuln_parameter, http_header) or not letter:
          continue
        # A technique this run was not asked to test is not resumed, nor reported as resumed.
        if not checks.technique_selected(letter, letter_is_eval):
          continue
        # Kept under the name this version knows it by, which is the name the order below is written
        # in and the name everything that looks one up asks by: filed under the one the session was
        # written with, a row from before a rename passed every check above and was then dropped by
        # that order, leaving a point reported as resumed with nothing to resume it from.
        stored[settings.LEGACY_TECHNIQUE_NAMES.get(technique, technique)] = row
    return {_: stored[_] for _ in settings.TECHNIQUE_ORDER if _ in stored}
  except Exception:
    return stored

"""
Raised by 'apply_stored_technique()' when an explicit '--web-root' conflicts with the one the
stored file-based technique was found with - its own stored payload has that old path written
into it, so honoring the new one while replaying the old payload verbatim would send the two
different directories in the same request. The stored technique is dropped (forcing it to be
found fresh, consistent with the path just given) rather than silently overriding either one.
"""
class StoredWebRootConflict(Exception):
  pass

"""
Restore stored technique state and resume without querying the database again.
"""
def apply_stored_technique(row, current_url=None):
  (url, technique, injection_type, separator, shell, vuln_parameter, prefix, suffix,
   TAG, interpreter, payload, http_header, http_request_method, url_time_response,
   timesec, exec_time, output_length, is_vulnerable, data, cookie) = row[:20]
  injection_type = stored_injection_type(injection_type)
  # Read the same way the injection type above is: a session written under the older name names the
  # same technique, and what is handed back is compared against the name this version uses.
  technique = settings.LEGACY_TECHNIQUE_NAMES.get(technique, technique)
  # Older sessions (pre-tamper-column) won't have this field - default to "".
  tamper = row[20] if len(row) > 20 else ""
  # Older sessions (pre-target_os-column) won't have this field either.
  target_os = row[21] if len(row) > 21 else None
  # Nor will they have the document root the stored payload writes into, or the temporary
  # directory a finding that fell back to one used.
  web_root = row[23] if len(row) > 23 else None
  tmp_path = row[24] if len(row) > 24 else None
  # Nor the options that say where the result of this payload is read from - without them the
  # payload is replayed into a target that answers it with nothing, and says nothing about why.
  second_url = row[25] if len(row) > 25 else None
  second_req = row[26] if len(row) > 26 else None
  csrf_token = row[27] if len(row) > 27 else None
  csrf_url = row[28] if len(row) > 28 else None
  csrf_method = row[29] if len(row) > 29 else None
  csrf_data = row[30] if len(row) > 30 else None
  value_encoding = row[31] if len(row) > 31 else None
  # Whether the finding was made with the value replaced, which the replay has to repeat to be asked the same way.
  value_replaced = row[32] if len(row) > 32 else None
  # The tamper state it was made with, which a session written before it was recorded does not hold.
  tamper_state = row[33] if len(row) > 33 else None

  if http_header:
    checks.remember_before_replay(settings, "HTTP_HEADER")
    settings.HTTP_HEADER = http_header
  # The short stand-in the previous run put in place of the parameter's own value, if it used one.
  placeholder = check_stored_testable_value(url, vuln_parameter, http_request_method)
  cookie = restore_option(cookie, settings.USER_APPLIED_COOKIE, "cookie", placeholder)
  if cookie:
    # Applied without having been asked for: said, so a cookie that has gone stale is not a mystery.
    if not settings.USER_APPLIED_COOKIE:
      say_once_that_a_stored_value_is_used("cookie", cookie)
    checks.remember_before_replay(menu.options, "cookie")
    menu.options.cookie = cookie
  data = restore_option(data, settings.USER_APPLIED_DATA, "POST data", placeholder)
  if data:
    if not settings.USER_APPLIED_DATA:
      say_once_that_a_stored_value_is_used("POST data", data)
    checks.remember_before_replay(settings, "IGNORE_USER_DEFINED_POST_DATA")
    checks.remember_before_replay(menu.options, "data")
    settings.IGNORE_USER_DEFINED_POST_DATA = False
    menu.options.data = data
  if settings.INJECTION_LEVEL != is_vulnerable:
    checks.remember_before_replay(settings, "INJECTION_LEVEL")
    settings.INJECTION_LEVEL = int(is_vulnerable)
  if tamper:
    if menu.options.tamper and menu.options.tamper != tamper:
      warn_msg = ("The stored session was found using tamper script(s) '" + tamper + "', "
                  "which differs from the '--tamper' value provided now ('" + menu.options.tamper +
                  "'). Using the stored value to replay this technique consistently.")
      say_once_about_session(warn_msg)
    checks.remember_before_replay(menu.options, "tamper")
    menu.options.tamper = tamper
  if target_os and target_os != "None":
    # What the two mean rather than how each was written: '--os' takes both spellings of the family
    # and leaves them as given, while the stored value is the one the rest of the code compares
    # against - so 'unix-like' read as differing from a stored 'unix', and the run was warned about
    # a conflict between two names for the same system.
    applied_os = settings.OS.WINDOWS if (menu.options.os or "").lower() == settings.OS.WINDOWS else settings.OS.UNIX
    if menu.options.os and applied_os != target_os.lower():
      warn_msg = ("The stored session was found against target OS '" + target_os.title() + "', "
                  "which differs from the '--os' value provided now ('" + menu.options.os.title() +
                  "'). Using the stored value to replay this technique consistently.")
      settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
    # Stored as text, restored as one of the two values the rest of the code compares against.
    checks.remember_before_replay(settings, "TARGET_OS")
    settings.TARGET_OS = settings.OS.WINDOWS if target_os.lower() == settings.OS.WINDOWS else settings.OS.UNIX
  if web_root and web_root != "None":
    # The stored payload writes to the document root it was found with, spelled out inside it - an
    # explicit '--web-root' naming a different one cannot be honored by replaying that payload
    # verbatim, so the stored technique is dropped instead of either value silently losing to the
    # other; it is found again fresh, against the directory just given.
    # Compared as directories, since the root given and the one stored differ in a trailing separator alone.
    if settings.USER_APPLIED_WEB_ROOT and checks.normalize_target_dir(str(menu.options.web_root)) != checks.normalize_target_dir(str(web_root)):
      warn_msg = ("The stored session was found using the document root '" + web_root + "', which "
                  "differs from the '--web-root' value provided now ('" + str(menu.options.web_root) +
                  "'). Forcing a fresh detection of the file-based technique to use it.")
      say_once_about_session(warn_msg)
      settings.STORED_TECHNIQUES.pop(technique, None)
      raise StoredWebRootConflict()
    checks.remember_before_replay(settings, "WEB_ROOT")
    settings.WEB_ROOT = web_root
  for stored, applied_name, label, switch in ((second_url, "second_url", "second-order URL", "--second-url"),
                                             (second_req, "second_req", "second-order request file", "--second-req"),
                                             (csrf_token, "csrf_token", "anti-CSRF token parameter", "--csrf-token")):
    if not stored or stored == "None":
      continue
    applied = getattr(menu.options, applied_name)
    if applied and str(applied) != str(stored):
      announce_replay_conflict(stored, applied, label, switch)
    elif not applied:
      info_msg = "The stored finding was made with the " + label + " '" + str(stored) + "', which is put back for this run."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    checks.remember_before_replay(menu.options, applied_name)
    setattr(menu.options, applied_name, stored)

  # Where the token was read from, which a restored token name is of little use without.
  if csrf_url and csrf_url != "None":
    if menu.options.csrf_url and menu.options.csrf_url != csrf_url:
      announce_replay_conflict(csrf_url, menu.options.csrf_url, "anti-CSRF token page", "--csrf-url")
    elif not menu.options.csrf_url:
      info_msg = "The stored finding was made with the anti-CSRF token page '" + str(csrf_url) + "'"
      if csrf_method and csrf_method != "None":
        info_msg += " (" + str(csrf_method).upper() + (" '" + str(csrf_data) + "'" if csrf_data and csrf_data != "None" else "") + ")"
      info_msg += ", which is put back for this run."
      settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    for name in ("csrf_url", "csrf_method", "csrf_data"):
      checks.remember_before_replay(menu.options, name)
    menu.options.csrf_url = csrf_url
    if csrf_method and csrf_method != "None":
      menu.options.csrf_method = csrf_method
    if csrf_data and csrf_data != "None":
      menu.options.csrf_data = csrf_data

  """
  How the parameter carried its value when the finding was made, put back before the finding is
  replayed: a value written in something and answered as it stands is a value the target refuses.
  """
  if value_encoding and value_encoding != "None":
    try:
      settings.VALUE_ENCODING = json.loads(value_encoding)
    except Exception:
      settings.VALUE_ENCODING = None
  # A session written before the column existed says nothing either way, so it is left as it was.
  if value_replaced is not None:
    checks.remember_before_replay(settings, "REPLACE_VALUE")
    settings.REPLACE_VALUE = value_replaced == "1"
  settings.STORED_TAMPER_STATE = None
  if tamper_state:
    try:
      settings.STORED_TAMPER_STATE = json.loads(tamper_state)
    except ValueError:
      pass

  # Read back the way it was given, so what the token is looked up by is what it was found with.
  if csrf_token and csrf_token != "None":
    for name in ("CSRF_TOKEN", "CSRF_TOKEN_ORIGINAL"):
      checks.remember_before_replay(settings, name)
    checks.set_anticsrf_token(csrf_token)
  if second_req and second_req != "None" and os.path.isfile(second_req):
    from src.core.parse import request as request_parser
    checks.remember_before_replay(settings, "SECOND_ORDER_REQUEST")
    settings.SECOND_ORDER_REQUEST = request_parser.parse_single_request(second_req, "second-order")

  if tmp_path and tmp_path != "None":
    # Likewise the temporary directory, for a finding that fell back to one.
    if settings.USER_APPLIED_TMP_PATH:
      announce_replay_conflict(tmp_path, menu.options.tmp_path, "temporary directory", "--tmp-path")
    checks.remember_before_replay(menu.options, "tmp_path")
    menu.options.tmp_path = tmp_path
  """
  The interpreter and the delay are stored as they were used, and the replay below is handed both.
  Neither is taken from the command line again, so a run asking for something else is told so.
  """
  if settings.USER_APPLIED_INTERPRETER:
    announce_replay_conflict(interpreter or "none", menu.options.interpreter, "interpreter", "--interpreter")
  if settings.USER_APPLIED_TIMESEC and timesec:
    announce_replay_conflict(timesec, int(menu.options.timesec), "delay", "--time-sec")

  return (current_with_stored_point(url, current_url), technique, injection_type, separator, shell, vuln_parameter, prefix, suffix,
          TAG, interpreter, payload, http_request_method, url_time_response, timesec,
          exec_time, output_length, is_vulnerable)

"""
The address a stored finding is replayed on: the one given now, carrying the stored finding's own
marked parameter - what the finding was made with. Any other value in the query is the run's to
choose, and a token or session value written into it last time is stale by now.
"""
def current_with_stored_point(stored_url, current_url):
  tag = settings.INJECT_TAG
  if not current_url:
    return stored_url
  # A finding made in the body, a cookie or a header has no marked parameter in the address to carry
  # over - the address is simply the one given now, with whatever it holds today. Unless this one is
  # marked where the stored one was not, which would move the injection point.
  if tag not in stored_url:
    return stored_url if tag in current_url else current_url
  if "?" not in current_url:
    return stored_url
  stored = re.search(r"[?&]([^&=?#]+)=([^&#]*" + re.escape(tag) + r"[^&#]*)", stored_url)
  if not stored:
    return stored_url
  name, pair_value = stored.group(1), stored.group(2)
  pattern = r"([?&]" + re.escape(name) + r"=)[^&#]*"
  if not re.search(pattern, current_url):
    return stored_url
  return re.sub(pattern, lambda match: match.group(1) + pair_value, current_url, count=1)

"""
Check whether the output file for a stored technique has already been deleted from the target.
"""
def check_file_deleted(url, technique, vuln_parameter, http_request_method):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return False
      cursor = conn.cursor()
      clause, url_params = url_match(url)
      _ensure_place(conn, table)
      in_place, place_params = place_clause()
      query = ("SELECT file_deleted FROM \"" + table + "\" WHERE " + clause + " AND technique = ? AND "
               "(vuln_parameter = ? OR http_header = ?) AND http_request_method = ?" + in_place + " LIMIT 1;")
      cursor.execute(query, url_params + (technique, vuln_parameter, vuln_parameter, http_request_method) + place_params)
      row = cursor.fetchone()
      return bool(row and row[0])
  except Exception:
    return False

"""
Persist that the output file for a stored technique has been deleted from the target.
"""
def mark_file_deleted(url, technique, vuln_parameter, http_request_method, deleted=True):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_ip"
      if not table_exists(conn, table):
        return
      clause, url_params = url_match(url)
      _ensure_place(conn, table)
      in_place, place_params = place_clause()
      conn.execute("UPDATE \"" + table + "\" SET file_deleted = ? WHERE " + clause + " AND technique = ? AND "
                   "(vuln_parameter = ? OR http_header = ?) AND http_request_method = ?" + in_place + ";",
                   ("1" if deleted else "",) + url_params + (technique, vuln_parameter, vuln_parameter, http_request_method) + place_params)
      conn.commit()
  except Exception:
    pass

"""
Forget that the output file for a stored technique was deleted, once a payload has written it again.
"""
def mark_file_written(url, technique, vuln_parameter, http_request_method):
  if technique in (settings.INJECTION_TECHNIQUE.FILE_BASED, settings.INJECTION_TECHNIQUE.TEMP_FILE_BASED):
    mark_file_deleted(url, technique, vuln_parameter, http_request_method, deleted=False)

"""
Store the output of a successfully executed command for a given URL and vulnerable parameter in the session database.
Command and output are base64-encoded for storage.
"""
def store_cmd(url, cmd, shell, vuln_parameter):
  if all(type(_) is str for _ in (url, cmd, shell, vuln_parameter)):
    try:
      with _session_connection() as conn:
        table = table_name(url) + "_ir"
        conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" "
                     "(cmd VARCHAR, output VARCHAR, vuln_parameter VARCHAR, url VARCHAR DEFAULT '', place VARCHAR DEFAULT '');")
        # The address the output came back from, which the table was keyed without - named for the
        # host alone, one page's answers were handed back as another's.
        _ensure_columns(conn, table, (("url", "VARCHAR DEFAULT ''"), ("place", "VARCHAR DEFAULT ''")))
        in_place, place_params = place_clause(unrecorded=True)
        encoded_cmd = base64.b64encode(cmd.encode(settings.DEFAULT_CODEC)).decode()
        # One row per command and place, the way the tables holding a single fact about the target
        # already keep one. Inserted without this, a command asked again on a later run left its
        # answer beside the one before it rather than in its place: the read takes the last row, so
        # the answer was right and the table grew by a row for every repeat all the same.
        conn.execute("DELETE FROM \"" + table + "\" WHERE cmd = ? AND vuln_parameter = ? AND url = ?" + in_place + ";",
                     (encoded_cmd, vuln_parameter, split_url(url)) + place_params)
        conn.execute("INSERT INTO \"" + table + "\" (cmd, output, vuln_parameter, url, place) VALUES (?, ?, ?, ?, ?)",
                     (encoded_cmd,
                      base64.b64encode(shell.encode(settings.DEFAULT_CODEC)).decode(),
                      vuln_parameter, split_url(url), str(settings.INJECTION_PLACE or "")))
        conn.commit()
    except (sqlite3.OperationalError, sqlite3.DatabaseError) as err_msg:
      settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    except (TypeError, AttributeError):
      pass


"""
Retrieve the stored output of a previously executed command from the session database, decoding it back to a string.
Returns None if no stored output is found.
"""
def export_stored_cmd(url, cmd, vuln_parameter):
  try:
    output = None
    with _session_connection() as conn:
      table = table_name(url) + "_ir"
      encoded_cmd = base64.b64encode(cmd.encode(settings.DEFAULT_CODEC)).decode()
      # Matched on the address and the place too: one host's pages, or one place's parameter, are not one another's answers.
      _ensure_columns(conn, table, (("place", "VARCHAR DEFAULT ''"),))
      in_place, place_params = place_clause(unrecorded=True)
      # The place's own answer is read last, so it is the one kept over one recorded without a place.
      query = "SELECT output FROM \"" + table + "\" WHERE cmd = ? AND vuln_parameter = ? AND url = ?" + in_place + " ORDER BY place != '';"
      cursor = conn.execute(query, (encoded_cmd, vuln_parameter, split_url(url)) + place_params).fetchall()
    for session in cursor:
      output = base64.b64decode(session[0])
    try:
      return output.decode(settings.DEFAULT_CODEC)
    except AttributeError:
      return output
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass


"""
Store whether the target was found to be WAF/IPS-protected, so a resumed
session against the same target doesn't need to redo the heuristic probe.
"""
def import_waf_status(url, waf_enabled):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_waf"
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" (waf_enabled VARCHAR);")
      # Whether the user agreed to answer it, kept with it, so a resumed run is not asked again.
      _ensure_columns(conn, table, (("evasion_consent", "VARCHAR"),))
      conn.execute("DELETE FROM \"" + table + "\";")
      conn.execute("INSERT INTO \"" + table + "\" (waf_enabled, evasion_consent) VALUES (?, ?)", (str(waf_enabled), str(settings.WAF_EVASION_CONSENT)))
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

# Drop that result, so the next target on the host is asked for itself.
def forget_waf_status(url):
  if menu.options.ignore_session or not url:
    return
  try:
    with _session_connection() as conn:
      conn.execute("DROP TABLE IF EXISTS \"" + table_name(url) + "_waf\";")
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

"""
Retrieve a previously stored WAF/IPS detection result for the given target, with the evasion consent
stored beside it. Returns None if nothing is stored yet.
"""
def check_stored_waf_status(url, session_file=None):
  # Read before the run has a session of its own, so a file that is not there is not made by asking.
  if session_file is not None and not os.path.isfile(session_file):
    return None
  try:
    with _session_connection(session_file) as conn:
      table = table_name(url) + "_waf"
      if not table_exists(conn, table):
        return None
      _ensure_columns(conn, table, (("evasion_consent", "VARCHAR"),))
      row = conn.execute("SELECT waf_enabled, evasion_consent FROM \"" + table + "\" LIMIT 1;").fetchone()
      return (row[0] == "True", {"True": True, "False": False}.get(row[1])) if row else None
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return None

"""
Restore a WAF/IPS finding from a previous session, before testing starts. True where one was stored.
"""
def restore_waf_status(url, session_file=None):
  # A run that asked for no heuristics gets none, cached or otherwise: what is restored here was
  # learned by a heuristic probe, and it goes on to decide how the tamper scripts behave.
  if menu.options.skip_waf or menu.options.ignore_session or menu.options.flush_session \
     or menu.options.skip_heuristics:
    return False
  stored = check_stored_waf_status(url, session_file)
  if stored is None:
    return False
  if not settings.WAF_ENABLED and stored[0]:
    settings.WAF_ENABLED = True
    info_msg = "Previous session heuristics detected that the target is protected by some kind of WAF/IPS."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if settings.WAF_EVASION_CONSENT is None:
    settings.WAF_EVASION_CONSENT = stored[1]
  return True

"""
Keep what the protection check of this run found, so a later run against the target need not send it again.
"""
def store_waf_status(url):
  # A target that refuses every request has answered nothing about a protection.
  if menu.options.skip_waf or menu.options.ignore_session or str(settings.ORDINARY_ERROR_CODE) in settings.WAF_BLOCK_HTTP_CODES:
    return
  import_waf_status(url, settings.WAF_ENABLED)

"""
Store the operating system the target answered as, so a later run against it does not have to work
that out again - kept for the same reason the WAF/IPS finding above is.
"""
def import_target_os(url, target_os):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_os"
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" (target_os VARCHAR);")
      conn.execute("DELETE FROM \"" + table + "\";")
      conn.execute("INSERT INTO \"" + table + "\" (target_os) VALUES (?)", (str(target_os),))
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

"""
Retrieve the operating system stored for this target. Returns None where nothing is stored yet.
"""
def check_stored_target_os(url):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_os"
      if not table_exists(conn, table):
        return None
      row = conn.execute("SELECT target_os FROM \"" + table + "\" LIMIT 1;").fetchone()
      return row[0] if row else None
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return None

"""
Restore a stored operating system before testing starts, so the shell that answered last time is
the one tested for first rather than being asked about again.
"""
def restore_target_os(url):
  if menu.options.ignore_session or menu.options.flush_session or menu.options.os or menu.options.skip_heuristics:
    return
  if settings.IDENTIFIED_TARGET_OS:
    return
  stored = check_stored_target_os(url)
  if not stored or stored == "None":
    return
  settings.TARGET_OS = settings.OS.WINDOWS if stored.lower() == settings.OS.WINDOWS else settings.OS.UNIX
  settings.IDENTIFIED_TARGET_OS = True
  settings.OS_IDENTIFICATION_PENDING = False
  info_msg = "Previous session identified the target operating system as '"
  info_msg += ("Windows" if settings.TARGET_OS == settings.OS.WINDOWS else "Unix-like") + "'."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))

"""
Store the hardware platform the target answered with, in a table of its own - an existing session's
'_os' table would not gain a column, so the two are kept apart.
"""
def import_target_arch(url, target_arch):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_arch"
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" (target_arch VARCHAR);")
      conn.execute("DELETE FROM \"" + table + "\";")
      conn.execute("INSERT INTO \"" + table + "\" (target_arch) VALUES (?)", (str(target_arch),))
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

"""
Retrieve the hardware platform stored for this target. Returns None where nothing is stored yet.
"""
def check_stored_target_arch(url):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_arch"
      if not table_exists(conn, table):
        return None
      row = conn.execute("SELECT target_arch FROM \"" + table + "\" LIMIT 1;").fetchone()
      return row[0] if row else None
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return None

"""
Restore a stored hardware platform, so what the target already answered is not asked for again.
"""
def restore_target_arch(url):
  if menu.options.ignore_session or menu.options.flush_session:
    return
  if settings.TARGET_ARCH:
    return
  stored = check_stored_target_arch(url)
  if stored and stored != "None":
    settings.TARGET_ARCH = stored

"""
Store a confirmed testable-value placeholder, so a resumed session can reuse
it instead of re-probing whether the parameter's real value is required.
"""
def import_testable_value_status(url, vuln_parameter, http_request_method, placeholder):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_tv"
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" (vuln_parameter VARCHAR, http_request_method VARCHAR, placeholder VARCHAR, place VARCHAR DEFAULT '');")
      # Kept per place, as the finding it goes with is.
      _ensure_columns(conn, table, (("place", "VARCHAR DEFAULT ''"),))
      in_place, place_params = place_clause(unrecorded=True)
      conn.execute("DELETE FROM \"" + table + "\" WHERE vuln_parameter = ? AND http_request_method = ?" + in_place + ";", (vuln_parameter, http_request_method) + place_params)
      conn.execute("INSERT INTO \"" + table + "\" (vuln_parameter, http_request_method, placeholder, place) VALUES (?, ?, ?, ?)", (vuln_parameter, http_request_method, placeholder, str(settings.INJECTION_PLACE or "")))
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

"""
Forget a stand-in recorded for this parameter, where the point was found with its own value
instead - the two cannot both describe the same finding.
"""
def clear_testable_value_status(url, vuln_parameter, http_request_method):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_tv"
      if not table_exists(conn, table):
        return
      _ensure_columns(conn, table, (("place", "VARCHAR DEFAULT ''"),))
      in_place, place_params = place_clause(unrecorded=True)
      conn.execute("DELETE FROM \"" + table + "\" WHERE vuln_parameter = ? AND http_request_method = ?" + in_place + ";", (vuln_parameter, http_request_method) + place_params)
      conn.commit()
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

"""
Retrieve a previously confirmed testable-value placeholder. Returns None if nothing is stored.
"""
def check_stored_testable_value(url, vuln_parameter, http_request_method):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_tv"
      if not table_exists(conn, table):
        return None
      _ensure_columns(conn, table, (("place", "VARCHAR DEFAULT ''"),))
      in_place, place_params = place_clause(unrecorded=True)
      # The place's own stand-in first, over one recorded without a place.
      row = conn.execute("SELECT placeholder FROM \"" + table + "\" WHERE vuln_parameter = ? AND http_request_method = ?" + in_place + " ORDER BY place = '';", (vuln_parameter, http_request_method) + place_params).fetchone()
      return row[0] if row else None
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    return None

"""
The value a request carries in front of the tag. A form ends it at its own delimiters; a JSON, XML or
multipart body has its own structure there too, so it ends at the value the parameter was read as.
"""
def _carried_value(text, placeholder):
  match = re.search(r'([^&=]*)' + re.escape(settings.INJECT_TAG), text)
  if not match:
    return None
  carried = match.group(1)
  if settings.IS_JSON or settings.IS_XML or settings.IS_MULTIPART:
    for value in (placeholder, settings.TESTABLE_VALUE):
      if value is not None and carried.endswith(value):
        return value
  return carried

"""
Re-apply the stored placeholder to URL/data/prefix; the stored prefix still has the original value.
"""
def reapply_testable_value(url, vuln_parameter, http_request_method, prefix=None):
  placeholder = check_stored_testable_value(url, vuln_parameter, http_request_method)
  if not placeholder:
    return (url, prefix) if prefix is not None else url
  # What the request being replayed carries in place of the value, which says what it was found with.
  carried = None
  if menu.options.data and settings.INJECT_TAG in menu.options.data:
    carried = _carried_value(menu.options.data, placeholder)
    if carried is not None:
      # The body is the one given now, not the stored one, so it carries the value and is rewritten.
      if carried != placeholder:
        # Kept so that what is written out at the end reads as the value this run was given.
        settings.TESTABLE_VALUE_STOOD_IN_FOR = carried
        menu.options.data = menu.options.data.replace(carried + settings.INJECT_TAG, placeholder + settings.INJECT_TAG)
  elif settings.INJECT_TAG in url:
    carried = _carried_value(url, placeholder)
    if carried is not None:
      # The address is the stored finding's own, so one carrying anything but the stand-in was found
      # without it - whatever an older row, written before the finding was, still says.
      if carried != placeholder:
        return (url, prefix) if prefix is not None else url
  if carried is None:
    return (url, prefix) if prefix is not None else url
  # Only the value being stood in for is rewritten: a prefix naming anything else is the boundary's
  # own or the one '--prefix' asked for, and standing in for that sends a payload nobody asked for.
  if prefix is not None and prefix and prefix != placeholder:
    if prefix == settings.TESTABLE_VALUE:
      prefix = placeholder
    else:
      announce_replay_conflict(prefix, menu.options.prefix, "prefix", "--prefix")
  # The address replayed here is the stored finding's own, carrying the stand-in rather than the
  # value - so what the run was given is read off the value this still holds, one line before the
  # stand-in takes its place. Without it a resumed finding is written out carrying three letters
  # where the run that first found it wrote the value.
  if settings.TESTABLE_VALUE and settings.TESTABLE_VALUE != placeholder:
    settings.TESTABLE_VALUE_STOOD_IN_FOR = settings.TESTABLE_VALUE
  settings.TESTABLE_VALUE = placeholder
  settings.TESTABLE_VALUE_OPTIMIZED = True
  return (url, prefix) if prefix is not None else url

"""
Save valid authentication credentials (e.g. username and password) discovered during testing into the session database.
"""
def import_valid_credentials(url, authentication_type, admin_panel, username, password):
  # Kept in the one spelling it is looked up by.
  authentication_type = (authentication_type or "").lower()
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_creds"
      conn.execute("CREATE TABLE IF NOT EXISTS \"" + table + "\" "
                   "(id INTEGER PRIMARY KEY, url VARCHAR, authentication_type VARCHAR, admin_panel VARCHAR, "
                   "username VARCHAR, password VARCHAR);")
      cursor = conn.execute("SELECT 1 FROM \"" + table + "\" WHERE url = ? AND authentication_type = ? AND "
                             "admin_panel = ? AND username = ? AND password = ? LIMIT 1;",
                             (url, authentication_type, admin_panel, username, password))
      if cursor.fetchone() is None:
        conn.execute("INSERT INTO \"" + table + "\" (url, authentication_type, admin_panel, username, password) VALUES (?, ?, ?, ?, ?)",
                     (url, authentication_type, admin_panel, username, password))
        conn.commit()
  except sqlite3.OperationalError as err_msg:
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
  except sqlite3.DatabaseError:
    checks.error_loading_session_file()

"""
Keep the credentials this run was given, so that a target asking for them again is answered without
asking the user a second time.

Only for the types that have a username and a password to keep: what is stored is that pair, and a
bearer token is neither half of one - it is a single value with no colon in it, and asking it for a
second half is asking for one that was never there.
"""
def store_given_credentials(url):
  if settings.LOAD_SESSION or not (menu.options.auth_cred and menu.options.auth_type):
    return False
  if menu.options.auth_type.lower() not in (settings.AUTH_TYPE.BASIC, settings.AUTH_TYPE.DIGEST):
    return False
  username, _sep, password = menu.options.auth_cred.partition(":")
  import_valid_credentials(url, authentication_type=menu.options.auth_type, admin_panel=url,
                           username=username, password=password)
  return True

"""
Retrieve valid stored authentication credentials for a given URL and authentication type from the session database.
Returns the credentials as a colon-separated string if found.
"""
def export_valid_credentials(url, authentication_type):
  try:
    with _session_connection() as conn:
      table = table_name(url) + "_creds"
      clause, url_params = url_match(url)
      # Rows written under another spelling are still read, and the newest answer is the one that was last given.
      query = "SELECT username, password FROM \"" + table + "\" WHERE " + clause + " AND lower(authentication_type) = ? ORDER BY id DESC;"
      cursor = conn.execute(query, url_params + (authentication_type.lower(),)).fetchall()
    if cursor:
      return ":".join(cursor[0])
  except (sqlite3.OperationalError, sqlite3.DatabaseError):
    pass

# eof
