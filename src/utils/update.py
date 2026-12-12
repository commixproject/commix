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
import os
import subprocess
from src.core.parse import cmdline as menu
from src.utils import settings
from src.utils import requirements
from src.thirdparty.six.moves import urllib as _urllib
from src.thirdparty.colorama import Fore, Style

"""
Check for updates (apply if any) and exit!
"""

"""
Where commix is installed, which is the repository to update.

Taken from this file rather than from the working directory: run from inside some other checkout,
a command that reaches for 'the' repository would otherwise reach for that one instead.
"""
def _install_path():
  return os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

"""
One git command in the install, without a shell; the exit status (None where git could not be run)
and what it printed. Git speaks English here so that its reason can be read back.
"""
def _git(root, *args):
  env = dict(os.environ)
  env["LC_ALL"] = "C"
  try:
    process = subprocess.Popen(["git"] + list(args), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=root, env=env)
  except OSError as err:
    return None, str(err)
  try:
    stdout, _ = process.communicate()
  except KeyboardInterrupt:
    # The command is not left running behind the interrupted update.
    process.kill()
    process.wait()
    raise
  return process.returncode, stdout.decode(settings.DEFAULT_CODEC, errors="replace")

"""
The full revision a name points at in the install, or None.
"""
def _revision_of(root, name):
  code, output = _git(root, "rev-parse", "--verify", "--quiet", name + "^{commit}")
  match = re.search(r"(?i)\b[0-9a-f]{40}\b", output or "")
  return match.group(0).lower() if code == 0 and match else None

"""
The revision the install now sits at, shortened the way git itself shows it.
"""
def _revision_number(root):
  revision = _revision_of(root, "HEAD")
  return revision[:7] if revision else None

"""
The tracked files that differ from the installed revision, staged or not - what an update must not
touch. None where git could not say.
"""
def _local_changes(root):
  code, output = _git(root, "status", "--porcelain=v1", "--untracked-files=no")
  if code != 0:
    return None
  return [line[3:] for line in output.splitlines() if line.strip()]

"""
Whether the first revision is already part of the second one's history.
"""
def _is_ancestor(root, first, second):
  code, _ = _git(root, "merge-base", "--is-ancestor", first, second)
  return code == 0

"""
The line git gives its reason on, rather than the pages of advice that follow it.
"""
def _reason(output):
  lines = output.splitlines()
  for index, line in enumerate(lines):
    if line.lower().startswith(("fatal:", "error:")):
      reason = line.split(":", 1)[1].strip()
      # A reason that ends in a colon is followed by the files it is about, one per indented line.
      if reason.endswith(":"):
        named = [_.strip() for _ in lines[index + 1:] if _.startswith(("\t", "    "))]
        reason = reason[:-1] + (" ('" + "', '".join(named) + "')" if named else "")
      return reason
  return re.sub(r"\s+", settings.SINGLE_WHITESPACE, output).strip()

"""
The version and revision a settings file names, as written there.
"""
def _version_in(content):
  version_num = re.search(r"(?m)^VERSION_NUM\s*=\s*[\"']([0-9.]+)[\"']", content)
  revision = re.search(r"(?m)^REVISION\s*=\s*[\"']([0-9]+)[\"']", content)
  return (version_num.group(1) if version_num else None), (revision.group(1) if revision else None)

"""
A version made comparable number by number, so that '4.10' comes after '4.9'.
"""
def _comparable(version_num, revision=None):
  numbers = tuple(int(_) for _ in version_num.split(".") if _.isdigit())
  return numbers + ((int(revision),) if revision and revision.isdigit() else ())

"""
What the official repository names as its latest version and revision, or None where it cannot be
read.
"""
def _latest_version():
  try:
    handlers = [_urllib.request.HTTPSHandler(context=settings.verified_context())]
    request = _urllib.request.Request('https://raw.githubusercontent.com/commixproject/commix/master/src/utils/settings.py')
    # Out through the run's HTTP proxy or Tor, as every other request; a SOCKS one is already beneath the socket.
    if menu.options.proxy and not menu.options.ignore_proxy and (settings.PROXY_SCHEME or "http").lower() not in settings.SOCKS_SCHEMES:
      handlers.append(_urllib.request.ProxyHandler({"https": menu.options.proxy}))
      # With the credentials the proxy asks for, as every other request carries them.
      from src.core.requests import proxy
      if proxy.authorization_header():
        request.add_unredirected_header("Proxy-Authorization", proxy.authorization_header())
    response = _urllib.request.build_opener(*handlers).open(request, timeout=settings.TIMEOUT)
    try:
      content = response.read()
    finally:
      response.close()
    version_num, revision = _version_in(content.decode(settings.DEFAULT_CODEC, errors="replace"))
    return (version_num, revision) if version_num else None
  except KeyboardInterrupt:
    raise
  except Exception:
    return None

"""
Compiled files the update may have left without their source; nothing inside '.git' is touched.
"""
def _clean_up(root):
  for path, dirs, files in os.walk(root):
    if ".git" in dirs:
      dirs.remove(".git")
    for name in files:
      if name.endswith(".pyc"):
        try:
          os.remove(os.path.join(path, name))
        except OSError:
          pass

"""
Where an update was not applied: said, and the run ends as failed.
"""
def _not_applied(err_msg, platform_hint=False):
  settings.print_data_to_stdout(settings.print_error_msg(err_msg))
  if platform_hint and settings.IS_WINDOWS:
    info_msg = "For updating purposes on the Windows platform, it is recommended to use a GitHub "
    info_msg += "client for Windows (https://desktop.github.com/), or to download the latest "
    info_msg += "snapshot from " + settings.GIT_URL.replace(".git", "") + "/releases."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  raise SystemExit(settings.EXIT_FAILURE)

"""
A copy that is not a git clone cannot be updated in place; what it can be told is whether a newer
version exists and where to get it. Nothing in the directory is replaced.
"""
def _without_git():
  warn_msg = "Not a git repository. It is recommended to clone the '" + settings.APPLICATION + "' repository "
  warn_msg += "from GitHub (e.g. 'git clone --depth 1 " + settings.GIT_URL + " " + settings.APPLICATION + "')."
  settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))
  latest = _latest_version()
  if not latest:
    _not_applied("The latest version could not be read from '" + settings.GIT_URL.replace(".git", "") + "'.", platform_hint=True)
  if _comparable(*latest) <= _comparable(settings.VERSION_NUM, settings.REVISION):
    info_msg = "Already at the latest version '" + settings.VERSION + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    raise SystemExit()
  _not_applied("A newer version ('v" + latest[0] + (".dev" + latest[1] if latest[1] else "") + "') is available from '" + settings.GIT_URL.replace(".git", "") + "/releases'.", platform_hint=True)

"""
The commix's updater.
"""
def updater():
  if menu.options.offline:
    err_msg = "You cannot update " + settings.APPLICATION + " via GitHub without access to the Internet."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  root = _install_path()
  if not os.path.exists(os.path.join(root, ".git")):
    _without_git()

  if not requirements.do_check("git"):
    err_msg = "The 'git' command was not found."
    settings.print_data_to_stdout(settings.print_critical_msg(err_msg))
    raise SystemExit(settings.EXIT_FAILURE)

  info_msg = "Updating " + settings.APPLICATION + " to the latest development revision from the GitHub repository."
  settings.print_data_to_stdout(settings.print_info_msg(info_msg))
  if settings.VERBOSITY_LEVEL != 0:
    debug_msg = settings.APPLICATION.capitalize() + " will try to update itself using the 'git' command."
    settings.print_data_to_stdout(settings.print_debug_msg(debug_msg))

  # Local changes are never discarded: with any tracked file changed, nothing is updated.
  changes = _local_changes(root)
  if changes is None:
    _not_applied("The update was not applied: git could not read the state of '" + root + "'.")
  if changes:
    err_msg = "The update was not applied: " + str(len(changes)) + " file(s) tracked by git differ from the installed revision ('"
    err_msg += "', '".join(changes[:settings.MAX_UPDATE_LISTED_FILES]) + "'" + (", ..." if len(changes) > settings.MAX_UPDATE_LISTED_FILES else "")
    err_msg += "). Commit or stash them first; nothing was changed."
    _not_applied(err_msg)

  installed = _revision_of(root, "HEAD")
  if not installed:
    _not_applied("The update was not applied: the installed revision could not be read.")

  # Fetching writes only inside '.git': a failure or an interruption here leaves the files as they were.
  try:
    code, output = _git(root, "fetch", settings.GIT_URL, "HEAD")
  except KeyboardInterrupt:
    _not_applied("The update was interrupted while fetching; nothing was changed.")
  if settings.VERBOSITY_LEVEL != 0 and output:
    settings.print_data_to_stdout(Fore.MAGENTA + settings.END_LINE.LF + output + Style.RESET_ALL)
  latest = _revision_of(root, "FETCH_HEAD") if code == 0 else None
  if not latest:
    reason = _reason(output) if code is not None else output
    _not_applied("The update could not be completed ('" + reason[:settings.MAX_UPDATE_REASON_LENGTH] + "'); nothing was changed.", platform_hint=True)

  if _is_ancestor(root, latest, installed):
    info_msg = "Already at the latest revision '" + latest[:7] + "'." if latest == installed else "The installed revision '" + installed[:7] + "' already contains the latest revision '" + latest[:7] + "'."
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    raise SystemExit()

  # Only a fast-forward is applied: commits of the install's own are never merged into or replaced.
  if not _is_ancestor(root, installed, latest):
    code, output = _git(root, "rev-list", "--count", latest + ".." + installed)
    err_msg = "The update was not applied: the installed revision '" + installed[:7] + "' has "
    err_msg += (output.strip() if code == 0 else "some") + " commit(s) the official repository does not have; nothing was changed."
    _not_applied(err_msg)

  interrupted = False
  try:
    code, output = _git(root, "merge", "--ff-only", latest)
  except KeyboardInterrupt:
    code, output, interrupted = None, "interrupted", True
  if settings.VERBOSITY_LEVEL != 0 and output:
    settings.print_data_to_stdout(Fore.MAGENTA + settings.END_LINE.LF + output + Style.RESET_ALL)

  # Applied is what the install now holds, not what git said about it.
  now = _revision_of(root, "HEAD")
  if code == 0 and now == latest:
    _clean_up(root)
    try:
      with open(os.path.join(root, "src", "utils", "settings.py"), "rb") as settings_file:
        version_num, revision = _version_in(settings_file.read().decode(settings.DEFAULT_CODEC, errors="replace"))
    except (IOError, OSError):
      version_num, revision = None, None
    info_msg = "Updated to the latest revision '" + latest[:7] + "'"
    info_msg += (" (version 'v" + version_num + (".dev" + revision if revision else "") + "')." if version_num else ".")
    settings.print_data_to_stdout(settings.print_info_msg(info_msg))
    raise SystemExit()

  if now == installed and _local_changes(root) == []:
    reason = "interrupted" if interrupted else _reason(output)
    _not_applied("The update could not be completed ('" + reason[:settings.MAX_UPDATE_REASON_LENGTH] + "'); nothing was changed.", platform_hint=True)
  err_msg = "The update stopped part-way. The previous revision was '" + installed[:7] + "'; "
  err_msg += "'git reset --keep " + installed[:7] + "' in '" + root + "' takes the install back to it."
  _not_applied(err_msg)

"""
Check for new version of commix: said, never applied - applying is what '--update' is asked for.
"""
def check_for_update():
  # Asked before the run reads '--offline' into its own settings, so the option itself is read here.
  if menu.options.offline or not os.path.exists(os.path.join(_install_path(), ".git")):
    return
  latest = _latest_version()
  if latest and _comparable(settings.VERSION_NUM) < _comparable(latest[0]):
    warn_msg = "A newer version of " + settings.APPLICATION + " ('v" + latest[0] + "') is available. "
    warn_msg += "Run it with the '--update' switch to bring it up to date."
    settings.print_data_to_stdout(settings.print_warning_msg(warn_msg))

# eof
