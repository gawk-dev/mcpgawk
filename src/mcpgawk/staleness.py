"""Is THIS install stale? — the check the journey plan requires on every run.

The product's own history motivates it: the author ran a 7-releases-stale build for six days with
nothing warning anyone (tests/test_user_journey.py's preamble). A stale security scanner is worse
than a stale anything-else, because its silence reads as "all clear".

Deliberately small and deliberately quiet:

  * ONE advisory line, on stderr — never stdout, so `--json` consumers are untouched;
  * CACHED (default ~20h): the index is asked at most once a day, not once per run;
  * NEVER load-bearing: any failure — no network, bad JSON, weird versions — returns None. An
    update hint must never fail, slow, or noise up the run it rides on (same rule as the spool:
    logging is a duty, not a precondition);
  * OPT-OUT: MCPGAWK_NO_UPDATE_CHECK=1 disables the check entirely. The fetch is one anonymous
    GET of the public package index — the same egress `scan` already performs for supply-chain
    checks — but a local-first tool owes the user the off switch.

The index URL is overridable (MCPGAWK_UPDATE_INDEX_URL) so tests can point the REAL installed
binary at a file:// fixture instead of pypi.org.
"""
from __future__ import annotations

import json
import os
import sys
import re
import time
# `version` is NOT imported: this module defines its own below, deliberately shadowing the
# metadata one, because metadata answers 'what is installed' and every caller here needs
# 'what is running'. Importing it too would be a second, wrong answer sitting in the same
# namespace — and ruff F811 rightly refuses to let both exist.
from importlib.metadata import PackageNotFoundError

from . import history, supplychain

#: Sits beside the rest of mcpgawk's state; MCPGAWK_HISTORY relocates it for tests.
CACHE_NAME = "update-check.json"
CACHE_TTL_S = 20 * 3600
ENV_DISABLE = "MCPGAWK_NO_UPDATE_CHECK"
ENV_INDEX = "MCPGAWK_UPDATE_INDEX_URL"
DEFAULT_INDEX = "https://pypi.org/pypi/mcpgawk/json"


def _cache_path() -> str:
    return os.path.join(os.path.dirname(history.default_path()), CACHE_NAME)


def _parse(v: str) -> tuple[int, ...] | None:
    nums = re.findall(r"\d+", v or "")
    return tuple(int(n) for n in nums[:3]) if nums else None


def _cached() -> tuple[str | None, float | None]:
    """What the cache holds and how old it is, in seconds. (None, None) when there is no usable
    cache. A cached MISS (latest None) still returns its age, so a caller can tell "we asked
    and got nothing" from "we never asked"."""
    try:
        data = json.loads(open(_cache_path(), encoding="utf-8").read())
        age = time.time() - float(data.get("checked_at", 0))
        latest = data.get("latest")
        return (latest if isinstance(latest, str) else None), age
    except (OSError, ValueError, TypeError):
        return None, None


def _fetch_and_cache(fetch) -> str | None:
    """Ask the index NOW and record the answer. Any failure is cached as a MISS with a fresh
    timestamp, so an offline machine retries tomorrow instead of on every single run."""
    latest = None
    try:
        payload = fetch(os.environ.get(ENV_INDEX) or DEFAULT_INDEX)
        candidate = (payload.get("info") or {}).get("version")
        latest = candidate if isinstance(candidate, str) else None
    except Exception:  # noqa: BLE001 — no network is a normal state, not an error
        latest = None
    cache = _cache_path()
    try:
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        with open(cache, "w", encoding="utf-8") as f:
            json.dump({"checked_at": time.time(), "latest": latest}, f)
    except OSError:
        pass
    return latest


def _latest(fetch) -> str | None:
    """Newest published version, through the cache — the advisory's path, asked at most once a
    day."""
    latest, age = _cached()
    if age is not None and age < CACHE_TTL_S:
        return latest
    return _fetch_and_cache(fetch)


def version(_name: str = "mcpgawk") -> str:
    """SHADOWS `importlib.metadata.version` ON PURPOSE, module-wide, and answers a better question.

    Metadata says what DISTRIBUTION is installed. This module needs to know what CODE IS RUNNING,
    and the two part company the moment a source tree sits ahead of an older install on sys.path:
    on 2026-09-09 `--version` announced "0.1.34 — OUT OF DATE" while executing 0.1.40, and offered
    an upgrade command that would have done nothing. An editable install goes wrong the same way as
    soon as pyproject is bumped, since its recorded version is fixed at install time.

    Shadowing rather than adding a new seam is deliberate: every caller and every existing test in
    this module already routes through this name, so the correction reaches all of them at once
    instead of leaving some readers on the old answer. The resolution itself has ONE definition, in
    `mcpgawk.__init__`. Raises PackageNotFoundError for an uninstalled source tree so the callers'
    existing handling is unchanged.
    """
    from . import __version__
    if __version__ == "0+unknown":
        raise PackageNotFoundError(_name)
    return __version__


#: The longest `--version` waits for PyPI. urlopen's timeout is per socket operation and the DNS
#: lookup has none, so one bad lookup stretched a Windows `--version` to 15 s and once past 90 s
#: (2026-11-21). Past this, the answer comes from the cache, or says it could not tell.
VERSION_DEADLINE = 4.0


def _fetch_within_deadline(fetch) -> str | None:
    """_fetch_and_cache in a daemon thread, waited on for VERSION_DEADLINE. A fetch still running
    is abandoned (None, "could not reach"); being a daemon, it never keeps the process alive."""
    import threading
    box: list = [None]

    def run() -> None:
        try:
            box[0] = _fetch_and_cache(fetch)
        except Exception:                          # noqa: BLE001 - an advisory must never fail
            box[0] = None

    t = threading.Thread(target=run, name="mcpgawk-version-check", daemon=True)
    t.start()
    t.join(VERSION_DEADLINE)
    return None if t.is_alive() else box[0]


def currency_line(fetch=supplychain._get_json, live: bool = False) -> str:
    """The one line `--version` prints UNDER the version: is this build current, or not, or unknown.

    `advisory()` deliberately stays silent on "up to date", "disabled" and "could not tell" — right
    for a warning nobody asked for, wrong here. A beta tester ran `mcpgawk --version`, read
    `mcpgawk 0.1.29`, and had no way to know whether that was the current build; answering it took
    eight checks across three registries (2026-08-19). The one command a person runs when they want
    to know if they are current should answer that question.

    Never guesses: an unreachable index says so rather than implying either answer.
    """
    try:
        installed = version("mcpgawk")
    except PackageNotFoundError:
        return "installed from source — no published version to compare against"
    if os.environ.get(ENV_DISABLE) == "1":
        return f"update check disabled ({ENV_DISABLE}=1) — cannot say whether this is current"
    # A DIRECT QUESTION EARNS A FRESH ANSWER. This line used to read through the advisory's
    # 20-hour cache, and on 2026-09-03 it printed "up to date" for a 0.1.33 install nine hours
    # after 0.1.34 reached PyPI — the cache was the sole cause (an empty HOME saw the upgrade).
    # The one command a person runs to ask whether they are current must not answer from
    # yesterday's fetch and call it the present tense. The cache is only a fallback, and when
    # it is used the line says how old it is.
    stale_note = ""
    try:
        # Read the cache BEFORE asking: a failed fetch overwrites it with a miss (so the advisory
        # retries tomorrow, not every run), and the fallback needs the answer that was there.
        cached, age = _cached()
        latest = _fetch_within_deadline(fetch)
        if latest is None:
            if cached is not None and age is not None:
                latest = cached
                hours = int(age // 3600)
                stale_note = (f" — PyPI could not be reached just now; this is what it said "
                              f"{hours} hour{'s' if hours != 1 else ''} ago, so a newer build "
                              f"since then would not show here")
    except Exception:                              # noqa: BLE001 — an advisory must never fail
        latest = None
    if latest is None:
        return "could not reach PyPI, so whether this is the newest build is UNKNOWN"
    have, newest = _parse(installed), _parse(latest)
    if have is None or newest is None:
        return f"newest on PyPI is {latest} (could not compare version numbers){stale_note}"
    if newest > have:
        if _paid_build():
            return (PAID_OUT_OF_DATE.format(latest=latest, how=_paid_upgrade(_plane_folder()))
                    + _windows_upgrade_note(live, plane_aware=True))
        return (f"OUT OF DATE — {latest} is newer. Upgrade: "
                f"uv tool install --force mcpgawk   (or: pip install --upgrade mcpgawk)"
                + _windows_upgrade_note(live))
    if "+" in installed:
        # A local test build (`0.1.94+win1`): "up to date" against the release it was built from
        # would claim it IS that release (laptop, 2026-11-22).
        return f"a test build ({installed}), made from {latest} or later; not a published release"
    return "up to date" + stale_note


#: W17 words. FOUNDER "yes approve all with the later end date change" (23 Dec 2026). (The W38 sentence they replace
#: named only "the panel and any other window", and an agent session is not a window a person
#: thinks of as running mcpgawk).
UPGRADE_HALF_WAY = (" While a copy runs, the upgrade fails half-way and leaves mcpgawk removed "
                    "and every MCP call blocked.")
UPGRADE_CLOSE_THESE = " On Windows, close these first: {who}." + UPGRADE_HALF_WAY
UPGRADE_NONE_RUNNING = (" On Windows, no other copy of mcpgawk is running right now. Keep agent "
                        "sessions (Claude Code, Codex and the like) closed until the upgrade "
                        "finishes.")
UPGRADE_CANNOT_TELL = (" On Windows, close every agent session (Claude Code, Codex and the like), "
                       "the mcpgawk panel and any other window running mcpgawk first."
                       + UPGRADE_HALF_WAY)


# ---- the Platform build (25 Dec 2026) ---------------------------------------------------------
# A Windows laptop that hosts a plane from the Platform wheel followed the PyPI line above. PyPI
# holds only the free build: the plane was removed, and the install failed half-way first because
# `mcpgawk plane serve` was running. `mcpgawk login` on a Platform build only saves the key
# (gawk_platform/cli.py `_cmd_login`), it installs nothing; on the free build it fetches and
# installs the Platform build. So a Platform build has two lines, below.

#: How every file of the plane kit names the guide (deploy/plane/*). It has no published address.
PLANE_GUIDE = 'docs/plane-self-hosting.md, section "Upgrade"'

# Approved 26 Dec 2026 (the founder's "yes")
#: A plane's data is known to be on this machine. No PyPI command, no `login`: this is a host.
PAID_UPGRADE_PLANE_HERE = (
    "This is the mcpgawk Platform build and this machine has a plane's data at {path}. Do not "
    "upgrade from PyPI: PyPI holds the free build, which cannot run the plane. Stop the plane, "
    "install the newer Platform wheel over this one (" + PLANE_GUIDE + "), then start it again. "
    "To get the wheel, reply to your purchase email.")
# Approved 26 Dec 2026 (the founder's "yes")
#: No plane's data is known here. The two steps are what the code does, read and NOT RUN: PyPI
#: gives the free build; `mcpgawk login` on a free build asks for the key, fetches the Platform
#: build the licence server names and installs it where this one lives (cli.py, the ImportError
#: branch of the account commands; engine_fetch.login_with_fetch, install_argv). Which version
#: the server sends is not checked here. The plane sentence comes first: a host must not follow
#: the command (25 Dec 2026).
PAID_UPGRADE = (
    "This is the mcpgawk Platform build. PyPI holds only the free build. If this machine runs a "
    "plane, do not upgrade from PyPI: read " + PLANE_GUIDE + ". Otherwise, with your licence "
    "key: run `uv tool install --force mcpgawk` (or: pip install --upgrade mcpgawk), then "
    "`mcpgawk login` and give your key, which fetches the Platform build again. Between the two "
    "steps this machine has the free build.")
# Approved 26 Dec 2026 (the founder's "yes")
PAID_OUT_OF_DATE = "OUT OF DATE: {latest} is newer. {how}"
# Approved 26 Dec 2026 (the founder's "yes")
PAID_ADVISORY = "mcpgawk {latest} is out (you have {installed}). {how}"
# Approved 26 Dec 2026 (the founder's "yes")
UPGRADE_PLANE_TASK = (" A scheduled task or service that starts the plane is not a running copy "
                      "and is not in that list: stop it too, or it starts the plane again "
                      "during the upgrade.")
# Approved 26 Dec 2026 (the founder's "yes")
UPGRADE_PLANE_TASK_ALONE = (" A scheduled task or service that starts the plane is not a running "
                            "copy: stop it too, or it starts the plane during the upgrade.")
# Approved 26 Dec 2026 (the founder's "yes")
UPGRADE_CANNOT_TELL_PLANE = (" On Windows, close every agent session (Claude Code, Codex and the "
                             "like), the mcpgawk panel, a running `mcpgawk plane serve` and any "
                             "other window running mcpgawk first." + UPGRADE_HALF_WAY)


def _paid_build() -> bool:
    """The one place this module asks which build it is (tests replace it)."""
    from . import plane_host
    return plane_host.paid_build()


def _plane_folder() -> str | None:
    """A plane's data folder on this machine, when one is known (plane_host), else None."""
    try:
        from . import plane_host
        return plane_host.data_folder()
    except Exception:                              # noqa: BLE001 — an advisory must never fail
        return None


def _paid_upgrade(plane: str | None) -> str:
    if plane:
        from . import plane_host
        return PAID_UPGRADE_PLANE_HERE.format(path=plane_host.shown(plane))
    return PAID_UPGRADE


def _windows_upgrade_note(live: bool = False, plane_aware: bool = False) -> str:
    """W38, Windows laptop 2026-11-22: a running mcpgawk (the panel, `mcpgawk mcp`) locks its own
    folder on Windows, and `uv tool install --force` then fails half-way and leaves mcpgawk removed,
    with the hook blocking every MCP call. Say so before the person upgrades.

    W17, 2026-12-15: the copy that did it was a `mcpgawk wrap` under a Claude Code session opened
    the day before. So the line names what is running from this install when that can be read
    (install_holders), and names agent sessions when it cannot.

    `live` is only for a person asking at a terminal (`mcpgawk --version`). The saved report and
    the line that rides on every run (hook and wrap included) get the standing sentence: a list of
    what was running at one moment is wrong in a file read later, and reading every process is not
    a cost to put on each call."""
    if sys.platform != "win32":
        return ""
    # `plane_aware`: a Platform build only. The free build runs no plane, so a free build beside a
    # plane's data reads the same words as any free build. Then a running
    # `plane serve` is named among what to close, and one sentence covers the scheduled task or
    # service that starts the plane, which no process list shows. Nothing lists scheduled tasks.
    cannot_tell = (UPGRADE_CANNOT_TELL_PLANE + UPGRADE_PLANE_TASK_ALONE if plane_aware
                   else UPGRADE_CANNOT_TELL)
    if not live:
        return cannot_tell
    try:
        from . import install_holders
        found = install_holders.holders()
        if found is None:
            return cannot_tell
        if not found:
            return UPGRADE_NONE_RUNNING + (UPGRADE_PLANE_TASK_ALONE if plane_aware else "")
        return (UPGRADE_CLOSE_THESE.format(who=install_holders.said(found, plane=plane_aware))
                + (UPGRADE_PLANE_TASK if plane_aware else ""))
    except Exception:                              # noqa: BLE001 — an advisory must never fail
        return cannot_tell


def advisory(fetch=supplychain._get_json) -> str | None:
    """The one line, or None. None means: up to date, disabled, or COULD NOT TELL — an advisory
    that guesses would train people to ignore it, so silence covers every uncertain case."""
    try:
        if os.environ.get(ENV_DISABLE) == "1":
            return None
        try:
            installed = version("mcpgawk")
        except PackageNotFoundError:
            return None
        latest = _latest(fetch)
        if latest is None:
            return None
        have, newest = _parse(installed), _parse(latest)
        if have is None or newest is None or newest <= have:
            return None
        if _paid_build():
            return (PAID_ADVISORY.format(latest=latest, installed=installed,
                                         how=_paid_upgrade(_plane_folder()))
                    + _windows_upgrade_note(plane_aware=True))
        return (f"mcpgawk {latest} is out (you have {installed}) — a stale scanner misses what "
                f"newer checks catch. Upgrade: uv tool install --force mcpgawk"
                + _windows_upgrade_note())
    except Exception:  # noqa: BLE001 — an update hint must never cost a run anything
        return None
