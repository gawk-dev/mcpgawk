"""Is THIS install stale? — the check the journey plan requires on every run.

The product's own history motivates it: the author ran a 7-releases-stale build for six days with
nothing warning anyone (tests/test_user_journey.py's preamble). A stale security scanner is worse
than a stale anything-else, because its silence reads as "all clear".

Deliberately small and deliberately quiet:

  * ONE advisory line, on stderr — never stdout, so `--json` consumers are untouched (always one
    line; only `mcpgawk --version` on an out-of-date Platform build prints several);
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


def currency_line(fetch=supplychain._get_json, live: bool = False,
                  several_lines: bool = False) -> str:
    """The one line `--version` prints UNDER the version: is this build current, or not, or unknown.

    `several_lines` is for `mcpgawk --version` alone, and changes only an out-of-date Platform
    build: its steps then come one to a line (28 Dec 2026: on a plane's host they were one line of
    about 900 characters). Every other caller, and every other answer, gets one line.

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
            return ("\n" if several_lines else " ").join(
                [PAID_OUT_OF_DATE.format(latest=latest)] + _paid_upgrade(_plane_folder(), live))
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

#: How every file of the plane kit names the guide (deploy/plane/*). It has no published address:
#: the site's docs pages are written as HTML inside scripts/build_docs.py, and nothing there
#: turns a guide kept as a file into a page (28 Dec 2026).
PLANE_GUIDE = 'docs/plane-self-hosting.md, section "Upgrade"'

# 28 Dec 2026, after the first Windows sight of the lines below (0.1.110, a plane's host): one
# line of about 900 characters; "1 copy of mcpgawk (the panel, a running `mcpgawk plane serve`, or
# a window left running)" for the one copy that was the plane; "reply to your purchase email" read
# by a trial user; "stop" for a scheduled task that restarts the plane on failure; and no command.
# An out-of-date Platform build now reads a list of short sentences. `mcpgawk --version` prints
# them one to a line; the saved report and the line on every run join the same sentences with
# spaces, so the two forms cannot say different things.

# Approved 29 Dec 2026 (the founder's "yes")
PAID_OUT_OF_DATE = "OUT OF DATE: {latest} is newer."
# Approved 29 Dec 2026 (the founder's "yes")
PAID_ADVISORY = "mcpgawk {latest} is out (you have {installed})."

# ---- a plane's data is known to be on this machine. No PyPI command, no `login`: this is a host.
# The order is the one that worked on the Windows host on 25 and 26 Dec 2026: disable the task,
# stop the plane, install from the wheel file, check, enable the task and start. The command is
# the guide's own (docs/plane-self-hosting.md, "Upgrade a plane installed straight from the
# wheel", step 4).
# Approved 29 Dec 2026 (the founder's "yes")
PAID_HOST_WHAT = (
    "This is the mcpgawk Platform build and this machine has a plane's data at {path}. Do not "
    "upgrade from PyPI: PyPI holds the free build, which cannot run the plane.")
# Approved 29 Dec 2026 (the founder's "yes")
STEP_GET_WHEEL = "Get the newer Platform wheel: ask whoever sent you this wheel."
# Approved 29 Dec 2026 (the founder's "yes")
STEP_DISABLE_TASK = ("Disable any scheduled task or service that starts the plane. One that "
                     "restarts on failure starts the plane again during the upgrade.")
# Approved 29 Dec 2026 (the founder's "yes")
STEP_STOP = "Stop the plane."
# Approved 29 Dec 2026 (the founder's "yes")
STEP_STOP_CLOSE_THESE = ("Stop the plane and close every other copy of mcpgawk. Found now: {who}."
                         + UPGRADE_HALF_WAY)
# Approved 29 Dec 2026 (the founder's "yes")
STEP_STOP_NONE_RUNNING = ("Stop the plane if it is running. No copy of mcpgawk was found running "
                          "from this install just now. Keep agent sessions (Claude Code, Codex "
                          "and the like) closed until the upgrade finishes.")
# Approved 29 Dec 2026 (the founder's "yes")
STEP_STOP_CANNOT_TELL = ("Stop the plane and close every agent session (Claude Code, Codex and "
                         "the like), the mcpgawk panel and any other window running mcpgawk."
                         + UPGRADE_HALF_WAY)
# Approved 29 Dec 2026 (the founder's "yes")
STEP_INSTALL = ("Install the newer wheel the same way you installed this one, naming the wheel "
                "file. For an install made with `uv tool`: "
                "`uv tool install --force path/to/mcpgawk-<version>-py3-none-any.whl`.")
# Approved 29 Dec 2026 (the founder's "yes")
STEP_CHECK_START = ("Run `mcpgawk --version` to check. Then enable the task or service again and "
                    "start the plane with the same `--data` folder.")
# Approved 29 Dec 2026 (the founder's "yes")
PAID_GUIDE_LINE = "The guide: " + PLANE_GUIDE + "."

# ---- no plane's data is known here. The two steps are what the code does, read and NOT RUN: PyPI
# gives the free build; `mcpgawk login` on a free build asks for the key, fetches the Platform
# build the licence server names and installs it where this one lives (cli.py, the ImportError
# branch of the account commands; engine_fetch.login_with_fetch, install_argv). Which version
# the server sends is not checked here. The plane sentence comes first: a host must not follow
# the command (25 Dec 2026).
# Approved 29 Dec 2026 (the founder's "yes")
PAID_WHAT = "This is the mcpgawk Platform build. PyPI holds only the free build."
# Approved 29 Dec 2026 (the founder's "yes")
PAID_IF_PLANE = ("If this machine runs a plane, do not upgrade from PyPI: follow " + PLANE_GUIDE
                 + ". To get the newer wheel, ask whoever sent you this wheel.")
# Approved 29 Dec 2026 (the founder's "yes")
PAID_OTHERWISE = "Otherwise, with your licence key:"
# Approved 29 Dec 2026 (the founder's "yes")
PAID_STEP_PYPI = "Run `uv tool install --force mcpgawk` (or: pip install --upgrade mcpgawk)."
# Approved 29 Dec 2026 (the founder's "yes")
PAID_STEP_LOGIN = "Run `mcpgawk login` and give your key, which fetches the Platform build again."
# Approved 29 Dec 2026 (the founder's "yes")
PAID_BETWEEN = "Between the two steps this machine has the free build."

# Approved 29 Dec 2026 (the founder's "yes")
UPGRADE_PLANE_TASK = (" A scheduled task or service that starts the plane is not a running copy "
                      "and is not in that list: disable it before the upgrade and enable it again "
                      "afterwards. One that restarts on failure starts the plane again during "
                      "the upgrade.")
# Approved 29 Dec 2026 (the founder's "yes")
UPGRADE_PLANE_TASK_ALONE = (" A scheduled task or service that starts the plane is not a running "
                            "copy: disable it before the upgrade and enable it again afterwards. "
                            "One that restarts on failure starts the plane again during the "
                            "upgrade.")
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


def _numbered(steps: list[str]) -> list[str]:
    return [f"{n}. {step}" for n, step in enumerate(steps, 1)]


def _paid_upgrade(plane: str | None, live: bool = False) -> list[str]:
    """What an out-of-date Platform build reads after its first sentence, as separate sentences."""
    if plane:
        from . import plane_host
        return ([PAID_HOST_WHAT.format(path=plane_host.shown(plane))]
                + _numbered([STEP_GET_WHEEL, STEP_DISABLE_TASK, _stop_step(live), STEP_INSTALL,
                             STEP_CHECK_START])
                + [PAID_GUIDE_LINE])
    windows = _windows_upgrade_note(live, plane_aware=True).strip()
    return ([PAID_WHAT, PAID_IF_PLANE, PAID_OTHERWISE]
            + _numbered([PAID_STEP_PYPI, PAID_STEP_LOGIN])
            + [PAID_BETWEEN] + ([windows] if windows else []))


#: What _running() found: it could not be told, nothing was found, or the names in its second value.
_CANNOT_TELL, _NONE_RUNNING, _THESE = "cannot tell", "none running", "these"


def _running(live: bool, plane_aware: bool) -> tuple[str, str]:
    """What runs from this install right now, as (one of the three above, the names). Windows only.

    `live` is only for a person asking at a terminal (`mcpgawk --version`). The saved report and
    the line that rides on every run (hook and wrap included) are never told: a list of what was
    running at one moment is wrong in a file read later, and reading every process is not a cost
    to put on each call.

    `plane_aware` (a Platform build only) also reads the command line of the few processes inside
    this install, so a running `mcpgawk plane serve` is named as that, with its process id. Any
    failure there falls back to the count that names no command, and then to "cannot tell"."""
    if not live:
        return _CANNOT_TELL, ""
    try:
        from . import install_holders
        if plane_aware:
            try:
                named = install_holders.holders_named()
            except Exception:                      # noqa: BLE001 — fall back to the plain count
                pass
            else:
                if named is None:                  # holders() would sweep again for this answer
                    return _CANNOT_TELL, ""
                if not named.found and not named.serving:
                    return _NONE_RUNNING, ""
                return _THESE, install_holders.said(named.found, plane=True,
                                                    serving=named.serving)
        found = install_holders.holders()
        if found is None:
            return _CANNOT_TELL, ""
        if not found:
            return _NONE_RUNNING, ""
        return _THESE, install_holders.said(found, plane=plane_aware)
    except Exception:                              # noqa: BLE001 — an advisory must never fail
        return _CANNOT_TELL, ""


def _stop_step(live: bool) -> str:
    """The step that stops the plane on its host. On Windows it also says what to close."""
    if sys.platform != "win32":
        return STEP_STOP
    state, who = _running(live, plane_aware=True)
    if state == _THESE:
        return STEP_STOP_CLOSE_THESE.format(who=who)
    return STEP_STOP_NONE_RUNNING if state == _NONE_RUNNING else STEP_STOP_CANNOT_TELL


def _windows_upgrade_note(live: bool = False, plane_aware: bool = False) -> str:
    """W38, Windows laptop 2026-11-22: a running mcpgawk (the panel, `mcpgawk mcp`) locks its own
    folder on Windows, and `uv tool install --force` then fails half-way and leaves mcpgawk removed,
    with the hook blocking every MCP call. Say so before the person upgrades.

    W17, 2026-12-15: the copy that did it was a `mcpgawk wrap` under a Claude Code session opened
    the day before. So the line names what is running from this install when that can be read
    (install_holders), and names agent sessions when it cannot. See _running for `live`."""
    if sys.platform != "win32":
        return ""
    # `plane_aware`: a Platform build only. The free build runs no plane, so a free build beside a
    # plane's data reads the same words as any free build. Then a running
    # `plane serve` is named among what to close, and one sentence covers the scheduled task or
    # service that starts the plane, which no process list shows. Nothing lists scheduled tasks.
    state, who = _running(live, plane_aware)
    if state == _THESE:
        return UPGRADE_CLOSE_THESE.format(who=who) + (UPGRADE_PLANE_TASK if plane_aware else "")
    if state == _NONE_RUNNING:
        return UPGRADE_NONE_RUNNING + (UPGRADE_PLANE_TASK_ALONE if plane_aware else "")
    return (UPGRADE_CANNOT_TELL_PLANE + UPGRADE_PLANE_TASK_ALONE if plane_aware
            else UPGRADE_CANNOT_TELL)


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
            return " ".join([PAID_ADVISORY.format(latest=latest, installed=installed)]
                            + _paid_upgrade(_plane_folder()))
        return (f"mcpgawk {latest} is out (you have {installed}) — a stale scanner misses what "
                f"newer checks catch. Upgrade: uv tool install --force mcpgawk"
                + _windows_upgrade_note())
    except Exception:  # noqa: BLE001 — an update hint must never cost a run anything
        return None
