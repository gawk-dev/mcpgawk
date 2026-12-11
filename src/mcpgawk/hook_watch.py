"""Put a removed guard hook back, unless the person removed it.

The guard hook lives in configuration the agent itself can edit. Until 2026-11-20 nothing recorded
which agents a person had protected, so a removed hook read exactly like one never installed, and
nothing put it back (competitor read 2026-11-20: Kontext and Runlayer both re-add theirs).

This module keeps that record and does the repair. The rules it holds to are the docstring of
tests/test_a_removed_hook_is_put_back.py. It is never imported by `guard_hook`: the per-call hook
must not be able to rewrite an agent's config.

LIMIT: the record is a file in the user's home. Without the approval lock, an agent that can edit
the hook config can edit this record too. This catches accidents, other tools and casual removal.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import guard

STORE_ENV = "MCPGAWK_PROTECTED"
VERSION = 1
#: After this many put-backs inside WINDOW_S the repair stops and reports: something keeps removing
#: the hook, and a person has to look. It never fights another tool for ever.
MAX_REPAIRS = 3
WINDOW_S = 3600

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def store_path() -> Path:
    """`MCPGAWK_PROTECTED`, else BESIDE the history store, else `~/.mcpgawk/`. Gate the write, not
    the caller (runlog.default_path): a suite or a drive that moved the store and nothing else
    must not write the real record. It did once, 2026-11-20, and the real-home check caught it."""
    override = os.environ.get(STORE_ENV)
    if override:
        return Path(override)
    from . import history                          # the ONE module that knows where the store is
    return Path(os.path.dirname(os.path.abspath(history.default_path()))) / "protected-agents.json"


def _load() -> dict[str, Any]:
    try:
        doc = json.loads(store_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"v": VERSION, "agents": {}}
    if not isinstance(doc, dict) or not isinstance(doc.get("agents"), dict):
        return {"v": VERSION, "agents": {}}
    return doc


def _save(doc: dict[str, Any]) -> None:
    path = store_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def record_protected(adapter) -> bool:
    """A PERSON protected this agent: remember the exact hook command now in its config. Called
    only from the person's own paths (bare `mcpgawk`, the panel's Protect, `guard install`).
    Returns False, recording nothing, when no working hook of ours is there."""
    cmds = guard.configured_commands(adapter)
    if not cmds or guard.hook_health_for(adapter) != "ok":
        return False
    doc = _load()
    doc["agents"][adapter.key] = {"state": "protected", "commands": cmds, "at": _stamp(),
                                  "repairs": []}
    _save(doc)
    return True


def install_and_record(adapter) -> str:
    """Install the hook for one agent because a PERSON asked (bare `mcpgawk`, the panel's Protect)
    and remember it. Returns guard.install_for's own line."""
    line = guard.install_for(adapter)
    record_protected(adapter)
    return line


def removal_payload(key: str, at: str) -> dict[str, Any]:
    """What is signed when a person removes a hook on a locked machine: which agent, and when."""
    return {"kind": "hook-removed-on-purpose", "agent": key, "at": at}


def record_removed(adapter, signer=None) -> None:
    """A PERSON removed this agent's hook on purpose: it stays removed.

    `signer` is the unlocked approval key on a LOCKED machine (FOUNDER 2026-11-20 "2 yes"): the
    record is a file an agent can write, so there it counts only with a signature the root-owned
    anchor verifies. The commands last installed are kept, so a removal that turns out not to be
    the person's can still be put back."""
    doc = _load()
    prev = doc["agents"].get(adapter.key)
    cmds = [c for c in ((prev or {}).get("commands") or []) if isinstance(c, str)] \
        if isinstance(prev, dict) else []
    at = _stamp()
    rec: dict[str, Any] = {"state": "removed", "commands": cmds, "at": at, "repairs": []}
    if signer is not None:
        rec["sig"] = signer.sign(removal_payload(adapter.key, at))
    doc["agents"][adapter.key] = rec
    _save(doc)


def _removal_counts(key: str, rec: dict[str, Any]) -> bool:
    """Is this "removed on purpose" record the person's? On an unlocked machine, yes (said limit).
    On a locked machine only when the anchor's key verifies its signature over this agent and
    this time."""
    try:
        from . import approval_lock
        pub = approval_lock.trusted_public_key()
        if pub is None:
            return True
        return approval_lock.verify(pub, removal_payload(key, str(rec.get("at") or "")),
                                    rec.get("sig"))
    except Exception:                              # noqa: BLE001 - cannot verify = not the person's
        return False


def seed(adapters) -> list[str]:
    """Hooks installed before this record existed: remember each one that WORKS NOW and has no
    record. An absent hook is never taken to mean "was protected", and a recorded removal is never
    overridden. Returns the keys it added."""
    doc = _load()
    added = []
    for adapter in adapters:
        if adapter.key in doc["agents"]:
            continue
        cmds = guard.configured_commands(adapter)
        if cmds and guard.hook_health_for(adapter) == "ok":
            doc["agents"][adapter.key] = {"state": "protected", "commands": cmds, "at": _stamp(),
                                          "repairs": [], "seeded": True}
            added.append(adapter.key)
    if added:
        _save(doc)
    return added


def state_for(adapter) -> str:
    """`"never"` (nobody protected it), `"removed-on-purpose"`, `"ok"`, `"blocked-by-policy"` (the
    organisation's managed settings stop it running), `"stale"` (it runs, but its launcher or knob
    is not what this machine's mode needs), or `"missing"`: a person protected it and the
    hook is now absent or broken, which they did not do."""
    rec = _load()["agents"].get(adapter.key)
    if not isinstance(rec, dict):
        return "never"
    if rec.get("state") == "removed" and _removal_counts(adapter.key, rec):
        return "removed-on-purpose"
    health = guard.hook_health_for(adapter)
    if health == "ok":
        return "ok"
    # A machine-wide hook this account cannot run blocks every call (guard.BLOCKED): putting a
    # user-level hook back would change nothing; the fix is the administrator's.
    if health == guard.BLOCKED:
        return "managed-unrunnable"
    # Present and runnable but switched off by the organisation's managed settings: putting it back
    # would change nothing, and fighting an admin's policy is not ours to do.
    if guard.configured_commands(adapter) and guard.hook_problem_for(adapter):
        return "blocked-by-policy"
    # Present and runnable, but written for another mode or before `-I` (W1 class C): not removed,
    # so not put back; `mcpgawk guard install` rewrites it.
    cmds = guard.configured_commands(adapter)
    if cmds and all(guard._still_runs(c) for c in cmds) and guard.stale_problem_for(adapter):
        return "stale"
    return "missing"


@dataclass(frozen=True)
class Repair:
    changed: bool
    message: str


def _recent(rec: dict[str, Any], now: float) -> list[float]:
    return [t for t in (rec.get("repairs") or []) if isinstance(t, (int, float)) and now - t < WINDOW_S]


def repair(adapter, *, now: float | None = None) -> Repair:
    """Put this agent's hook back if a person protected it and it is gone. Writes nothing in every
    other case, and says why."""
    now = time.time() if now is None else now
    state = state_for(adapter)
    if state != "missing":
        return Repair(False, f"{adapter.label}: nothing to do ({state})")
    if not adapter.config.parent.is_dir():
        return Repair(False, f"{adapter.label}: its configuration folder is no longer on this "
                             f"machine, so the hook was not put back")
    doc = _load()
    rec = doc["agents"][adapter.key]
    recent = _recent(rec, now)
    if len(recent) >= MAX_REPAIRS:
        return Repair(False, f"{adapter.label}: the guard hook was removed {len(recent)} times in "
                             f"the last hour, so mcpgawk stopped putting it back. Something on "
                             f"this machine keeps removing it; run `mcpgawk` to look.")
    wanted = [c for c in (rec.get("commands") or []) if isinstance(c, str)]
    interpreter = _interpreter_of(wanted)
    # ONLY the recorded interpreter AND script. A repair run from another mcpgawk would otherwise
    # re-point the hook at whichever install happened to run it. Compared as (interpreter, script),
    # not as the whole string: the launcher form and the mode's exit code change with W1 class C
    # and with the machine's mode, and a record from before either must still be put back (in the
    # form this machine needs now).
    pointed = {(m.group(1), m.group(2)) for m in map(guard._HOOK_CMD.match, wanted) if m}
    if (interpreter is None or not all(guard._still_runs(c) for c in wanted)
            or (interpreter, str(guard.hook_script_path())) not in pointed):
        return Repair(False, f"{adapter.label}: the guard hook is gone and this copy of mcpgawk "
                             f"cannot put back the one that was installed. Run `mcpgawk` in your "
                             f"own terminal to install it again.")
    guard.install_for(adapter, python=interpreter)
    if guard.hook_health_for(adapter) != "ok":
        return Repair(False, f"{adapter.label}: the guard hook is gone and could not be put back. "
                             f"Run `mcpgawk` in your own terminal.")
    rec["repairs"] = recent + [now]
    rec["last_repair"] = _stamp()
    _save(doc)
    return Repair(True, f"{adapter.label}: the guard hook had been removed, not by you; mcpgawk "
                        f"put back the one you installed. Calls made while it was gone were not "
                        f"checked. To remove it for good, run `mcpgawk guard uninstall`.")


def _interpreter_of(commands: list[str]) -> str | None:
    for c in commands:
        m = guard._HOOK_CMD.match(c)
        if m is not None:
            return m.group(1)
    return None


#: How long a put-back stays reported after it happened. A page that refreshes every few seconds
#: would otherwise show it for one tick.
REPORT_S = 24 * 3600


def watch_all(*, now: float | None = None) -> list[dict[str, Any]]:
    """The whole pass, for the runs a person already makes (`mcpgawk status`, a panel refresh):
    remember working hooks that predate the record, put back what is missing, and return one entry
    per agent there is something to SAY about: `{"key", "label", "changed", "message"}`. Empty
    when everything is fine. Never raises: a view must still draw."""
    now = time.time() if now is None else now
    out: list[dict[str, Any]] = []
    try:
        from . import agents
        present = [a for a in agents.ADAPTERS.values() if a.config.parent.is_dir()]
        seed(present)
    except Exception:                              # noqa: BLE001
        return out
    for adapter in present:
        try:
            state = state_for(adapter)
            if state == "missing":
                res = repair(adapter, now=now)
                out.append({"key": adapter.key, "label": adapter.label, "changed": res.changed,
                            "message": res.message})
            elif state == "blocked-by-policy":
                out.append({"key": adapter.key, "label": adapter.label, "changed": False,
                            "message": f"{adapter.label}: " + str(guard.hook_problem_for(adapter))})
            elif state == "managed-unrunnable":
                blk = guard.managed_hook_unrunnable(adapter.fmt)
                out.append({"key": adapter.key, "label": adapter.label, "changed": False,
                            "message": f"{adapter.label}: a machine-wide guard hook is here that "
                                       f"this account cannot run"
                                       + (f" ({blk[1]})" if blk else "")
                                       + ", so every MCP call is BLOCKED."})
            elif state == "stale":
                out.append({"key": adapter.key, "label": adapter.label, "changed": False,
                            "message": str(guard.stale_problem_for(adapter))})
            elif state == "ok":
                rec = _load()["agents"].get(adapter.key) or {}
                last = [t for t in (rec.get("repairs") or []) if isinstance(t, (int, float))]
                if last and now - max(last) < REPORT_S:
                    when = time.strftime("%Y-%m-%d %H:%M", time.localtime(max(last)))
                    out.append({"key": adapter.key, "label": adapter.label, "changed": False,
                                "message": f"{adapter.label}: the guard hook had been removed, not "
                                           f"by you; mcpgawk put back the one you installed at "
                                           f"{when}. Calls made while it was gone were not checked. "
                                           f"To remove it for good, run `mcpgawk guard uninstall`."})
        except Exception as exc:                   # noqa: BLE001 - one agent must not stop the rest
            out.append({"key": adapter.key, "label": adapter.label, "changed": False,
                        "message": f"{adapter.label}: its guard hook could not be checked "
                                   f"({type(exc).__name__})."})
    return out
