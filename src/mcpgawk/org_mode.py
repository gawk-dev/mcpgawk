"""One MCP call on a laptop in organisation mode (enterprise plane, slice S3b).

The guard hook loads this file by path, and ONLY when `org-anchor.json` exists in the root-owned
anchor folder; a personal machine pays one lstat and imports nothing from here.

What it does for one call, in order, and every "no" is a hold (fail closed, the stated choice for
this control, docs/plan-enterprise-plane-build-2026-11-21.md):

1. The organisation anchor must be trusted. A file that is there but fails the ownership or format
   checks HOLDS everything and says why: only an administrator can put a file in that folder, so a
   broken one is a broken organisation set-up, not a personal machine.
2. The stored signed list (`org-catalogue.json` beside the history store) must verify against the
   anchor on every call (org_sign.accept_catalogue, stored=True, so the 14-day grace applies).
3. The server is named by the record key the projection resolves the configured name to; two keys
   answering to one name hold (ambiguous). The id is org_report.server_id of that key, the same id
   the machine report sends.
4. org_guard.decide: allow only a tool whose fingerprint on this laptop equals the approved one.

A personally approved baseline never produces an allow here: the projection's `servers` rows are not
read at all.

STATED LIMITS (local state is unsigned):
- An agent that can write the history folder can replace `org-catalogue.json` with an OLDER list
  that is still validly signed and not expired, undoing a later revocation until that list expires.
  The machine report carries the version in use so the plane can see it (S4).
- The laptop's own last sighting is unsigned (org_guard's docstring).
- A catalogue entry binds a server's configured NAME (key before any `#`) plus its tool
  fingerprints; a different server given the same name and the identical surface would match.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any


def _sibling(name: str):
    """Same loader as org_trust._sibling: the package's copy if imported, else by path."""
    import importlib
    import importlib.util
    import sys
    mod = sys.modules.get(f"mcpgawk.{name}") or sys.modules.get(f"_mcpgawk_{name}")
    if mod is not None:
        return mod
    if __package__:
        return importlib.import_module(f"{__package__}.{name}")
    path = Path(__file__).resolve().with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(f"_mcpgawk_{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(spec.name, None)        # half-loaded is not loaded (audit 2026-11-22 row 6)
        raise
    return module


ORG_CATALOGUE_FILE = "org-catalogue.json"


@dataclass(frozen=True)
class OrgCall:
    allow: bool
    code: str
    reason: str = ""
    approved_props: list[str] | None = None
    notice: str = ""


def _hold(code: str, server: str, tool: str, why: str) -> OrgCall:
    return OrgCall(False, code, f"mcpgawk is blocking {server}.{tool}: {why}")


# ── the organisation's minimum mcpgawk version (phase 1, item 1c) ─────────────────────────────────
#: docs/spec-plane-phase1-2026-12-24.md, S18 and S19. Wording approved 24 Dec 2026 (the founder's "continue", plan D28).
BELOW_MIN_VERSION_WORDS = (
    "your organisation requires mcpgawk {floor} or later, and this machine has {version}. Every MCP "
    "call is blocked until mcpgawk is updated. Ask your IT team, or run the update your organisation "
    "uses.")
UNKNOWN_VERSION_WORDS = (
    "your organisation requires mcpgawk {floor} or later, and this install cannot tell its own "
    "version. Ask your IT team to reinstall mcpgawk.")


def _own_version_text() -> str | None:
    """This install's version, from the ONE resolver the package uses for `mcpgawk.__version__`
    (`_version.py`, loaded by path here: the hook never imports the package), so the hook compares
    the very string this machine's report sends the plane. Never from the environment
    (non-negotiable 8). The resolver reads the installed package's metadata, or, in a source tree,
    the pyproject.toml above the package: both sit where the hook's own code sits, so whoever could
    change them could change the hook. Its "0+unknown", and any error, cannot be told: held (D7).
    Called only when the anchor carries a floor, so a personal machine and an organisation without
    one pay nothing."""
    return _sibling("_version").resolve()


def _three(text: Any) -> tuple[int, int, int] | None:
    """(major, minor, patch) for exactly `N.N.N`, optionally followed by a `+local` tag. Anything
    else (a source tree's "0+unknown", a pre-release, a dev build) is None: it cannot be told."""
    import re
    m = (re.fullmatch(r"([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(\+[A-Za-z0-9.]+)?", text)
         if isinstance(text, str) else None)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def _below_floor(floor: str, server: str, tool: str) -> OrgCall | None:
    """The hold when this install is below the anchor's floor or cannot tell its own version
    (decision D7: hold); None when it is at or above it."""
    want = _three(floor)
    try:
        text = _own_version_text()
    except Exception:                               # noqa: BLE001 - no metadata: cannot be told
        text = None
    mine = _three(text)
    if want is None or mine is None:
        return _hold("below-min-version", server, tool, UNKNOWN_VERSION_WORDS.format(floor=floor))
    if mine < want:
        return _hold("below-min-version", server, tool,
                     BELOW_MIN_VERSION_WORDS.format(floor=floor, version=text))
    return None


def catalogue_path(store_path: Path) -> Path:
    return Path(store_path).with_name(ORG_CATALOGUE_FILE)


#: The signed strong list (catalogue v2, spec 2026-12-12 section 11): a second document beside
#: the list, in its own file, so an older mcpgawk on this machine reads the list as it always did.
ORG_STRONG_FILE = "org-catalogue2.json"


def strong_path(store_path: Path) -> Path:
    return Path(store_path).with_name(ORG_STRONG_FILE)


def strong_entries(store_path: Path, signed: Any, anchor: Any, now: datetime, read=None,
                   only: Any = None) -> dict | None:
    """The strong list's entries when this machine holds one that verifies beside the accepted
    list `signed`, else None: absent, unreadable, for another list, or not signed by the
    organisation. None is never a hold; the list alone then decides, as before."""
    try:
        path = strong_path(store_path)
        doc = json.loads(read(path) if read is not None else path.read_text(encoding="utf-8"))
        v = _sibling("org_sign").accept_strong(doc, signed, anchor, now=now, only=only)
    except Exception:                               # noqa: BLE001 - no strong list, never a crash
        return None
    return v.entries if v.ok else None


def _reporting(store_path: Path, read=None) -> bool:
    """Whether this laptop reports to its organisation: `org.json` beside the store holds the machine
    token the plane issued (org.path()'s default place). Read with the hook's reader when given; the
    hook never reads an environment variable to find it. Anything unreadable is "not reporting",
    which says less, never more."""
    try:
        p = Path(store_path).with_name("org.json")
        doc = json.loads(read(p) if read is not None else p.read_text(encoding="utf-8"))
        tok = doc.get("machine_token") if isinstance(doc, dict) else None
        return isinstance(tok, str) and bool(tok)
    except Exception:                               # noqa: BLE001 - never a reason to stop the call
        return False


def _org_ids(projection: dict[str, Any] | None, org_report):
    """`key -> [organisation id, old id?]` from the projection's `org_ids` (history._org_ids;
    FOUNDER 9 Dec 2026). A projection written before it, or a malformed row: `server_id(key)`, the
    id every record had until then."""
    import re
    table = projection.get("org_ids") if isinstance(projection, dict) else None

    def ids(key: str) -> list[str]:
        got = table.get(key) if isinstance(table, dict) else None
        if (isinstance(got, list) and 1 <= len(got) <= 2
                and all(isinstance(i, str) and re.match(r"^[a-f0-9]{20}$", i) for i in got)):
            return list(got)
        return [org_report.server_id(key)]
    return ids


def decide_call(*, server: str, tool: str, keys: list[str], projection: dict[str, Any] | None,
                store_path: Path, now: datetime, read=None) -> OrgCall:
    """The organisation's answer for one call. `keys` are the record keys the configured name
    resolves to; `projection` is the parsed, FRESH guard projection, or None when there is none."""
    org_trust = _sibling("org_trust")
    anchor = org_trust.read_org_anchor()
    if anchor.status != "trusted":
        return _hold("anchor-untrusted", server, tool,
                     f"this laptop's organisation set-up cannot be trusted ({anchor.why or anchor.status}). "
                     f"Ask your IT team to reinstall it.")
    if anchor.min_version is not None:
        # Before the list is read: below the floor nothing this install would decide is trusted.
        low = _below_floor(anchor.min_version, server, tool)
        if low is not None:
            return low
    try:
        # `read`: the guard hook's agent-writable-file reader (regular files only, never blocking);
        # anything it refuses raises past this function, and the hook holds the call.
        path = catalogue_path(store_path)
        signed = json.loads(read(path) if read is not None else path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return _hold("no-catalogue", server, tool,
                     "this laptop has not received your organisation's approved list yet.")
    except (OSError, ValueError):
        return _hold("no-catalogue", server, tool,
                     "this laptop's copy of your organisation's approved list is unreadable.")
    org_sign = _sibling("org_sign")
    verdict = org_sign.accept_catalogue(signed, anchor, seen=None, now=now, stored=True)
    if not verdict.ok:
        return _hold(f"catalogue-{verdict.code}", server, tool,
                     f"your organisation's approved list is not usable here ({verdict.why}). "
                     f"Every MCP call is blocked until an approver signs a new one.")
    org_report = _sibling("org_report")
    keys = list(keys) or [f"mcp:{server}"]
    ids_of = _org_ids(projection, org_report)
    if len({ids_of(k)[0] for k in keys}) > 1:
        return _hold("ambiguous", server, tool,
                     "two different servers in your agent's configuration answer to this name. "
                     "Rename one.")
    # Several keys with ONE id: the same server under two logins (`mcp:x#<fp>`). Every one must
    # pass; the most restrictive answer stands.
    seen_all = projection.get("org_seen") if isinstance(projection, dict) else None

    def _of(table: str, key: str):
        """One record's value in a top-level projection table, or None (an older writer)."""
        t = projection.get(table) if isinstance(projection, dict) else None
        return t.get(key) if isinstance(t, dict) else None
    org_guard = _sibling("org_guard")
    reporting = _reporting(store_path, read)
    notice = org_sign.expiry_notice(verdict)
    allowed = None
    wanted = {i for k in keys for i in ids_of(k)}
    signed2 = strong_entries(store_path, signed, anchor, now, read, only=wanted)
    for key in keys:
        seen = seen_all.get(key) if isinstance(seen_all, dict) else None
        ids = ids_of(key)
        pin = _of("org_pin", key)
        strong, seen2 = org_guard.candidates_from(_of("org_strong", key), pin, seen)
        # ids[1]: MIGRATION, a list an earlier-release approver signed under the old config-name id
        # still applies, for one release (org_guard.entry_for_ids). Remove in the release after
        # next (FOUNDER 9 Dec 2026).
        d = org_guard.decide(verdict.catalogue, group=anchor.group,
                             server_id=ids[0], tool=tool,
                             seen=seen if isinstance(seen, dict) else None, server=server,
                             reporting=reporting, also_id=ids[1] if len(ids) > 1 else None,
                             # The table O1 to O4 (spec 2026-12-12 section 6). Absent in a guard
                             # file an older mcpgawk wrote: the answer is then the older one.
                             pin=pin, strong=strong, seen2=seen2, signed2=signed2,
                             last2=org_guard.last_scan(_of("org_strong", key), pin),
                             # a lone-surrogate mark holds the server whole (second review, B1)
                             lone=_of("org_lone", key))
        if not d.allow:
            return OrgCall(False, d.code, d.reason, notice=notice)
        allowed = d
    return OrgCall(True, "approved", approved_props=allowed.approved_props, notice=notice)
