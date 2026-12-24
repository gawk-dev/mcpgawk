"""The organisation's trust root (enterprise plane, slice S1).

Device management writes `org-anchor.json` into the same root-owned folder as the personal approval
anchor (approval_lock.ANCHOR_DIRS). It names the organisation, lists the security team's approver
PUBLIC keys (each with an id and validity dates, so keys can be rotated), and gives the address of
the organisation's plane. Private keys never come here: they stay on the approvers' own machines.

It is a separate file from the personal anchor on purpose. An older mcpgawk does not read it at all;
it does not misread it as "not locked". That older versions ignore organisation policy is a stated
limit: every machine report carries the version, and the plane flags machines below the minimum.

Anything wrong makes the file untrusted, with the reason, never trusted by default. The ownership
rule is approval_lock.ownership_problems, shared with the personal anchor. This module reads no
environment variable (non-negotiable 8).
"""
from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any



def _sibling(name: str):
    """A sibling module of this package. The package's copy when it is loaded (in-process callers and
    tests share it, so patches apply), else the guard hook's copy, else loaded by file path the way
    guard_hook._load_sibling does: the hook runs this file with no parent package, where
    `from . import x` raises (tests/test_the_organisation_modules_load_the_way_the_hook_loads_them)."""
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


approval_lock = _sibling("approval_lock")

ORG_ANCHOR_FILE = "org-anchor.json"
ORG_ANCHOR_VERSION = 1
#: Phase 1, item 1c (docs/spec-plane-phase1-2026-12-24.md, decision D5, 24 Dec 2026): `v` 2 is the
#: same document, read the same way. It exists so an administrator can make every client OLDER than
#: this change find the anchor untrusted and hold every call ("written for a newer or unknown
#: version of mcpgawk; update mcpgawk"): those clients read named keys only and so ignore
#: `min_version`. The guide's example stays `v` 1.
ORG_ANCHOR_VERSIONS = (1, 2)
#: `min_version`: exactly three numbers.
_MIN_VERSION = re.compile(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\Z")   # \Z, not $: no trailing newline
#: S20 (wording approved 24 Dec 2026 (the founder's "continue", plan D28)): the reason an anchor with an unreadable floor is
#: untrusted.
BAD_MIN_VERSION = "its minimum version is not a version number like 0.1.108"
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_GROUP = re.compile(r"^(\*|[A-Za-z0-9._-]{1,64}(/[A-Za-z0-9._-]{1,64}){0,7})$")
#: The plane address (FOUNDER 2026-11-24 "https; http on loopback"): https to any host, or plain http
#: to this machine only, for the one-machine demo. A remote http plane would carry the enrolment key
#: and the machine token in the clear, so it is refused.
PLANE_ADDRESS = re.compile(r"^(https://[^/\s]+|http://(127\.0\.0\.1|localhost|\[::1\])(:\d{1,5})?)(/\S*)?$")
_ENROLMENT = re.compile(r"^gawkorg\.[a-z0-9]{8,24}\.[A-Za-z0-9_-]{32,128}$")
#: The characters the plane's report cleaner turns into spaces.
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


@dataclass(frozen=True)
class ApproverKey:
    id: str
    public_key: bytes
    not_before: datetime
    not_after: datetime | None


@dataclass(frozen=True)
class OrgAnchor:
    #: "absent" | "trusted" | "untrusted" (ignored, said) | "unsupported"
    status: str
    organisation: str | None = None
    name: str | None = None
    plane: str | None = None
    enrolment_key: str | None = None
    keys: tuple[ApproverKey, ...] = ()
    group: str = "*"
    member: str | None = None
    #: The lowest mcpgawk version the organisation lets a laptop run ("0.1.108"), or None: no floor.
    #: The guard hook holds every MCP call below it (org_mode.decide_call).
    min_version: str | None = None
    #: The identity provider approvers sign in through (`mcpgawk org login`), when device management
    #: names one: {"issuer", "client_id"}, or {"problem": why} for a block that cannot be read.
    #: Never read by the guard hook: no laptop needs the identity provider to enforce (oidc spec N3).
    oidc: dict[str, str] | None = None
    why: str | None = None
    path: Path | None = None

    def key(self, key_id: str, *, at: datetime) -> bytes | None:
        """The public key with this id if this anchor is trusted and the key is valid at `at`. A time
        without a zone is refused rather than guessed."""
        if self.status != "trusted" or at.tzinfo is None:
            return None
        for k in self.keys:
            if k.id == key_id and k.not_before <= at and (k.not_after is None or at < k.not_after):
                return k.public_key
        return None


def org_anchor_path() -> Path | None:
    """The organisation anchor's path; None where organisation policy is not supported. On Windows it
    is <ProgramData>\\mcpgawk\\org-anchor.json (W3); raises OSError when ProgramData cannot be read,
    which the reader turns into "untrusted" (held), never into "no organisation"."""
    import sys
    if sys.platform == "win32":
        d = _sibling("win_trust").org_anchor_dir()     # the one rule the guard hook uses too
        if d is None:
            raise OSError("the ProgramData folder cannot be read")
        return d / ORG_ANCHOR_FILE
    p = approval_lock.anchor_path()
    return p.with_name(ORG_ANCHOR_FILE) if p is not None else None


def _trust_problems(p: Path, st: os.stat_result) -> list[str]:
    """POSIX: root-owned and writable by nobody else (approval_lock.ownership_problems, the ONE rule
    shared with the approval anchor). Windows: the same promise read from the security descriptor
    (win_trust; os.stat cannot say who owns or may write a Windows file)."""
    import sys
    if sys.platform == "win32":
        return _sibling("win_trust").problems(p)
    return approval_lock.ownership_problems(p, st)


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is not None else None


class _Bad(ValueError):
    pass


def _parse(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise _Bad("it is not a readable organisation anchor")
    v = doc.get("v")
    if isinstance(v, bool) or not isinstance(v, int) or v not in ORG_ANCHOR_VERSIONS:
        raise _Bad("it was written for a newer or unknown version of mcpgawk; update mcpgawk")
    org = doc.get("organisation")
    if not isinstance(org, str) or not org.strip() or len(org) > 120:
        raise _Bad("the organisation is missing")
    plane = doc.get("plane")
    if not isinstance(plane, str) or not PLANE_ADDRESS.match(plane):
        raise _Bad("the plane address must be an https:// address (http:// only for 127.0.0.1, "
                   "localhost or [::1])")
    enrol = doc.get("enrolment_key")
    if enrol is not None and (not isinstance(enrol, str) or not _ENROLMENT.match(enrol)):
        raise _Bad("the enrolment key is malformed")
    raw_keys = doc.get("keys")
    if not isinstance(raw_keys, list) or not raw_keys:
        raise _Bad("it lists no approver keys")
    keys: list[ApproverKey] = []
    for k in raw_keys:
        if not isinstance(k, dict) or not isinstance(k.get("id"), str) or not _KEY_ID.match(k["id"]):
            raise _Bad("an approver key id is missing or malformed")
        try:
            pub = base64.b64decode(str(k.get("public_key") or ""), validate=True)
        except (ValueError, TypeError):
            raise _Bad(f"approver key {k['id']}: the public key is not readable") from None
        if len(pub) != 32:
            raise _Bad(f"approver key {k['id']}: an Ed25519 public key is 32 bytes")
        start = _when(k.get("not_before"))
        end = _when(k.get("not_after")) if k.get("not_after") is not None else None
        if start is None or (k.get("not_after") is not None and end is None):
            raise _Bad(f"approver key {k['id']}: a date is not a full date and time with a zone")
        if any(x.id == k["id"] for x in keys):
            raise _Bad(f"two approver keys have the same id ({k['id']})")
        keys.append(ApproverKey(k["id"], pub, start, end))
    name = doc.get("name") if isinstance(doc.get("name"), str) else None
    # The machine's group, written by device management per group profile (S3b). Absent: the
    # organisation as a whole ("*"), which only "*" entries in the catalogue apply to.
    group = doc.get("group", "*")
    if not isinstance(group, str) or not _GROUP.match(group):
        raise _Bad("the group is malformed (use names like engineering/backend)")
    # The person's label, when device management writes one per laptop (`org member`, FOUNDER 9 Dec
    # 2026 "1 yes"; PROPOSED by Claude: the field and that a person cannot change it). Optional, and
    # a malformed one is ignored rather than distrusting the anchor: a label never decides a block.
    member = doc.get("member")
    member = member.strip() if isinstance(member, str) and member.strip() else None
    if member is not None and (len(member) > 200 or _CONTROL.search(member)):
        member = None
    # The floor (phase 1, item 1c). Absent: no floor. Present and unreadable: the anchor is NOT
    # trusted. A label that cannot be read is ignored because a label never decides a block; a floor
    # does, so an unreadable one must never silently mean "no floor".
    floor = None
    if "min_version" in doc:
        floor = doc["min_version"]
        if not isinstance(floor, str) or not _MIN_VERSION.fullmatch(floor):
            raise _Bad(BAD_MIN_VERSION)
    return {"organisation": org.strip(), "name": name, "plane": plane.rstrip("/"),
            "enrolment_key": enrol, "keys": tuple(keys), "group": group, "member": member,
            "min_version": floor, "oidc": _oidc_block(doc.get("oidc"))}


def _oidc_block(raw: Any) -> dict[str, str] | None:
    """The optional `oidc` block. A malformed one never distrusts the anchor (enforcement does not
    depend on it, N3); it is kept as a problem, and `mcpgawk org login` refuses on it instead of
    asking the person which provider to trust."""
    if raw is None:
        return None
    if not isinstance(raw, dict):
        return {"problem": "its sign-in section is not in the expected form"}   # APPROVED wording (FOUNDER 11 Dec 2026)
    issuer, client_id = raw.get("issuer"), raw.get("client_id")
    if (not isinstance(issuer, str) or not isinstance(client_id, str) or not client_id.strip()
            or len(issuer) > 500 or len(client_id) > 500 or _CONTROL.search(issuer + client_id)
            or not re.match(r"^https?://[^/\s]+", issuer)):
        return {"problem": "its sign-in section needs an issuer address and a client ID"}   # APPROVED wording (FOUNDER 11 Dec 2026)
    return {"issuer": issuer, "client_id": client_id}


def read_org_anchor() -> OrgAnchor:
    try:
        p = org_anchor_path()
    except OSError as exc:
        return OrgAnchor("untrusted", why=f"this laptop's organisation folder cannot be found ({exc})")
    if p is None:
        return OrgAnchor("unsupported", why="organisation policy is not available on this "
                                            "operating system yet")
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return OrgAnchor("absent", path=p)
    except OSError as exc:
        return OrgAnchor("untrusted", why=f"cannot read it ({exc.strerror or exc})", path=p)
    problems = _trust_problems(p, st)
    if problems:
        return OrgAnchor("untrusted", why="; ".join(problems), path=p)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return OrgAnchor("untrusted", why="it is not a readable organisation anchor", path=p)
    try:
        fields = _parse(doc)
    except _Bad as exc:
        return OrgAnchor("untrusted", why=str(exc), path=p)
    return OrgAnchor("trusted", path=p, **fields)
