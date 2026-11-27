"""The organisation's signed list on a managed laptop: THE ONE WRITER of org-catalogue.json (W5a slice 3;
docs/w5a-plane-contract-2026-11-24.md).

A list arrives in the plane's reply to a report (org_send). It is stored only if THIS machine's
root-owned anchor verifies it, exactly as the hook verifies it (org_sign.accept_catalogue), and it is
newer than the one held. Kept out of org_send so the module that talks to the plane carries no signing
or verifying code (non-negotiable #1).

Not loaded by the agent hook.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def _catalogue_file() -> Path:
    from . import history, org_mode
    return org_mode.catalogue_path(Path(history.default_path()))


def stored_catalogue_version() -> int | None:
    """The version of the list this laptop holds and would use (the report carries it so the plane
    knows what to send); None when the file is absent or does not verify."""
    # VERIFIED, as the hook verifies it: an edited file claiming a high version would otherwise stop
    # the plane ever sending the real list, and the laptop would hold every call until someone looked.
    try:
        from datetime import datetime, timezone
        from . import org_sign
        from .org_trust import read_org_anchor
        held = json.loads(_catalogue_file().read_text(encoding="utf-8"))
        v = org_sign.accept_catalogue(held, read_org_anchor(), seen=None,
                                      now=datetime.now(timezone.utc), stored=True)
        return v.seen.version if v.ok and v.seen else None
    except Exception:                              # noqa: BLE001 - no number, never a crash
        return None


def take_catalogue(signed: Any, *, now: Any = None) -> dict[str, Any]:
    """Store a signed list from the plane's reply IF this machine's own root-owned anchor verifies
    it and it is newer than the one held. THE ONE WRITER of org-catalogue.json (atomic). Returns
    {"result": "stored"|"same"|"refused", "version"?, "code"?, "why"?, "kept"?}: a refusal keeps
    its reason in words and the version of the list still held (None: none usable), so the person
    is told (P11, FOUNDER 2026-11-27: a laptop with a slow clock was refused a new list and never
    told why; only the code was kept)."""
    from datetime import datetime, timezone
    from . import org_sign
    from .org_trust import read_org_anchor
    now = now or datetime.now(timezone.utc)
    anchor = read_org_anchor()
    path = _catalogue_file()
    seen = None
    try:
        held = json.loads(path.read_text(encoding="utf-8"))
        v = org_sign.accept_catalogue(held, anchor, seen=None, now=now, stored=True)
        seen = v.seen if v.ok else None
    except (OSError, ValueError):
        pass
    verdict = org_sign.accept_catalogue(signed, anchor, seen=seen, now=now)
    if not verdict.ok:
        return {"result": "refused", "code": verdict.code, "why": verdict.why,
                "kept": seen.version if seen is not None else None}
    if seen is not None and verdict.seen.version == seen.version:
        return {"result": "same", "version": seen.version}
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(signed, fh, sort_keys=True)
    os.replace(tmp, path)
    return {"result": "stored", "version": verdict.seen.version}
