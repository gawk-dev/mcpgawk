"""Can THIS machine actually run behavioural checking? — asked, answered, never assumed.

Task 0 made behavioural verification free, which made Node.js a free-tier dependency (a container
runtime is optional: see behavioural_checking). B5 is the honesty rule that comes with that: when
Node is missing, every surface
that talks about protection says BEHAVIOURAL CHECKING IS UNAVAILABLE and why — it never quietly
falls back to name-only checks and lets the narrower guarantee wear the stronger one's clothes.
(The same failure class as the Windsurf adapter that installed cleanly and checked nothing:
looking covered while degraded is worse than being visibly degraded.)

One probe, consumed by `status` and the scan. Pure lookups, no subprocesses — this runs on
surfaces a user sees every day, and `shutil.which` is the same evidence the tools themselves use.
"""
from __future__ import annotations

import shutil

from .node_runtime import find_node, install_hint


def behavioural_checking() -> tuple[bool, list[str]]:
    """(available, what is missing). Available means the free behavioural tier can actually run
    here: Node executes the bundled verify engine, which watches each server in its proxy sandbox.

    Docker is NOT required (FOUNDER 2026-09-16: the proxy sandbox is the default; Docker is an
    optional full-containment upgrade, never required or pushed). This used to list a missing
    container runtime as "unavailable", so a machine that HAD verified its servers in the proxy
    sandbox was told calls were checked against the declared surface only (the Windows test laptop,
    2026-11-25). What the proxy does not contain is said by `containment_note`."""
    missing: list[str] = []
    if find_node() is None:
        missing.append(f"Node.js (runs the verify engine) — {install_hint()}")
    return not missing, missing


def containment_note() -> str | None:
    """What the proxy sandbox does and does not cover, when no container runtime is present. Said
    plainly and without a warning mark: it is the default, working as designed. None when Docker is
    there, or when behavioural checking cannot run at all (unavailable_line speaks then)."""
    ok, _ = behavioural_checking()
    if not ok or shutil.which("docker") is not None:
        return None
    return ("behavioural checking runs in a proxy sandbox on this machine: it watches each server's "
            "web traffic (HTTP and HTTPS). Other kinds of traffic are contained only with Docker, "
            "which is optional.")


def unavailable_line() -> str | None:
    """The one sentence every surface shares, or None when behavioural checking can run. One
    wording everywhere, so the degraded state reads the same in `status` and in a scan."""
    ok, missing = behavioural_checking()
    if ok:
        return None
    return ("behavioural checking is UNAVAILABLE on this machine — missing "
            + " and ".join(missing) + ". Until installed, calls are checked against the "
            "DECLARED surface only (names a server author chooses), which is a weaker guarantee.")
