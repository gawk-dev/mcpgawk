"""Strong-check test helper: a hand-built sighting with the full-length fields a scan writes."""
from __future__ import annotations


def with_digests(sighting: dict) -> dict:
    """A hand-built sighting given the full-length fields a scan by this build writes
    (`strong_rule`, `items2`, `schemas2`), each derived from its short hash so that an equal short
    hash gives an equal digest. Since the third review (13 Dec 2026) a LOCKED machine allows a call
    only on signed full-length evidence, which an approval of such a sighting carries; a fixture
    without them stands for an older scanner's sighting, held on a locked machine."""
    from mcpgawk import surface_judge
    out = dict(sighting)
    items = out.get("items") or {f"tool.{k}": v for k, v in (out.get("tools") or {}).items()}
    out["strong_rule"] = surface_judge.STRONG_RULE
    out["items2"] = {k: (str(v) * 6)[:64].ljust(64, "0") for k, v in items.items()}
    out["schemas2"] = {k: "2" * 64 for k in items}
    return out
