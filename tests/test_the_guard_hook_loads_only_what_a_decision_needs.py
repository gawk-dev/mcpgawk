"""The guard hook runs on EVERY MCP call, as a fresh process. On Windows each module it imports costs tens
of milliseconds (Defender scans every file read), and a measured call took about 1 s there against 0.03 s on
the Mac (docs/windows-check-2026-11-21.md, W11). approval_lock imported `tempfile` at the top for the two
places that write a key or anchor, and `tempfile` drags in shutil, bz2, lzma and random: none of
them is needed to decide a call.

Run in a separate interpreter, the way the hook is installed (by file path).
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HOOK = Path(__file__).resolve().parents[1] / "src" / "mcpgawk" / "guard_hook.py"
EVENT = '{"hook_event_name":"PreToolUse","session_id":"t","tool_name":"mcp__x__y","tool_input":{}}'
#: Modules a single decision never needs. Each is a file Windows scans on every call.
#: (fnmatch is not listed: pathlib imports it on some Python versions, and the hook uses pathlib.)
NOT_ON_THE_HOT_PATH = ("tempfile", "shutil", "bz2", "lzma", "random")


def _imports(tmp_path) -> set[str]:
    # A PLAIN environment, as Claude Code gives the hook: the test runner's own variables (an extra
    # PYTHONPATH among them) make Python load importlib.resources, which pulls in tempfile, and that
    # is not what a real hook process does.
    keep = ("PATH", "SYSTEMROOT", "TMPDIR", "TEMP", "TMP", "LANG")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update(HOME=str(tmp_path / "home"), MCPGAWK_HISTORY=str(tmp_path / "history.json"),
               MCPGAWK_SPOOL=str(tmp_path / "calls.jsonl"))
    r = subprocess.run([sys.executable, "-X", "importtime", str(HOOK), "--format", "claude"],
                       input=EVENT, capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr[-1500:]
    return {line.rsplit("|", 1)[-1].strip() for line in r.stderr.splitlines() if line.startswith("import time:")}


def test_a_decision_does_not_load_file_copying_or_compression_modules(tmp_path):
    loaded = _imports(tmp_path)
    assert loaded, "importtime produced nothing; the test is not measuring"
    heavy = sorted(m for m in NOT_ON_THE_HOT_PATH if m in loaded)
    assert not heavy, f"the hook loads {heavy} to decide one call"


def test_writing_a_key_still_works_with_the_lazy_import(tmp_path):
    from mcpgawk import approval_lock as al
    from test_owner_only_is_a_posix_promise import assert_owner_only
    doc, pub = al.create_key("a passphrase long enough")
    path = tmp_path / "k" / "approval-key.json"
    al.write_key(doc, path)
    assert path.is_file()
    assert_owner_only(path)
