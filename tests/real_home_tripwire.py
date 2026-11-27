"""What the real-home tripwire compares, and how it names the writer.

The fixture is public_conftest._the_real_home_state_must_survive_the_suite, run by BOTH suites
since 2026-11-27 (W7). This module travels to the public repo with that conftest
(scripts/public_sync.py, CONFTEST_SUPPORT), so it imports nothing but the standard library.

WHY THIS IS ITS OWN MODULE (2026-11-22). The tripwire's single message guessed "a STALE SHIPPED
ARTEFACT on PATH" for every diff. The same false lead was rediscovered by hand at least four
times (2026-08-15, 08-16, 09-10, 11-22), and three of those diffs were not tests at all:
  - the agent running the suite made MCP calls, and the installed guard hook appended them to
    ~/.mcpgawk/calls.jsonl;
  - a live panel or monitor daemon checkpointed its SQLite WAL;
  - a live mcpgawk job replaced history.json / guard-baseline.json.
A contaminated red misleads like a green. So the diff is explained here:
  - appended calls.jsonl rows that ALL carry the session id of a real Claude Code transcript on
    this machine are provably the agent's own calls. A test never runs under such an id. They are
    reported and do not fail the run;
  - every other diff still fails, with the live mcpgawk processes named, so the next reader
    starts from the writer instead of a reinstall.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

Snapshot = dict[str, tuple[int, int, int]]

CALL_LOG = "calls.jsonl"


def snapshot(dirs: tuple[Path, ...]) -> Snapshot:
    state: Snapshot = {}
    for real in dirs:
        if not real.is_dir():
            continue
        for p in real.rglob("*"):
            try:
                st = p.stat()
            except OSError:
                continue
            state[str(p)] = (st.st_ino, st.st_mtime_ns, st.st_size)
    return state


def agent_session_ids(home: Path) -> set[str]:
    """Session ids of the Claude Code transcripts on this machine (~/.claude/projects/*/<id>.jsonl)."""
    root = home / ".claude" / "projects"
    if not root.is_dir():
        return set()
    return {p.stem for p in root.glob("*/*.jsonl")}


def _appended_rows(path: Path, old_size: int, new_size: int) -> list[dict] | None:
    """The rows added after old_size, or None if any of them is not a JSON object."""
    try:
        with path.open("rb") as fh:
            fh.seek(old_size)
            chunk = fh.read(new_size - old_size)
    except OSError:
        return None
    rows = []
    for line in chunk.decode("utf-8", "replace").splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            return None
        if not isinstance(row, dict):
            return None
        rows.append(row)
    return rows


def explain(before: Snapshot, after: Snapshot, sessions: set[str]) -> tuple[list[str], list[str]]:
    """(failures, attributed). `attributed` are diffs proven to come from a live agent session."""
    failures: list[str] = []
    attributed: list[str] = []
    for path in sorted(set(before) | set(after)):
        if path not in after:
            failures.append(f"REMOVED  {path}")
            continue
        if path not in before:
            failures.append(f"CREATED  {path}")
            continue
        if before[path] == after[path]:
            continue
        (ino0, _, size0), (ino1, _, size1) = before[path], after[path]
        if Path(path).name == CALL_LOG and ino0 == ino1 and size1 > size0:
            rows = _appended_rows(Path(path), size0, size1)
            if rows and all(str(r.get("session", "")) in sessions for r in rows):
                servers = sorted({str(r.get("server", "?")) for r in rows})
                attributed.append(
                    f"APPENDED {path}: {len(rows)} row(s) from live agent session(s) "
                    f"{sorted({str(r['session']) for r in rows})} (servers {servers}); the "
                    "installed guard hook recorded the agent's own MCP calls, not a test")
                continue
        failures.append(f"REWRITTEN {path} (ino/mtime/size {before[path]} -> {after[path]})")
    return failures, attributed


def live_mcpgawk_processes() -> list[str]:
    """Running processes that write ~/.mcpgawk or ~/.gawk (panel, monitor, wrap, hook watch)."""
    try:
        out = subprocess.run(["ps", "-Ao", "pid=,command="], capture_output=True, text=True,
                             timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return ["(could not list processes)"]
    keep = []
    for line in out.splitlines():
        low = line.lower()
        if "pytest" in low or "real_home_tripwire" in low:
            continue
        if any(k in low for k in ("mcpgawk", "gawk_platform", "gawk serve", "hook_watch")):
            keep.append(line.strip()[:160])
    return keep


def message(failures: list[str], attributed: list[str], processes: list[str]) -> str:
    text = ("the test suite touched the operator's REAL ~/.gawk or ~/.mcpgawk state:\n  "
            + "\n  ".join(failures))
    if attributed:
        text += "\nAlso seen, and NOT counted (proven to be a live agent):\n  " + "\n  ".join(attributed)
    if processes:
        text += ("\nLive mcpgawk processes on this machine, the likeliest writers (a panel, a "
                 "monitor daemon or a hook-watch job; stop them and re-run):\n  "
                 + "\n  ".join(processes))
    else:
        text += ("\nNo live mcpgawk process was found, so suspect a STALE SHIPPED ARTEFACT on PATH "
                 "that predates a state-redirect env var (the journey tests run `mcpgawk` from "
                 "PATH). Reinstall it from the current source, e.g. "
                 "`uv tool install --force --no-cache .`, and re-run.")
    return text
