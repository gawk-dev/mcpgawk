"""The first sixty seconds — what a brand-new user sees.

Written after running the actual new-user path on a clean machine (fresh install, empty HOME, two
MCP servers configured in an agent config) rather than reasoning about it. Two things that would
put a first-time user off turned up immediately, and neither was visible from any existing test:

  * the SERVER's stderr flooded the report — npm deprecation warnings and a "new version of npm
    available" notice in the middle of a security tool's output, which reads as broken;
  * the front door asked the launch question, the user answered, and then the scan underneath
    re-announced the same warning — which reads as though the answer was ignored, and undermines
    the "asked once, then remembered" promise the prompt makes.
"""
from __future__ import annotations

import asyncio

from mcpgawk import consent
from mcpgawk.probe import _stderr_tail, probe_stdio


class _Err:
    def __init__(self) -> None:
        self.text = ""

    def write(self, s: str) -> None:
        self.text += s

    def flush(self) -> None:
        pass


# --- the server's noise stays out of our report ------------------------------------------------ #

def test_a_healthy_servers_chatter_never_reaches_the_user(capfd):
    """A server that starts fine but prints to stderr (npm does, constantly) must not appear in
    our output. Asserted on the REAL captured streams, since the leak was through the child
    process rather than through anything Python printed."""
    snap = asyncio.run(probe_stdio(
        "noisy", "sh", ["-c", "echo 'npm warn deprecated glob@10.5.0' >&2; sleep 0.2"], timeout=10))
    out, err = capfd.readouterr()
    assert "npm warn" not in out and "npm warn" not in err, (
        "the server's stderr reached the user's terminal")
    assert snap.error, "this fixture is not an MCP server; it should still fail cleanly"


def test_the_failure_reason_is_captured_even_though_it_is_not_yet_displayed(tmp_path):
    """probe captures what the server said, so a config pointing at a deleted file has a real
    diagnosis available. Displaying it is deliberately NOT done yet (see fleet.state_of): redact()
    mangles ordinary paths. This pins the capture so that work has something to build on."""
    snap = asyncio.run(probe_stdio("gone", "python3", ["/nonexistent/server.py"], timeout=10))
    assert snap.error
    assert "the server said:" in snap.error, "the server's own explanation was discarded"


def test_stderr_tail_drops_package_manager_notices():
    import tempfile

    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as fh:
        fh.write("npm notice New minor version of npm available!\nreal failure here\n"
                 "npm notice To update run: npm install -g npm\n")
        assert _stderr_tail(fh) == "real failure here"


def test_stderr_tail_is_empty_when_the_server_said_nothing():
    import tempfile

    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as fh:
        fh.write("\n   \n")
        assert _stderr_tail(fh) == ""


# --- ledger 113 (1c): a local process is never "unreachable" ------------------------------------ #

def test_a_stdio_child_that_exits_silently_is_server_failed_not_unreachable():
    snap = asyncio.run(probe_stdio("silent", "sh", ["-c", "exit 1"], timeout=10))
    assert snap.error and snap.error_kind == "server-failed"
    assert "exited before answering initialize; it printed nothing" in snap.error
    assert "the server said:" not in snap.error                 # nothing was said; do not pretend


def test_a_missing_stdio_binary_is_command_missing():
    snap = asyncio.run(probe_stdio("gone", "definitely-not-a-real-binary-xyz", [], timeout=10))
    assert snap.error and snap.error_kind == "command-missing"


def test_network_transports_keep_their_own_kinds():
    from mcpgawk.probe import _kind_of
    assert _kind_of(ConnectionRefusedError("refused"), None, "http") == "connect-failed"
    assert _kind_of(RuntimeError("no route"), None, "sse") == "unreachable"
    assert _kind_of(RuntimeError("closed"), None, "stdio") == "server-failed"


# --- ledger 113 (1d): --no-track writes nothing, the run log included ------------------------------ #

def test_no_track_never_opens_the_run_log(monkeypatch, tmp_path, capsys):
    """The registry crawl scans on a read-only rootfs under --no-track; a run log that still opened
    there printed 'run log close failed (disk I/O error)' beside the server's own stderr."""
    from mcpgawk import cli
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "no-such-dir" / "runs.db"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    code = cli.main(["scan", "--stdio", "sh -c 'exit 1'", "--yes", "--no-track", "--json"])
    assert code != 0                                           # the server failed; that is reported
    assert not (tmp_path / "no-such-dir").exists()             # and nothing was written for it
    assert "run log" not in capsys.readouterr().err


def test_a_tracked_scan_still_records_its_run(monkeypatch, tmp_path):
    from mcpgawk import cli, runlog
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    cli.main(["scan", "--stdio", "sh -c 'exit 1'", "--yes", "--json"])
    assert (tmp_path / "runs.db").exists()
    assert any(r.kind == "scan" for r in runlog.list_runs(limit=5))


# --- ledger 114: the two failure causes the registry crawl saw most get a next step ------------- #

def test_uvs_own_from_line_is_quoted_verbatim_as_the_hint():
    from mcpgawk.probe import _cause_hint
    detail = ("error: Failed to spawn: `truesignal` ⏎   Caused by: No such file or directory ⏎ "
              "Use `uvx --from truesignal-cli truesignal-mcp` instead.")
    assert _cause_hint(detail) == "Use `uvx --from truesignal-cli truesignal-mcp` instead."


def test_the_fastmcp_rename_gets_the_pin_or_migrate_hint():
    from mcpgawk.probe import _cause_hint
    hint = _cause_hint("Traceback ⏎ ModuleNotFoundError: No module named 'mcp.server.fastmcp'")
    assert hint and "mcp<2" in hint and "mcp.server.mcpserver" in hint


def test_an_unrecognised_cause_gets_no_invented_hint():
    from mcpgawk.probe import _cause_hint
    assert _cause_hint("Error: Cannot find module '/srv/dist/index.js'") is None
    assert _cause_hint("") is None


def test_the_hint_rides_on_the_real_probe_error_after_what_the_server_said():
    snap = asyncio.run(probe_stdio(
        "nosuchscript", "sh",
        ["-c", "echo 'Use `uvx --from demo-cli demo-mcp` instead.' >&2; exit 1"], timeout=10))
    assert snap.error and snap.error_kind == "server-failed"
    said, _, hint = snap.error.partition(" — hint: ")
    assert "the server said:" in said                       # the crawl's prefix, untouched
    assert hint == "Use `uvx --from demo-cli demo-mcp` instead."


# --- asked once means asked once ---------------------------------------------------------------- #

def test_the_scan_does_not_re_ask_after_the_front_door_asked(monkeypatch):
    """The front door asks with fuller disclosure and remembers. Re-announcing underneath made a
    first run ask, get an answer, and immediately restate the warning."""
    monkeypatch.setenv(consent.CONSENT_GIVEN_ENV, "1")
    err = _Err()
    targets = [("local", {"command": "npx", "args": ["-y", "srv"]})]
    approved = consent.gate_stdio_consent(targets, assume_yes=True, err=err)
    assert len(approved) == 1, "consent already given must still launch"
    assert err.text == "", f"the scan re-announced after the front door asked: {err.text!r}"


def test_without_that_signal_the_scan_still_announces(monkeypatch):
    """The suppression must never become a silent way to launch code unannounced."""
    monkeypatch.delenv(consent.CONSENT_GIVEN_ENV, raising=False)
    err = _Err()
    consent.gate_stdio_consent([("local", {"command": "npx", "args": ["-y", "srv"]})],
                               assume_yes=True, err=err)
    assert "would be LAUNCHED" in err.text


def test_the_signal_alone_never_authorises_a_launch(monkeypatch):
    """It is honoured only TOGETHER with an explicit yes. On its own it must not turn a
    default-deny run into a launching one — otherwise a stray env var silently grants consent."""
    monkeypatch.setenv(consent.CONSENT_GIVEN_ENV, "1")
    err = _Err()
    approved = consent.gate_stdio_consent(
        [("local", {"command": "npx", "args": ["-y", "srv"]}),
         ("remote", {"url": "https://example.com/mcp"})],
        assume_yes=False, stdin_isatty=False, err=err)
    assert [n for n, _ in approved] == ["remote"], "a local server was launched without consent"


# --- B5: honest degradation when the machine cannot run behavioural checking ------------------- #
#
# The same failure class as the Windsurf adapter that installed cleanly and checked nothing:
# a machine without Node or Docker CANNOT run the free behavioural tier, and quietly falling back
# to name-only checks would let the narrower guarantee wear the stronger one's clothes. These pin
# that the degradation is said out loud, names the missing dependency, and never offers a dead
# command.

def _no_node(monkeypatch):
    import shutil as _sh

    from mcpgawk import capability

    real_which = _sh.which
    monkeypatch.setattr(capability.shutil, "which",
                        lambda name: None if name in ("node", "docker") else real_which(name))


def test_degraded_machine_status_says_behavioural_checking_is_unavailable(monkeypatch, tmp_path):
    from mcpgawk.status import collect_and_render

    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    _no_node(monkeypatch)
    out = collect_and_render()
    assert "UNAVAILABLE" in out
    assert "Node.js" in out, "the WHY must be named"
    # Docker is optional (FOUNDER 2026-09-16): its absence is never the reason, and it is not pushed.
    assert "container runtime" not in out and "docker" not in out.lower()
    assert "DECLARED surface only" in out, "the weaker remaining guarantee must be stated"
    assert "mcpgawk verify" not in out, \
        "a dead command was offered — verify cannot run on this machine"


def test_degraded_machine_scan_carries_the_same_line(monkeypatch, tmp_path, capsys):
    from mcpgawk import cli
    from mcpgawk.probe import ServerSnapshot

    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    _no_node(monkeypatch)

    async def fake_probe(name, command, args=None, env=None, timeout=90.0):
        return ServerSnapshot(name="notes", transport="stdio", protocol_version="2025-06-18",
                              tools=[{"name": "read_note", "description": "reads a note"}])

    monkeypatch.setattr(cli, "probe_stdio", fake_probe)
    cli.main(["scan", "--stdio", "python fake"])
    out = capsys.readouterr().out
    assert "UNAVAILABLE" in out and "Node.js" in out


def test_degradation_never_reads_as_a_silent_name_only_fallback(monkeypatch, tmp_path):
    """THE pin. Wherever the degraded machine's status describes name-only checking, the
    unavailability is stated FIRST — the narrow posture must never appear as if it were the
    product working as designed."""
    from mcpgawk.status import collect_and_render

    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    _no_node(monkeypatch)
    out = collect_and_render()
    name_only_at = out.find("NAME only")
    unavailable_at = out.find("UNAVAILABLE")
    assert unavailable_at != -1
    assert name_only_at == -1 or unavailable_at < name_only_at


def test_a_capable_machine_is_not_nagged_about_degradation(monkeypatch, tmp_path):
    import shutil as _sh

    from mcpgawk import capability
    from mcpgawk.status import collect_and_render

    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    real_which = _sh.which
    monkeypatch.setattr(capability.shutil, "which",
                        lambda name: "/usr/bin/fake" if name in ("node", "docker")
                        else real_which(name))
    out = collect_and_render()
    assert "UNAVAILABLE" not in out



def test_stderr_tail_keeps_the_cause_above_the_log_path(tmp_path):
    """mcpgawk-universe, 2026-09-04: the last line of a failed install is a log path, a closing
    brace or a uv hint; the cause is lines above. One line kept left 5 of 25 failures
    undiagnosable. Keep the tail, redacted line by line, and the cause survives."""
    from mcpgawk.probe import STDERR_JOIN
    errlog = tmp_path / "err.log"
    errlog.write_text(
        "npm notice New minor version of npm available\n"
        "npm WARN EBADENGINE Unsupported engine { package: 'x', required: { node: '>=22' } }\n"
        "npm WARN EBADENGINE }\n"
        "npm error A complete log of this run can be found in: /work/npm/_logs/2026-09-04-debug-0.log\n",
        encoding="utf-8")
    with errlog.open("r+", encoding="utf-8") as fh:
        detail = _stderr_tail(fh)
    assert "required: { node: '>=22' }" in detail, "the cause must survive"
    assert "debug-0.log" in detail, "and so must the log path"
    assert "npm notice" not in detail
    assert detail.count(STDERR_JOIN) == 2, "three real lines, two joins"


def test_stderr_tail_is_bounded_and_redacted_per_line(tmp_path):
    from mcpgawk.probe import STDERR_JOIN, STDERR_LINES_KEPT
    errlog = tmp_path / "err.log"
    lines = [f"line {i} " + "x" * 300 for i in range(50)]
    lines.append("Authorization: Bearer sk-live-abcdefghijklmnopqrstuvwxyz0123456789")
    errlog.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with errlog.open("r+", encoding="utf-8") as fh:
        detail = _stderr_tail(fh)
    parts = detail.split(STDERR_JOIN)
    assert len(parts) == STDERR_LINES_KEPT, "only the tail"
    assert all(len(p) <= 200 for p in parts), "each line capped, not only the whole"
    assert "sk-live-abcdefghijklmnopqrstuvwxyz0123456789" not in detail, "redacted at capture"


# ── W3 round 5, 2026-11-25: no Docker is NOT "behavioural checking unavailable" ────────────────────
# FOUNDER 2026-09-16: the proxy sandbox is the default; Docker is optional and never required or
# pushed. The Windows laptop (Node, no Docker) had verified its server in the proxy sandbox, and the
# hook said so, while `status` on the same machine said behavioural checking was UNAVAILABLE.

def _node_but_no_docker(monkeypatch):
    import shutil as _sh

    from mcpgawk import capability

    real_which = _sh.which
    monkeypatch.setattr(capability, "find_node", lambda: "/usr/bin/fake-node")
    monkeypatch.setattr(capability.shutil, "which",
                        lambda name: None if name == "docker" else real_which(name))


def test_node_without_docker_can_run_behavioural_checking(monkeypatch):
    from mcpgawk import capability

    _node_but_no_docker(monkeypatch)
    ok, missing = capability.behavioural_checking()
    assert ok and missing == []
    assert capability.unavailable_line() is None


def test_status_without_docker_does_not_say_unavailable_and_says_what_the_proxy_sees(monkeypatch,
                                                                                    tmp_path):
    from mcpgawk.status import collect_and_render

    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    _node_but_no_docker(monkeypatch)
    out = collect_and_render()
    assert "UNAVAILABLE" not in out and "DECLARED surface only" not in out
    assert "proxy sandbox" in out and "optional" in out, "the narrower containment must still be said"


def test_with_docker_there_is_no_containment_note(monkeypatch):
    import shutil as _sh

    from mcpgawk import capability

    real_which = _sh.which
    monkeypatch.setattr(capability, "find_node", lambda: "/usr/bin/fake-node")
    monkeypatch.setattr(capability.shutil, "which",
                        lambda name: "/usr/bin/fake" if name == "docker" else real_which(name))
    assert capability.containment_note() is None
