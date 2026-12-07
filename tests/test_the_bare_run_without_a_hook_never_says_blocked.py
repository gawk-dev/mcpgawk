"""The first run's closing report, printed by bare `mcpgawk` (`cli.main([])`), on a machine with NO
guard hook: a changed server is said with hold.NO_HOOK_THEM's words and never "blocked from calling
them" (FOUNDER, 6 Dec 2026, "Ok": blocked only where a guard hook is installed; 0.1.97 release
proof).

tests/test_the_closing_report_says_blocked_by_hook_cover.py drives `protect.protection_report`
directly and stubs the cover for the bare run. Here neither the cover nor the report is stubbed:
the machine really has no hook (no agent folder in the temp home, so the run installs none), and
the store holds a real changed server (the `changed_server` fixture). Only discovery and the scan
the bare run performs are stubbed (no server is launched). HOME and every store are in tmp_path.
"""
from __future__ import annotations

import mcpgawk.cli as cli
import mcpgawk.discover as discover
import mcpgawk.protect as protect
from mcpgawk import hold, status

HEAD = "1 server(s) changed since you approved them —"


def test_the_bare_run_on_a_machine_with_no_hook_never_says_blocked(changed_server, tmp_path,
                                                                    monkeypatch, capsys):
    changed_server.add("six", "hint-narrowed")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("MCPGAWK_HISTORY", changed_server.path)
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.setattr(protect, "load_consent", lambda *a, **k: protect.REMOTE_ONLY)
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {})
    monkeypatch.setattr(cli, "_tracked_scan", lambda *a, **k: 0)          # no server launched
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)
    assert status.hold_cover_here() == hold.COVER_NONE, "precondition: this machine has a hook"

    cli.main([])
    out = " ".join(capsys.readouterr().out.split())

    assert HEAD in out, f"vacuous: the changed server is not in the closing report:\n{out}"
    assert f"{HEAD} {hold.NO_HOOK_THEM}: six" in out, out
    assert "blocked from calling them" not in out, out
    assert status.hold_cover_here() == hold.COVER_NONE, "the bare run installed a hook after all"
