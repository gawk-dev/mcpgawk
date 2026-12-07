"""The scan's two credentials lines agree.

The founder's fleet scan, 7 Dec 2026, printed "4 need credentials before they can be scanned." in the
summary (every server that needs a sign-in, a set-aside one included), then named robinhood-trading as
set aside, then "3 server(s) need credentials." Nothing said that the 3 were the other three. With a
server set aside the last line now says "The other 3"; with none it is unchanged.
"""
from __future__ import annotations

import types

from mcpgawk import cli


class _Row:
    def __init__(self, name: str) -> None:
        self.name, self.needs_auth = name, True


def _run(monkeypatch, capsys, aside: dict[str, str]) -> str:
    from mcpgawk import remote_login
    monkeypatch.setattr(remote_login, "signin_aside", lambda *a, **k: aside)
    monkeypatch.setattr(cli.terminal, "stdin_is_terminal", lambda: False)
    rows = [_Row("figma"), _Row("vercel"), _Row("codex-figma"), _Row("robinhood-trading")]
    cli._offer_batched_auth(rows, types.SimpleNamespace(yes=False), {})
    return capsys.readouterr().err


def test_with_one_set_aside_the_last_line_says_the_other_three(monkeypatch, capsys):
    err = _run(monkeypatch, capsys, {"robinhood-trading": "2026-09-15"})
    assert "Set aside by you, not asked: robinhood-trading" in err, err
    assert "The other 3 server(s) need credentials." in err, err
    assert err.index("Set aside by you") < err.index("The other 3"), err


def test_with_none_set_aside_the_line_is_unchanged(monkeypatch, capsys):
    err = _run(monkeypatch, capsys, {})
    assert "  4 server(s) need credentials." in err, err
    assert "The other" not in err and "Set aside" not in err, err
