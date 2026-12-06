"""A locked machine, seen from an account that did not lock it (measured 5 Dec 2026, macOS).

The anchor is machine-wide and the key it trusts lives in ONE account's home. In a second account
`mcpgawk approve` asked for the passphrase and then failed on "[Errno 2] No such file", which a
person reads as a wrong passphrase. And a server handed to the agent in a file mcpgawk never read
(`claude --mcp-config FILE`) was blocked by the guard while approve offered only "by name only"."""
import os

from mcpgawk import approval_lock as al
from mcpgawk import cli, history
from tests.test_approval_lock import PASS, _lock
from tests.test_approval_lock import anchor_dir, person, store  # noqa: F401  (fixtures)


def _prompt_must_not_run(*_a, **_k):
    raise AssertionError("a passphrase was asked for in an account that has no key to open")


def test_no_key_in_this_account_refuses_before_any_prompt(store, anchor_dir, monkeypatch):  # noqa: F811
    _lock(store, anchor_dir)
    os.remove(al.key_path(store))                      # the second account: anchor yes, key no
    monkeypatch.setattr(al, "read_passphrase", _prompt_must_not_run)
    signer, say, refused = al.signer_for(store)
    assert signer is None and refused is True
    text = " ".join(say)
    assert "this account has no approval key" in text and "another account" not in text
    assert "Nothing was approved" in text and "Errno" not in text
    assert str(al.key_path(store)) in text


def test_with_the_key_present_the_prompt_still_runs(store, anchor_dir, monkeypatch):  # noqa: F811
    """The other side: the new early exit must not swallow the ordinary path."""
    _lock(store, anchor_dir)
    asked = []
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: asked.append(prompt) or PASS)
    signer, say, refused = al.signer_for(store)
    assert asked and refused is False and signer is not None


def test_an_unlocked_machine_is_untouched_by_the_missing_key(store, anchor_dir, monkeypatch):  # noqa: F811
    monkeypatch.setattr(al, "read_passphrase", _prompt_must_not_run)
    assert al.signer_for(store) == (None, [], False)


def test_approve_of_an_unseen_server_points_at_the_config_file(store, anchor_dir, person,  # noqa: F811
                                                               monkeypatch, capsys):
    monkeypatch.setattr(history, "default_path", lambda: store)
    assert cli.main(["approve", "demo-orders"]) == 2
    err = capsys.readouterr().err
    assert "No tracked server matches 'demo-orders'" in err
    assert "mcpgawk scan FILE" in err and "--mcp-config" in err
    assert err.index("mcpgawk scan FILE") < err.index("--name-only")   # the checked route first
