"""The guard hook on a laptop in organisation mode (enterprise plane S3b; non-negotiables 5, 6, 9).

When device management has put `org-anchor.json` in the root-owned anchor folder, the hook decides
every MCP call by the organisation's signed list, re-verified on every call, and by this laptop's
own last sighting of the server. Anything it cannot establish is a HOLD, never a pass: no list, a
tampered list, an expired list past the grace, an untrusted anchor, an organisation module that
will not load, an exception. A personally approved baseline never produces an allow. Claude
Desktop's own built-in tools still pass, but not when the projection cannot be read.

Driven through `guard_hook.decide`, the same entry point the hook process uses.
"""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mcpgawk import approval_lock as al
from mcpgawk import guard_hook, org_guard, org_mode, org_report, org_sign, org_trust
from test_the_suite_env_is_portable import org_anchor_folder, write_org_anchor

NOW = datetime.now(timezone.utc).replace(microsecond=0)
KEY = "mcp:mailer"


def _event(tool="send", server="mailer", args=None):
    return {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": f"mcp__{server}__{tool}",
            "tool_input": args or {}}


def _sighting(send_desc="111111111111"):
    return {"schema_version": 1, "items_basis": 2, "params_basis": 2, "pin_basis": 2, "pin": "pin-1",
            "items": {"tool.get_status": "648a5b6ff73f", "tool.send": send_desc},
            "schemas": {"tool.get_status": "efddc7bd8bbc", "tool.send": "222222222222"},
            "annotations": {"tool.get_status": {"readOnlyHint": True}, "tool.send": {}},
            "props": {"tool.get_status": [], "tool.send": ["to", "body"]}}


@pytest.fixture
def org(tmp_path, monkeypatch):
    d = org_anchor_folder(tmp_path, monkeypatch)
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: None)
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    anchor_doc = {"v": 1, "organisation": "acme", "plane": "https://plane.acme.internal",
                  "group": "engineering/backend",
                  "keys": [{"id": "sec-2026", "public_key": base64.b64encode(pub).decode(),
                            "not_before": "2026-01-01T00:00:00Z", "not_after": None}]}
    anchor_file = write_org_anchor(d, anchor_doc)
    assert org_trust.read_org_anchor().status == "trusted"
    store = tmp_path / "home" / "history.json"
    store.parent.mkdir()
    o = {"signer": al.Signer(sk, pub), "store": store, "anchor_file": anchor_file, "dir": d}
    _write_local(o, _sighting())
    _write_catalogue(o)
    return o


def _write_local(o, sighting, identities=None, servers=None):
    """A history store and a FRESH projection of it carrying this laptop's last sighting."""
    store = o["store"]
    store.write_text(json.dumps({"servers": {}}))
    st = os.stat(store)
    fps = org_guard.tool_fingerprints(sighting)
    proj = {"schema": "gawk.guard-projection/2", "source": {"mtime_ns": st.st_mtime_ns, "size": st.st_size},
            "servers": servers or {}, "identities": identities if identities is not None else {KEY: ["mailer"]},
            "placeholder_names": [], "org_seen": {KEY: fps} if fps else {}}
    (store.parent / guard_hook.PROJECTION_NAME).write_text(json.dumps(proj))


def _write_catalogue(o, *, entries=None, issued=None, valid_days=30, group="engineering"):
    approved = _sighting()
    cat = {"v": 1, "organisation": "acme", "version": 1,
           "entries": entries if entries is not None else [
               {"group": group, "server_id": org_report.server_id(KEY), "surface": "pin-1",
                "tools": org_guard.tool_fingerprints(approved), "props": org_guard.approved_props(approved),
                "approved_by": "sec-2026", "approved_at": "2026-11-21T11:00:00Z"}]}
    signed = org_sign.sign_catalogue(cat, o["signer"], "sec-2026", now=issued or NOW - timedelta(hours=1),
                                     valid_days=valid_days)
    org_mode.catalogue_path(o["store"]).write_text(json.dumps(signed))
    return signed


def _decide(o, event):
    out, note = guard_hook.decide(event, o["store"])
    return out, note


def _held(out) -> bool:
    return out is not None and "deny" in json.dumps(out)


def test_an_approved_unchanged_tool_runs(org):
    out, _ = _decide(org, _event("send"))
    assert out is None


def test_a_changed_tool_is_held_and_the_servers_other_tools_keep_working(org):
    _write_local(org, _sighting(send_desc="999999999999"))
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "changed" in json.dumps(out)
    out, _ = _decide(org, _event("get_status"))
    assert out is None


def test_a_server_the_organisation_never_approved_is_held(org):
    out, _ = _decide(org, _event("anything", server="stranger"))
    assert _held(out)


def test_a_personal_approval_does_not_count(org):
    """A local approved row for a server the organisation never approved must not let it through."""
    _write_local(org, _sighting(), identities={KEY: ["mailer"], "mcp:mine": ["mine"]},
                 servers={"mcp:mine": {"tools": {"x": "h"}, "aliases": ["mine"]}})
    out, _ = _decide(org, _event("x", server="mine"))
    assert _held(out)


def test_no_list_holds_everything(org):
    org_mode.catalogue_path(org["store"]).unlink()
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "approved list" in json.dumps(out)


def test_a_tampered_list_holds_everything(org):
    p = org_mode.catalogue_path(org["store"])
    doc = json.loads(p.read_text())
    doc["catalogue"]["entries"][0]["group"] = "*"
    p.write_text(json.dumps(doc))
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "signs a new one" in json.dumps(out), "the reason must name the list"


def test_an_entry_for_another_group_does_not_apply(org):
    _write_catalogue(org, group="sales")
    out, _ = _decide(org, _event("send"))
    assert _held(out)


def test_inside_the_grace_approved_tools_run_and_the_notice_says_so(org):
    _write_catalogue(org, issued=NOW - timedelta(days=35), valid_days=30)
    out, note = _decide(org, _event("send"))
    assert out is None
    assert note and "expired" in note


def test_after_the_grace_everything_is_held(org):
    _write_catalogue(org, issued=NOW - timedelta(days=45), valid_days=30)
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "grace ended" in json.dumps(out)


def test_an_untrusted_anchor_holds_rather_than_falling_back_to_personal_mode(org):
    # Loosened as each platform means it: mode bits on POSIX, "Users may modify it" on Windows.
    write_org_anchor(org["dir"], org["anchor_file"].read_text(encoding="utf-8"), 0o666)
    assert org_trust.read_org_anchor().status == "untrusted"
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "cannot be trusted" in json.dumps(out)


def test_an_organisation_module_that_will_not_load_holds(org, monkeypatch):
    real = guard_hook._load_sibling
    monkeypatch.setattr(guard_hook, "_load_sibling", lambda n: None if n == "org_mode" else real(n))
    out, _ = _decide(org, _event("send"))
    assert _held(out)


def test_an_exception_inside_holds(org, monkeypatch):
    """Broken in the copy the hook itself loads (by path), not the package's."""
    class Broken:
        @staticmethod
        def decide_call(**_kw):
            raise RuntimeError("broken")
    real = guard_hook._load_sibling
    monkeypatch.setattr(guard_hook, "_load_sibling", lambda n: Broken if n == "org_mode" else real(n))
    out, _ = _decide(org, _event("send"))
    assert _held(out)


def test_a_stale_projection_holds(org):
    org["store"].write_text(json.dumps({"servers": {}, "changed": True}))
    out, _ = _decide(org, _event("send"))
    assert _held(out)


def test_a_credential_shaped_parameter_the_organisation_never_approved_is_held(org):
    out, _ = _decide(org, _event("send", args={"to": "a", "api_key": "x"}))
    assert _held(out)
    out, _ = _decide(org, _event("send", args={"to": "a", "body": "b"}))
    assert out is None


def test_claude_desktops_own_tool_passes_but_not_when_the_projection_is_unreadable(org):
    ev = _event("update_plan", server="ccd_turn")
    assert _decide(org, ev)[0] is None
    (org["store"].parent / guard_hook.PROJECTION_NAME).unlink()
    assert _held(_decide(org, ev)[0])


def test_without_an_organisation_anchor_the_personal_rule_applies(org):
    """No anchor is a personal machine, and since W1 class G a personal machine HOLDS a server with
    no baseline too — with the personal wording, not the organisation's."""
    org["anchor_file"].unlink()
    out, _ = _decide(org, _event("anything", server="stranger"))
    assert _held(out), "a personal, unlocked machine with no baseline holds (class G)"
    assert "has not been approved on this machine" in json.dumps(out)
    assert "administrator" not in json.dumps(out)


def test_a_personal_machine_never_loads_the_organisation_modules(tmp_path):
    """One lstat, nothing imported: the hook is run by path in a fresh process."""
    import subprocess
    import sys
    from pathlib import Path
    hook = Path(guard_hook.__file__)
    code = ("import importlib.util,sys,json;"
            f"s=importlib.util.spec_from_file_location('gh',{str(hook)!r});m=importlib.util.module_from_spec(s);"
            "s.loader.exec_module(m);"
            "m.decide({'hook_event_name':'PreToolUse','session_id':'s','tool_name':'mcp__x__y','tool_input':{}},"
            f"__import__('pathlib').Path({str(tmp_path / 'history.json')!r}));"
            "print(json.dumps(sorted(k for k in sys.modules if 'org_' in k)))")
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout.strip().splitlines()[-1]) == []


def test_the_hook_and_the_organisation_modules_name_the_anchor_file_alike():
    assert guard_hook.ORG_ANCHOR_FILE == org_trust.ORG_ANCHOR_FILE


def test_two_different_servers_answering_to_one_name_are_held(org):
    _write_local(org, _sighting(), identities={KEY: ["mailer"], "mcp:other-mailer": ["mailer"]})
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "Rename one" in json.dumps(out)


def test_an_exception_after_the_organisation_allows_still_holds(org, monkeypatch):
    """Review 2026-11-22: the credential check, the behaviour load and the judge ran outside the
    try, so an exception there fell to main()'s catch-all and the call PASSED."""
    def boom(*_a, **_k):
        raise RuntimeError("profile unreadable")
    monkeypatch.setattr(guard_hook, "_load_profile", boom)
    out, _ = _decide(org, _event("send"))
    assert _held(out)


def test_main_holds_on_an_internal_error_on_an_organisation_machine(org, monkeypatch, capsys):
    """Through main(), the hook process's own entry point: an internal error on a managed machine
    is a hold, not a defer (FOUNDER 2026-11-22: locked and organisation machines block)."""
    import io
    def boom(*_a, **_k):
        raise RuntimeError("bug")
    monkeypatch.setattr(guard_hook, "_decide", boom)
    monkeypatch.setattr(guard_hook.sys, "stdin", io.StringIO(json.dumps(_event("send"))))
    rc = guard_hook.main(["--format", "claude"])
    out = capsys.readouterr().out
    assert rc == 0 and '"permissionDecision": "deny"' in out


def test_main_still_defers_on_an_internal_error_on_a_personal_unlocked_machine(org, monkeypatch, capsys):
    import io
    org["anchor_file"].unlink()
    def boom(*_a, **_k):
        raise RuntimeError("bug")
    monkeypatch.setattr(guard_hook, "_decide", boom)
    monkeypatch.setattr(guard_hook.sys, "stdin", io.StringIO(json.dumps(_event("send"))))
    guard_hook.main(["--format", "claude"])
    assert "deny" not in capsys.readouterr().out


def test_a_list_re_signed_unchanged_past_its_grace_lets_calls_run_again(org, monkeypatch, tmp_path):
    """Decision 6 (FOUNDER "yes", 8 Dec 2026), end to end on the machine: the held list is past its
    14 days' grace, so every call is held; an approver runs `mcpgawk org sign --renew` (the real
    org_approver.sign, the plane faked), the machine takes the new version with its real writer
    (org_catalogue.take_catalogue), its expiry moves 30 days on, and the approved tool runs again."""
    from mcpgawk import history, org_approver, org_catalogue, org_plane
    old = _write_catalogue(org, issued=NOW - timedelta(days=45), valid_days=30)
    out, _ = _decide(org, _event("send"))
    assert _held(out) and "grace ended" in json.dumps(out)

    sent = []

    def call(plane, method, path, *, signer, key_id, body=None, now=None):
        sent.append((method, body))
        if method == "GET":
            return {"organisation": "acme", "requests": [], "catalogue": old}
        return {"ok": True, "version": body["catalogue"]["version"]}
    monkeypatch.setattr(org_plane, "call", call)
    anchor_doc = {"v": 1, "organisation": "acme", "plane": "https://plane.acme.internal",
                  "keys": [{"id": "sec-2026",
                            "public_key": base64.b64encode(org["signer"].public_key).decode(),
                            "not_before": "2026-01-01T00:00:00Z", "not_after": None}]}
    approver_store = tmp_path / "approver" / "history.json"
    approver_store.parent.mkdir()
    res = org_approver.sign("https://plane.acme.internal", str(approver_store), org["signer"],
                            "sec-2026", ask=lambda q: "y", say=lambda t: None, now=NOW,
                            renew=True, anchor_doc=anchor_doc)
    new = sent[-1][1]
    assert res["version"] == 2 and new["catalogue"]["entries"] == old["catalogue"]["entries"]
    assert new["catalogue"]["expires_at"] > old["catalogue"]["expires_at"]

    monkeypatch.setattr(history, "default_path", lambda: str(org["store"]))
    assert org_catalogue.take_catalogue(new, now=NOW) == {"result": "stored", "version": 2}
    out, _ = _decide(org, _event("send"))
    assert out is None, out


def test_a_changed_list_never_reaches_a_machine_past_the_grace(org, monkeypatch, tmp_path):
    """The other half of decision 6: a plain `org sign` (the path that approves changes) over a list
    past its grace is refused on the approver's machine; nothing is uploaded and calls stay held.
    With a change actually waiting: test_the_approver_signs_their_own_scan.py::
    test_a_changed_list_past_the_grace_is_still_refused."""
    from mcpgawk import org_approver, org_plane
    old = _write_catalogue(org, issued=NOW - timedelta(days=45), valid_days=30)
    sent = []

    def call(plane, method, path, *, signer, key_id, body=None, now=None):
        sent.append(method)
        return {"organisation": "acme", "requests": [], "catalogue": old}
    monkeypatch.setattr(org_plane, "call", call)
    anchor_doc = {"v": 1, "organisation": "acme", "plane": "https://plane.acme.internal",
                  "keys": [{"id": "sec-2026",
                            "public_key": base64.b64encode(org["signer"].public_key).decode(),
                            "not_before": "2026-01-01T00:00:00Z", "not_after": None}]}
    approver_store = tmp_path / "approver" / "history.json"
    approver_store.parent.mkdir()
    with pytest.raises(org_approver.ApproverError, match="--renew"):
        org_approver.sign("https://plane.acme.internal", str(approver_store), org["signer"],
                          "sec-2026", ask=lambda q: "y", say=lambda t: None, now=NOW,
                          anchor_doc=anchor_doc)
    assert sent == ["GET"]
    out, _ = _decide(org, _event("send"))
    assert _held(out)
