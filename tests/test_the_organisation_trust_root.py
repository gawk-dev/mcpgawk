"""The organisation's trust root: a root-owned file of the security team's public keys (enterprise plane
slice S1; non-negotiables 2, 3 and 8 in docs/plan-enterprise-plane-build-2026-11-21.md).

Device management writes `org-anchor.json` into the same root-owned folder as the personal approval
anchor. It lists one or more approver public keys, each with an id and validity dates, and the
address of the organisation's plane. It is a SEPARATE file from the personal anchor, so an older
mcpgawk does not read it at all, rather than misreading it as "not locked".

Anything wrong with the file makes it untrusted, with the reason said, never trusted by default:
ownership, permissions, unreadable JSON, a version this mcpgawk does not know, no keys, a key of the
wrong size, two keys with one id, a plane address that is not https, a malformed enrolment key.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime, timezone

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import org_trust
from test_the_suite_env_is_portable import org_anchor_folder, posix_anchor_only, write_org_anchor

KEY_A = base64.b64encode(b"A" * 32).decode()
KEY_B = base64.b64encode(b"B" * 32).decode()
ENROL = "gawkorg.a1b2c3d4e5f6.Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo"


@pytest.fixture
def folder(tmp_path, monkeypatch):
    return org_anchor_folder(tmp_path, monkeypatch)


def _doc(**over):
    d = {"v": 1, "organisation": "acme", "name": "Acme Ltd", "plane": "https://mcp-plane.acme.internal",
         "keys": [{"id": "sec-2026", "public_key": KEY_A, "not_before": "2026-01-01T00:00:00Z",
                   "not_after": None}]}
    d.update(over)
    return d


def _write(folder, doc, mode=0o644):
    return write_org_anchor(folder, doc, mode)


def test_no_file_means_no_organisation(folder):
    a = org_trust.read_org_anchor()
    assert a.status == "absent" and a.keys == ()


def test_a_good_file_is_trusted_with_its_keys_and_plane(folder):
    _write(folder, _doc(enrolment_key=ENROL))
    a = org_trust.read_org_anchor()
    assert a.status == "trusted", a.why
    assert a.organisation == "acme" and a.name == "Acme Ltd"
    assert a.plane == "https://mcp-plane.acme.internal" and a.enrolment_key == ENROL
    assert [k.id for k in a.keys] == ["sec-2026"] and a.keys[0].public_key == b"A" * 32


@posix_anchor_only
def test_it_is_a_separate_file_from_the_personal_anchor(folder):
    assert org_trust.ORG_ANCHOR_FILE != al.ANCHOR_FILE
    assert org_trust.org_anchor_path().parent == al.anchor_path().parent


@pytest.mark.parametrize("mode, why", [(0o664, "writable by group"), (0o646, "writable by group")])
def test_a_writable_file_is_untrusted_and_says_why(folder, mode, why):
    _write(folder, _doc(), mode=mode)
    a = org_trust.read_org_anchor()
    if sys.platform == "win32":
        why = "other than"          # Windows names the accounts that may change it
    assert a.status == "untrusted" and why in a.why and a.keys == ()


@posix_anchor_only
def test_a_file_not_owned_by_root_is_untrusted(folder, monkeypatch):
    _write(folder, _doc())
    monkeypatch.setattr(al, "_root_owned", lambda st: False)
    a = org_trust.read_org_anchor()
    assert a.status == "untrusted" and "not owned by root" in a.why


@posix_anchor_only
def test_a_writable_folder_is_untrusted(folder):
    _write(folder, _doc())
    os.chmod(folder, 0o777)
    try:
        a = org_trust.read_org_anchor()
    finally:
        os.chmod(folder, 0o755)
    assert a.status == "untrusted" and "folder" in a.why


@posix_anchor_only
def test_a_symlink_is_untrusted(folder, tmp_path):
    real = tmp_path / "elsewhere.json"
    real.write_text(json.dumps(_doc()))
    (folder / org_trust.ORG_ANCHOR_FILE).symlink_to(real)
    a = org_trust.read_org_anchor()
    assert a.status == "untrusted" and "regular file" in a.why


@pytest.mark.parametrize("doc, why", [
    ("{ not json", "not a readable"),
    # Phase 1, item 1c (docs/spec-plane-phase1-2026-12-24.md, decision D5, case V7): `v` 2 is now read
    # (it is the lever that makes clients older than that change hold); 3 is the unknown version.
    # Phase 2 (spec-plane-phase2-2026-12-24.md, decision D7, case A17): `v` 3 is read too; 4 is unknown.
    (_doc(v=4), "newer"),
    (_doc(keys=[]), "no approver keys"),
    (_doc(keys=[{"id": "k", "public_key": base64.b64encode(b"x" * 16).decode(), "not_before": "2026-01-01T00:00:00Z"}]), "32 bytes"),
    (_doc(keys=[{"id": "k", "public_key": "!!!", "not_before": "2026-01-01T00:00:00Z"}]), "public key"),
    (_doc(keys=[{"id": "k", "public_key": KEY_A, "not_before": "2026-01-01T00:00:00Z"},
                {"id": "k", "public_key": KEY_B, "not_before": "2026-01-01T00:00:00Z"}]), "same id"),
    (_doc(keys=[{"id": "", "public_key": KEY_A, "not_before": "2026-01-01T00:00:00Z"}]), "key id"),
    (_doc(keys=[{"id": "k", "public_key": KEY_A, "not_before": "yesterday"}]), "date"),
    (_doc(plane="http://mcp-plane.acme.internal"), "https"),
    (_doc(plane="https://"), "https"),
    (_doc(organisation=""), "organisation"),
    (_doc(enrolment_key="not-a-key"), "enrolment key"),
])
def test_anything_wrong_makes_it_untrusted_never_trusted(folder, doc, why):
    _write(folder, doc)
    a = org_trust.read_org_anchor()
    assert a.status == "untrusted" and why in a.why, a.why
    assert a.keys == () and a.plane is None


def test_a_key_is_valid_only_inside_its_dates(folder):
    _write(folder, _doc(keys=[
        {"id": "old", "public_key": KEY_A, "not_before": "2025-01-01T00:00:00Z", "not_after": "2026-06-30T00:00:00Z"},
        {"id": "new", "public_key": KEY_B, "not_before": "2026-06-01T00:00:00Z", "not_after": None}]))
    a = org_trust.read_org_anchor()
    t = lambda s: datetime.fromisoformat(s.replace("Z", "+00:00"))       # noqa: E731
    assert a.key("old", at=t("2026-03-01T00:00:00Z")) == b"A" * 32
    assert a.key("old", at=t("2026-07-01T00:00:00Z")) is None, "a retired key no longer counts"
    assert a.key("new", at=t("2026-05-01T00:00:00Z")) is None, "a key does not count before its start"
    assert a.key("new", at=t("2026-07-01T00:00:00Z")) == b"B" * 32
    assert a.key("nobody", at=t("2026-07-01T00:00:00Z")) is None
    assert a.key("new", at=datetime(2026, 7, 1)) is None, "a time without a zone is refused, not guessed"


def test_an_untrusted_anchor_gives_no_key(folder):
    _write(folder, _doc(), mode=0o666)
    a = org_trust.read_org_anchor()
    assert a.key("sec-2026", at=datetime.now(timezone.utc)) is None


@posix_anchor_only
def test_unsupported_platform_is_said(folder, monkeypatch):
    monkeypatch.setattr(al, "ANCHOR_DIRS", {})
    a = org_trust.read_org_anchor()
    assert a.status == "unsupported" and a.why
