"""The signed catalogue of approved servers (enterprise plane slice S2; non-negotiables 1, 4 and 5).

An approver signs, on their own machine, a catalogue: the organisation, a version that only goes up,
when it was issued and when it expires, the approver's key id, and one entry per approved server:
group, server id, tool surface hash, who approved it and when. The organisation's plane only stores
and hands out the signed document; it holds no key (decision 2).

A machine accepts a catalogue only if: its organisation anchor is trusted; the catalogue names that
organisation; the key id is one of the anchor's keys and was valid when the catalogue was issued; the
signature checks; it was not issued in the future; it has not expired; and its version is higher than
any it has accepted before (the same version only if byte-identical). Revoking an approval is a new,
higher version without that entry. The plane can still withhold a newer catalogue; expiry bounds that.
"""
from __future__ import annotations

import base64
import copy
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mcpgawk import approval_lock as al
from mcpgawk import org_sign, org_trust
from test_the_suite_env_is_portable import org_anchor_folder, write_org_anchor

NOW = datetime(2026, 11, 21, 12, 0, tzinfo=timezone.utc)
SERVER = "a" * 20


def _signer():
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return al.Signer(sk, pub), pub


@pytest.fixture
def org(tmp_path, monkeypatch):
    d = org_anchor_folder(tmp_path, monkeypatch)
    signer, pub = _signer()
    old_signer, old_pub = _signer()
    doc = {"v": 1, "organisation": "acme", "plane": "https://plane.acme.internal",
           "keys": [{"id": "sec-2026", "public_key": base64.b64encode(pub).decode(),
                     "not_before": "2026-01-01T00:00:00Z", "not_after": None},
                    {"id": "sec-2025", "public_key": base64.b64encode(old_pub).decode(),
                     "not_before": "2025-01-01T00:00:00Z", "not_after": "2026-06-01T00:00:00Z"}]}
    write_org_anchor(d, doc)
    anchor = org_trust.read_org_anchor()
    assert anchor.status == "trusted", anchor.why
    return {"anchor": anchor, "signer": signer, "old": old_signer, "dir": d}


def _cat(version=1, entries=None, organisation="acme"):
    return {"v": 1, "organisation": organisation, "version": version,
            "entries": entries if entries is not None else [
                {"group": "engineering", "server_id": SERVER, "surface": "pin-1",
                 "tools": {"send": "f" * 32}, "props": {"send": ["to"]},
                 "approved_by": "sec-2026", "approved_at": "2026-11-21T11:00:00Z"}]}


def _signed(org, **kw):
    return org_sign.sign_catalogue(_cat(**kw), org["signer"], "sec-2026", now=NOW, valid_days=30)


def test_a_signed_catalogue_is_accepted(org):
    out = org_sign.accept_catalogue(_signed(org), org["anchor"], seen=None, now=NOW + timedelta(days=1))
    assert out.ok, out.why
    assert out.catalogue["version"] == 1 and out.catalogue["expires_at"] == "2026-12-21T12:00:00Z"


def test_what_is_signed_binds_the_organisation_version_expiry_key_and_each_entry():
    assert set(org_sign.CATALOGUE_FIELDS) >= {"organisation", "version", "issued_at", "expires_at", "key_id", "entries"}
    assert set(org_sign.ENTRY_FIELDS) >= {"group", "server_id", "surface", "approved_by", "approved_at"}


@pytest.mark.parametrize("path, value", [
    (("entries", 0, "surface"), "pin-EVIL"),
    (("entries", 0, "group"), "*"),
    (("version",), 99),
    (("expires_at",), "2027-12-31T00:00:00Z"),
    (("organisation",), "acme"),          # unchanged value: must still verify (control)
])
def test_any_change_after_signing_is_refused(org, path, value):
    signed = _signed(org)
    target = signed["catalogue"]
    for k in path[:-1]:
        target = target[k]
    changed = target[path[-1]] != value
    target[path[-1]] = value
    out = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW)
    assert out.ok is (not changed), out.why
    if changed:
        assert out.code == "bad-signature"


def test_another_organisations_catalogue_is_refused(org):
    signed = org_sign.sign_catalogue(_cat(organisation="globex"), org["signer"], "sec-2026", now=NOW, valid_days=30)
    out = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW)
    assert not out.ok and out.code == "wrong-organisation"


def test_an_unknown_key_or_a_key_signing_by_anothers_id_is_refused(org):
    stranger, _ = _signer()
    signed = org_sign.sign_catalogue(_cat(), stranger, "sec-2026", now=NOW, valid_days=30)
    assert org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW).code == "bad-signature"
    signed = org_sign.sign_catalogue(_cat(), org["signer"], "nobody", now=NOW, valid_days=30)
    assert org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW).code == "unknown-key"


def test_a_key_counts_only_if_valid_when_the_catalogue_was_issued(org):
    late = org_sign.sign_catalogue(_cat(), org["old"], "sec-2025", now=NOW, valid_days=30)
    assert org_sign.accept_catalogue(late, org["anchor"], seen=None, now=NOW).code == "unknown-key"
    early_time = datetime(2026, 5, 1, tzinfo=timezone.utc)
    early = org_sign.sign_catalogue(_cat(), org["old"], "sec-2025", now=early_time, valid_days=30)
    assert org_sign.accept_catalogue(early, org["anchor"], seen=None, now=early_time + timedelta(days=2)).ok


def test_retiring_a_key_stops_what_it_signed_at_once(org):
    """sec-2025 retires on 1 June. A catalogue it signed on 20 May, valid 90 days, is refused from
    1 June: a stolen key the security team retires must not keep working until its catalogues expire.
    Rotation is: sign with the new key first, then retire the old."""
    signed_at = datetime(2026, 5, 20, tzinfo=timezone.utc)
    cat = org_sign.sign_catalogue(_cat(), org["old"], "sec-2025", now=signed_at, valid_days=90)
    assert org_sign.accept_catalogue(cat, org["anchor"], seen=None, now=datetime(2026, 5, 30, tzinfo=timezone.utc)).ok
    late = org_sign.accept_catalogue(cat, org["anchor"], seen=None, now=datetime(2026, 7, 1, tzinfo=timezone.utc))
    assert not late.ok and late.code == "unknown-key"


def test_expired_and_future_catalogues_are_refused(org):
    signed = _signed(org)
    assert org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW + timedelta(days=31)).code == "expired"
    assert org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW - timedelta(minutes=10)).code == "not-yet-valid"


def test_a_list_from_the_future_names_this_machines_clock(org):
    """A slow clock refuses a fresh, correct list. The reason must say so, with both times, or the
    admin re-signs a list that was never wrong (the Windows laptop ran 29 minutes slow, 2026-11-25)."""
    signed = _signed(org)
    v = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW - timedelta(minutes=29))
    assert not v.ok and v.code == "not-yet-valid"
    assert signed["catalogue"]["issued_at"] in v.why
    assert "this machine's clock" in v.why and "automatic time" in v.why
    # Inside the allowance (5 minutes) a slightly slow clock still accepts.
    assert org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW - timedelta(minutes=4)).ok


def test_versions_only_go_forward(org):
    v2 = _signed(org, version=2)
    seen = org_sign.Seen(version=3, digest="x")
    assert org_sign.accept_catalogue(v2, org["anchor"], seen=seen, now=NOW).code == "older-version"
    same = org_sign.accept_catalogue(v2, org["anchor"], seen=None, now=NOW)
    again = org_sign.accept_catalogue(v2, org["anchor"], seen=same.seen, now=NOW)
    assert again.ok, "the same catalogue fetched twice is fine"
    other = _signed(org, version=2, entries=[])
    assert org_sign.accept_catalogue(other, org["anchor"], seen=same.seen, now=NOW).code == "older-version", \
        "a different catalogue claiming the same version is refused"


def test_revoking_is_a_higher_version_without_the_entry(org):
    first = org_sign.accept_catalogue(_signed(org, version=1), org["anchor"], seen=None, now=NOW)
    assert org_sign.approved_surface(first.catalogue, "engineering/payments", SERVER) == "pin-1"
    revoked = org_sign.accept_catalogue(_signed(org, version=2, entries=[]), org["anchor"], seen=first.seen, now=NOW)
    assert revoked.ok and org_sign.approved_surface(revoked.catalogue, "engineering/payments", SERVER) is None


def test_an_approval_applies_to_its_group_and_everything_below_and_the_nearest_wins(org):
    entries = [{"group": "*", "server_id": SERVER, "surface": "pin-org", "tools": {}, "props": {}, "approved_by": "sec-2026",
                "approved_at": "2026-11-21T11:00:00Z"},
               {"group": "engineering/payments", "server_id": SERVER, "surface": "pin-pay", "tools": {}, "props": {},
                "approved_by": "sec-2026", "approved_at": "2026-11-21T11:00:00Z"}]
    cat = org_sign.accept_catalogue(_signed(org, entries=entries), org["anchor"], seen=None, now=NOW).catalogue
    look = org_sign.approved_surface
    assert look(cat, "engineering/payments/mobile", SERVER) == "pin-pay"
    assert look(cat, "engineering/platform", SERVER) == "pin-org"
    assert look(cat, "engineering-payments", SERVER) == "pin-org", "a name prefix is not a parent"


def test_a_group_name_that_only_starts_the_same_is_not_inside_it(org):
    entries = [{"group": "engineering", "server_id": SERVER, "surface": "pin-eng", "tools": {}, "props": {}, "approved_by": "sec-2026",
                "approved_at": "2026-11-21T11:00:00Z"}]
    cat = org_sign.accept_catalogue(_signed(org, entries=entries), org["anchor"], seen=None, now=NOW).catalogue
    assert org_sign.approved_surface(cat, "engineering-ops", SERVER) is None
    assert org_sign.approved_surface(cat, "engineering/ops", SERVER) == "pin-eng"
    assert org_sign.approved_surface(cat, "contractors", "b" * 20) is None


def test_no_trusted_anchor_means_nothing_is_accepted(org):
    # Through the helper, not a bare chmod: on Windows a mode changes no access list, so the anchor
    # stayed trusted and the list was accepted (run 45597962014).
    f = org["dir"] / org_trust.ORG_ANCHOR_FILE
    write_org_anchor(org["dir"], f.read_text(encoding="utf-8"), 0o666)
    assert org_trust.read_org_anchor().status == "untrusted"
    out = org_sign.accept_catalogue(_signed(org), org_trust.read_org_anchor(), seen=None, now=NOW)
    assert not out.ok and out.code == "no-anchor"


@pytest.mark.parametrize("bad", [
    lambda c: c["entries"][0].update(server_id="not-hex"),
    lambda c: c["entries"][0].update(surface=""),
    lambda c: c["entries"][0].update(group="Engineering//x"),
    lambda c: c["entries"][0].update(approved_at="yesterday"),
    lambda c: c["entries"][0].update(extra="field"),
    lambda c: c.update(version=0),
    lambda c: c.update(version="1"),
    lambda c: c["entries"].append(copy.deepcopy(c["entries"][0])),
])
def test_a_malformed_catalogue_is_neither_signed_nor_accepted(org, bad):
    cat = _cat()
    bad(cat)
    with pytest.raises(ValueError):
        org_sign.sign_catalogue(cat, org["signer"], "sec-2026", now=NOW, valid_days=30)
    good = _signed(org)
    bad(good["catalogue"])
    out = org_sign.accept_catalogue(good, org["anchor"], seen=None, now=NOW)
    assert not out.ok and out.code in ("malformed", "bad-signature")


def test_validity_is_capped(org):
    with pytest.raises(ValueError):
        org_sign.sign_catalogue(_cat(), org["signer"], "sec-2026", now=NOW, valid_days=91)


def test_a_time_without_a_zone_is_refused(org):
    with pytest.raises(ValueError):
        org_sign.sign_catalogue(_cat(), org["signer"], "sec-2026", now=datetime(2026, 11, 21), valid_days=30)
    assert not org_sign.accept_catalogue(_signed(org), org["anchor"], seen=None, now=datetime(2026, 11, 21)).ok


def test_a_catalogue_dated_before_its_key_existed_is_refused(org):
    """sec-2026 starts on 1 January 2026. A catalogue claiming to be issued on 20 December 2025 with
    it is refused even while the key is valid now: a key cannot vouch for a time before it existed."""
    backdated = org_sign.sign_catalogue(_cat(), org["signer"], "sec-2026",
                                        now=datetime(2025, 12, 20, tzinfo=timezone.utc), valid_days=90)
    out = org_sign.accept_catalogue(backdated, org["anchor"], seen=None,
                                    now=datetime(2026, 2, 1, tzinfo=timezone.utc))
    assert not out.ok and out.code == "unknown-key"



@pytest.mark.parametrize("bad", [
    lambda c: c["entries"][0].update(tools={"send": "short"}),
    lambda c: c["entries"][0].update(tools=["send"]),
    lambda c: c["entries"][0].update(props={"other": ["x"]}),
    lambda c: c["entries"][0].update(props={"send": "to"}),
])
def test_tool_fingerprints_and_props_must_be_well_formed(org, bad):
    cat = _cat()
    bad(cat)
    with pytest.raises(ValueError):
        org_sign.sign_catalogue(cat, org["signer"], "sec-2026", now=NOW, valid_days=30)


def test_a_changed_tool_fingerprint_breaks_the_signature(org):
    signed = _signed(org)
    signed["catalogue"]["entries"][0]["tools"]["send"] = "e" * 32
    assert org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW).code == "bad-signature"


# ── Expiry grace (FOUNDER 2026-11-21: "14 days' grace, then hold") ──────────────────────────────
def test_a_stored_list_keeps_working_for_14_days_after_expiry_then_stops(org):
    signed = _signed(org)                       # issued NOW, valid 30 days
    expiry = NOW + timedelta(days=30)
    within = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=expiry + timedelta(days=13),
                                       stored=True)
    assert within.ok and within.code == "grace", within.why
    assert within.grace_ends == "2027-01-04T12:00:00Z"
    after = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=expiry + timedelta(days=14, seconds=1),
                                      stored=True)
    assert not after.ok and after.code == "expired"


def test_a_list_that_arrives_already_expired_is_refused_even_within_the_grace(org):
    """Otherwise an old, expired list could be replayed to a laptop to undo a revocation."""
    signed = _signed(org)
    late = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW + timedelta(days=31))
    assert not late.ok and late.code == "expired"


def test_a_current_list_is_ok_and_says_how_many_days_are_left(org):
    signed = _signed(org)
    out = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW + timedelta(days=20), stored=True)
    assert out.ok and out.code == "" and out.days_left == 10
    assert org_sign.expiry_notice(out) and "10 days" in org_sign.expiry_notice(out)
    early = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW + timedelta(days=1), stored=True)
    assert org_sign.expiry_notice(early) == "", "no warning more than 14 days before expiry"


def test_the_grace_notice_says_when_calls_start_being_blocked(org):
    signed = _signed(org)
    out = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW + timedelta(days=33), stored=True)
    said = org_sign.expiry_notice(out)
    assert "expired" in said and "2027-01-04" in said
    assert "every MCP call is blocked until an approver signs a new list" in said, said
    assert "held" not in said, "a call is blocked, never held (FOUNDER, 27 Nov 2026)"


def test_the_grace_does_not_rescue_a_bad_signature_or_a_retired_key(org):
    signed = _signed(org)
    signed["catalogue"]["entries"][0]["surface"] = "pin-EVIL"
    out = org_sign.accept_catalogue(signed, org["anchor"], seen=None, now=NOW + timedelta(days=31), stored=True)
    assert out.code == "bad-signature"
