"""A redirect never carries a secret or a body to another origin (S3, 30 Nov 2026).

urllib's redirect handler follows a GET to any host with every header the request was built with,
`Authorization` and custom ones included, and turns a POST answered with a 301, 302 or 303 into a
GET to any host with those headers (body dropped, and the other host's answer read as the
service's). Seven requests mcpgawk makes with a secret or a body used it: the licence check, the
engine fetch at `mcpgawk login`, the organisation report, the approver's plane calls, the monitor
webhook, the audit-anchor webhook and the GitHub governance lookup. Each now goes through
mcpgawk.safe_http.open_within_origin, the same rule as verify's packages/verify/src/safe-fetch.ts.

Two servers on 127.0.0.1 with different ports are two origins. A answers with a redirect to B, and
B records every request it gets. B must get nothing, and the caller must be told why, by the target's
origin only, in a way that is never the service's own "no". Every value here is synthetic.

This file holds the free engine's requests and imports `mcpgawk` only, so it ships in the public
suite. The paid package's requests (the licence check, the two webhooks, the governance lookup) and
the policy cases driven through the monitor webhook are in
tests/test_a_redirect_never_carries_a_secret_or_a_body_to_another_origin_platform.py, which imports
the servers and checks from here.
"""
from __future__ import annotations

import http.server
import json
import threading
import urllib.error
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from mcpgawk import engine_fetch, org, org_plane, org_send, panel
from mcpgawk.safe_http import RedirectRefused

KEY = "test-licence-0003"
ORG_KEY = "gawkorg.a1b2c3d4e5f6.Zm9vYmFyYmF6cXV4MDEyMzQ1Njc4OWFiY2RlZmdoaWo"
MACHINE_TOKEN = "test-machine-token-0006"
SIGNATURE = "test-signature-0007"
WEBHOOK_SECRET = "test-webhook-secret-0008"
GITHUB_TOKEN = "test-token-0009"
REPORT = b'{"report": "test-report-0010"}'
AGENT_KEY = "test-agent-key-0011"
SECRETS = (KEY, ORG_KEY, MACHINE_TOKEN, SIGNATURE, GITHUB_TOKEN, "test-report-0010", "X-Gawk-Signature",
           AGENT_KEY)
STATUSES = (301, 302, 303, 307, 308)

Answer = Callable[[http.server.BaseHTTPRequestHandler, bytes], None]


class _Origin:
    """A server on 127.0.0.1 that records every request before `answer` answers it."""

    def __init__(self, answer: Answer) -> None:
        self.seen: list[dict[str, Any]] = []
        outer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def _any(self) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                outer.seen.append({"method": self.command, "path": self.path,
                                   "headers": dict(self.headers.items()), "body": body})
                answer(self, body)

            do_GET = do_POST = do_PUT = do_DELETE = _any

            def log_message(self, *_args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.origin = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def origins():
    made: list[_Origin] = []

    def make(answer: Answer) -> _Origin:
        made.append(_Origin(answer))
        return made[-1]

    yield make
    for o in made:
        o.close()


def _send(h: http.server.BaseHTTPRequestHandler, status: int, raw: bytes = b"",
          headers: dict[str, str] | None = None) -> None:
    h.send_response(status)
    for name, value in (headers or {}).items():
        h.send_header(name, value)
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


def _nothing(h: http.server.BaseHTTPRequestHandler, _body: bytes) -> None:
    """B, the other origin: answers nothing useful; what matters is what it was sent."""
    _send(h, 404)


def _redirect_to(to: str, status: int) -> Answer:
    """A: answers every request with `status`, pointing at the same path on `to`."""
    return lambda h, _body: _send(h, status, headers={"Location": to + h.path})


def _healthy_then_redirect_to(to: str, status: int) -> Answer:
    """A plane that answers /health (it takes a nonce) and redirects every other request to `to`.
    Since 0.1.105 a failed /health question stops the call before anything is signed, so the
    signed call's redirect is reached only through a plane whose /health answers."""
    def answer(h: http.server.BaseHTTPRequestHandler, body: bytes) -> None:
        if h.path == "/health":
            _send(h, 200, json.dumps({"ok": True, "accepts": ["nonce"]}).encode(),
                  {"Content-Type": "application/json"})
        else:
            _send(h, status, headers={"Location": to + h.path})
    return answer


def _json(doc: dict[str, Any]) -> Answer:
    return lambda h, _body: _send(h, 200, json.dumps(doc).encode(), {"Content-Type": "application/json"})


def _within(first: str, status: int, then: Answer) -> Answer:
    """A that redirects `first` to `first + "/"` on itself and answers that with `then`."""
    def answer(h: http.server.BaseHTTPRequestHandler, body: bytes) -> None:
        if h.path == first:
            _send(h, status, headers={"Location": first + "/"})
        else:
            then(h, body)
    return answer


def _leaks(seen: list[dict[str, Any]]) -> list[str]:
    """Everything that reached B carrying a synthetic secret, a signature header or a body."""
    out = []
    for r in seen:
        for name, value in r["headers"].items():
            if any(s in f"{name}: {value}" for s in SECRETS):
                out.append(f"{r['method']} {r['path']} header {name}: {value}")
        if r["body"]:
            out.append(f"{r['method']} {r['path']} body: {r['body'][:120]!r}")
    return out


def _refused_to(b: _Origin, status: int, what: str, exc: BaseException) -> None:
    """A clear failure that names where it was sent by origin only, and carries no secret."""
    assert isinstance(exc, RedirectRefused)
    assert isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError)
    message = str(exc)
    assert f"HTTP {status} from {what}" in message
    assert f"another origin ({b.origin})" in message and "not followed" in message
    assert exc.origin == b.origin
    for secret in SECRETS:
        assert secret not in message
    assert "/v1/" not in message and "/api/" not in message and "/repos/" not in message


# --- the engine fetch at `mcpgawk login` (mcpgawk/engine_fetch.py) ---------------------------------

@pytest.mark.parametrize("status", STATUSES)
def test_the_engine_fetch_sends_the_other_origin_nothing(origins, status):
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, status))

    with pytest.raises(Exception) as caught:
        engine_fetch._post(f"{a.origin}/api/license-status", json.loads(engine_fetch.request_body(KEY)))

    assert _leaks(b.seen) == []
    assert b.seen == []
    _refused_to(b, status, "the licence server", caught.value)


def test_login_says_the_redirect_was_refused_and_nothing_changed(origins, monkeypatch, capsys):
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, 307))
    monkeypatch.setattr(engine_fetch, "ENDPOINT", f"{a.origin}/api/license-status")

    code = engine_fetch.login_with_fetch(KEY)

    assert code == engine_fetch.EXIT_INCOMPLETE
    assert b.seen == []
    err = capsys.readouterr().err
    assert f"HTTP 307 from the licence server redirects to another origin ({b.origin})" in err
    assert "Nothing changed on this machine" in err
    assert "not available right now" not in err and KEY not in err


# --- the organisation report (mcpgawk/org_send.py) ------------------------------------------------

def _org_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {ORG_KEY}", "X-Gawk-Machine-Token": MACHINE_TOKEN,
            "Content-Type": "application/json", "User-Agent": "mcpgawk-org"}


@pytest.mark.parametrize("status", STATUSES)
def test_the_organisation_report_sends_the_other_origin_nothing(origins, status):
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, status))

    with pytest.raises(Exception) as caught:
        org_send._post(f"{a.origin}{org_send.REPORT_PATH}", _org_headers(), REPORT)

    assert _leaks(b.seen) == []                               # was: the key and token on a GET
    assert b.seen == []
    assert a.seen[0]["headers"]["Authorization"] == f"Bearer {ORG_KEY}"
    _refused_to(b, status, "the organisation plane", caught.value)


def test_a_refused_report_is_failed_never_refused_by_the_organisation(origins, monkeypatch, tmp_path):
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, 302))
    from mcpgawk import org_trust
    monkeypatch.setattr(org_trust, "read_org_anchor",
                        lambda: SimpleNamespace(status="trusted", plane=a.origin, enrolment_key=None))
    monkeypatch.setenv(org.STORE_ENV, str(tmp_path / "org.json"))
    monkeypatch.delenv(org_send.OFF_ENV, raising=False)
    org.join(ORG_KEY)

    out = org_send.send(force=True)

    assert b.seen == []
    assert [r["path"] for r in a.seen] == [org_send.REPORT_PATH]
    assert out == {"result": "failed"}
    assert org_send.state().get("result") == "failed" and "refusal" not in org_send.state()


# --- the approver's plane calls (mcpgawk/org_plane.py) --------------------------------------------

class _Signer:
    def sign(self, _message: dict[str, Any]) -> dict[str, str]:
        return {"sig": SIGNATURE}


@pytest.mark.parametrize("method,body", [("GET", None), ("PUT", {"list": "test"})])
@pytest.mark.parametrize("status", STATUSES)
def test_the_approvers_plane_call_sends_the_other_origin_nothing(origins, status, method, body):
    b = origins(_nothing)
    a = origins(_healthy_then_redirect_to(b.origin, status))

    with pytest.raises(Exception) as caught:
        org_plane.call(a.origin, method, "/api/org/requests", signer=_Signer(), key_id="test-approver",
                       body=body)

    assert _leaks(b.seen) == []                               # was: the signature on a GET
    assert b.seen == []
    # The first request to the plane asks what it accepts (/health) and carries nothing of the
    # approver's; the signed call is the last one.
    assert [r["path"] for r in a.seen] == ["/health", "/api/org/requests"]
    assert org_plane.H_SIG not in a.seen[0]["headers"]
    assert a.seen[-1]["headers"][org_plane.H_SIG] == org_plane.encode_sig({"sig": SIGNATURE})
    _refused_to(b, status, "the plane", caught.value)


def test_an_approver_is_told_the_plane_redirected_not_that_it_refused(origins, monkeypatch, capsys):
    from mcpgawk import approval_lock, cli, org_approver
    b = origins(_nothing)
    a = origins(_healthy_then_redirect_to(b.origin, 307))
    # The passphrase and the key are not what this is about; the plane call is real.
    monkeypatch.setattr(approval_lock, "read_passphrase", lambda _prompt: "test-passphrase-0011")
    monkeypatch.setattr(org_approver, "unlock", lambda _path, _pw: (_Signer(), "test-approver"))

    code = cli._org_approver(SimpleNamespace(action="machines", org_plane=a.origin, org_json=True,
                                             org_sub=None, org_key_id=None))

    assert code == 1 and b.seen == []
    # /health first: the question "do you take a nonce" (org_plane.plane_accepts), with no secret.
    assert [r["path"] for r in a.seen] == ["/health", "/api/org/machines"]
    assert org_plane.H_SIG not in a.seen[0]["headers"]
    err = capsys.readouterr().err
    assert f"mcpgawk org machines: HTTP 307 from the plane redirects to another origin ({b.origin})" in err
    assert "the plane refused" not in err and "could not reach" not in err


# --- the panel's two gateway requests (panel.gateway_tools, panel.run_playground_call) ---------------
# Both carry the agent key the operator pasted, to the panel's own local gateway. A redirect from
# that gateway is not an answer about the key or the call.

def _gateway_at(monkeypatch, origin: str) -> None:
    monkeypatch.setattr(panel, "gateway_status", lambda *a, **k: {
        "live": {"listen": f"{origin}/mcp", "keys": True}})


def _refused_words(b: _Origin) -> str:
    return (f"the gateway answered with a redirect to another origin ({b.origin}), so the request "
            f"was not sent there")


@pytest.mark.parametrize("status", STATUSES)
def test_the_playground_tool_list_sends_the_other_origin_nothing(origins, status):
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, status))

    probe = panel.gateway_tools({"listen": f"{a.origin}/mcp"}, key=AGENT_KEY)

    assert _leaks(b.seen) == []                               # was: the key on the GET to B
    assert b.seen == []
    assert a.seen[0]["headers"]["Authorization"] == f"Bearer {AGENT_KEY}"
    assert (probe["ok"], probe["tools"]) == (False, [])
    assert probe["error"] == _refused_words(b)


@pytest.mark.parametrize("status", STATUSES)
def test_the_playground_call_sends_the_other_origin_nothing(origins, monkeypatch, status):
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, status))
    _gateway_at(monkeypatch, a.origin)

    out = panel.run_playground_call("send", AGENT_KEY, '{"to": "test-report-0010"}')

    assert _leaks(b.seen) == []                               # was: the key, as a GET, on 301-303
    assert b.seen == []
    assert a.seen[0]["method"] == "POST" and a.seen[0]["headers"]["Authorization"] == f"Bearer {AGENT_KEY}"
    # The gateway answered, so not "could not reach"; nothing was judged, so no verdict.
    assert (out["ok"], out["level"], out.get("verdict")) == (False, "bad", None)
    assert out["message"] == f"send: {_refused_words(b)}"


def test_a_playground_call_redirected_within_the_gateway_is_followed_with_the_same_call(origins, monkeypatch):
    a = origins(_within("/api/tools/call", 307, _json({"ok": True, "content": "posted"})))
    _gateway_at(monkeypatch, a.origin)

    out = panel.run_playground_call("send", AGENT_KEY, "{}")

    assert out["verdict"] == "ALLOWED", out                   # was: "the gateway answered HTTP 307"
    assert [(r["method"], r["path"]) for r in a.seen] == [
        ("POST", "/api/tools/call"), ("POST", "/api/tools/call/")]
    assert a.seen[1]["body"] == a.seen[0]["body"]
    assert a.seen[1]["headers"]["Authorization"] == f"Bearer {AGENT_KEY}"


def test_a_playground_302_within_the_gateway_is_not_reported_as_a_verdict(origins, monkeypatch):
    # urllib made a GET of it without the call, the gateway's JSON answered that GET, and the
    # panel said ALLOWED about a call that was never sent.
    a = origins(_within("/api/tools/call", 302, _json({"ok": True, "content": "posted"})))
    _gateway_at(monkeypatch, a.origin)

    out = panel.run_playground_call("send", AGENT_KEY, "{}")

    assert [(r["method"], r["path"]) for r in a.seen] == [("POST", "/api/tools/call")]
    assert (out["ok"], out["level"], out.get("verdict")) == (False, "bad", None)
    assert out["message"].startswith("send: HTTP 302 from the gateway redirects within the same origin")
    assert "turns the POST into a GET" in out["message"] and AGENT_KEY not in out["message"]


def test_the_playground_tool_list_follows_a_redirect_within_the_gateway(origins):
    a = origins(_within("/api/tools", 307, _json({"tools": [{"name": "read"}]})))

    probe = panel.gateway_tools({"listen": f"{a.origin}/mcp"}, key=AGENT_KEY)

    assert probe == {"ok": True, "tools": ["read"]}
    assert [r["path"] for r in a.seen] == ["/api/tools", "/api/tools/"]
    assert a.seen[1]["headers"]["Authorization"] == f"Bearer {AGENT_KEY}"


def test_a_redirected_health_question_stops_the_approver_with_nothing_signed(origins, capsys):
    """0.1.105: a /health question that is redirected is a failed question, not "no nonce". The
    call stops there with the redirect words; no signed request is sent to either origin."""
    b = origins(_nothing)
    a = origins(_redirect_to(b.origin, 307))
    with pytest.raises(OSError) as caught:
        org_plane.call(a.origin, "GET", "/api/org/requests", signer=_Signer(), key_id="test-approver")
    assert b.seen == [] and [r["path"] for r in a.seen] == ["/health"]
    assert org_plane.H_SIG not in a.seen[0]["headers"]
    _refused_to(b, 307, "the plane", caught.value)
