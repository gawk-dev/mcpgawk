"""Every panel page needs the panel's code, not only the buttons (W32; FOUNDER 2026-11-22: "on the
things to be decided by me i am fine with what you are proposing").

Measured on the Windows laptop: the page and /export/calls.csv answered 200 with no token. On a
shared computer that let ANOTHER user's programs read this person's call log through the port,
although the files themselves are permission-protected. Now (the Jupyter pattern):
- a request carrying the code in the link (`?t=`) is served and gets a private cookie
  (HttpOnly, SameSite=Strict) that serves later pages;
- the browser `mcpgawk panel` opens is given a ONE-TIME code, not the token, because a URL passed
  to a browser sits in a process command line that other users can list; the one-time code works
  once, sets the cookie and redirects;
- anything else gets 401 with how to open the panel, and none of the page.
Static assets (/brand.svg, /panel.js) stay open: they carry no data.
"""
from __future__ import annotations

import re
import socket
import threading
import time
import urllib.error
import urllib.request

import pytest

from mcpgawk import panel


def _fixture_state():
    return {"entries": {}, "store": {"servers": {}}, "pending": [], "recent_calls": []}


@pytest.fixture
def served(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setattr(panel, "collect", _fixture_state)
    opened: list[str] = []
    monkeypatch.setattr(panel, "_open_in_browser", opened.append)
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]
    seen: list[str] = []
    threading.Thread(target=lambda: panel.serve(port=port, open_browser=True, log=seen.append),
                     daemon=True).start()
    token = None
    for _ in range(200):
        time.sleep(0.05)
        m = next((re.search(r"\?t=([A-Za-z0-9_\-]+)", ln) for ln in seen if "?t=" in ln), None)
        if m and opened:
            token = m.group(1)
            break
    assert token, f"panel did not start; log {seen!r}, opened {opened!r}"
    return {"port": port, "token": token, "opened": opened}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _get(url, cookie=None, follow=True):
    req = urllib.request.Request(url, headers={"Cookie": cookie} if cookie else {})
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=10) as r:
            # A live event stream never ends: take what has arrived, so a gate that fails open
            # fails this test at once instead of hanging it.
            if "event-stream" in (r.headers.get("Content-Type") or ""):
                return r.status, dict(r.headers), r.read1(2000)
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


@pytest.mark.parametrize("path", ["/", "/next", "/api/state", "/export/calls.csv",
                                  "/export/calls.jsonl", "/export/findings.csv",
                                  "/export/servers.csv", "/events"])
def test_no_code_no_page(served, path):
    status, _h, body = _get(f"http://127.0.0.1:{served['port']}{path}")
    assert status == 401, (path, status)
    assert b"mcpgawk panel" in body and len(body) < 2000


def test_the_code_in_the_link_serves_and_sets_a_private_cookie(served):
    status, headers, _ = _get(f"http://127.0.0.1:{served['port']}/?t={served['token']}")
    assert status == 200
    cookie = headers.get("Set-Cookie") or ""
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    pair = cookie.split(";", 1)[0]
    assert served["token"] not in pair, "the cookie must not be the token itself"
    status, _h, _ = _get(f"http://127.0.0.1:{served['port']}/export/calls.csv", cookie=pair)
    assert status == 200


def test_a_wrong_cookie_or_code_is_refused(served):
    port = served["port"]
    assert _get(f"http://127.0.0.1:{port}/", cookie=f"mcpgawk_read_{port}=nope")[0] == 401
    assert _get(f"http://127.0.0.1:{port}/?t=wrong")[0] == 401


def test_the_browser_is_opened_with_a_one_time_code_not_the_token(served):
    opened = served["opened"][0]
    assert served["token"] not in opened
    assert "?o=" in opened
    status, headers, _ = _get(opened, follow=False)
    assert status == 303 and "HttpOnly" in (headers.get("Set-Cookie") or "")
    assert _get(opened, follow=False)[0] == 401, "a one-time code works once"


def test_static_assets_stay_open(served):
    assert _get(f"http://127.0.0.1:{served['port']}/brand.svg")[0] == 200
