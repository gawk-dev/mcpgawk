"""A request that carries a secret or a body never follows a redirect to another origin (S3).

urllib's own redirect handler follows a GET to any host with every header the request was built
with, `Authorization` and custom ones included, and turns a POST answered with a 301, 302 or 303
into a GET to any host with those headers: the body is dropped, and the other host's answer is then
read as the service's. So an organisation key, a token or a signature went wherever a redirect
pointed, and a webhook that was never delivered counted as delivered.

`open_within_origin` is how this package opens such a request. It decides every redirect by the same
rule as verify's TypeScript side (packages/verify/src/safe-fetch.ts): a redirect is followed only to
the same scheme, host and port, and only when the hop keeps the request (a 307 or 308 always; a 301,
302 or 303 only for a GET or HEAD, which it leaves a GET), at most five hops, never to a URL with a
user name or password in it. Anything else raises `RedirectRefused`, which names the target by its
origin only, never its path or query. It is a `URLError`, so every caller's existing "could not
reach" branch takes it: a refused redirect is never read as the service's answer.

Not loaded by the agent hook.
"""
from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from typing import Any

#: Hops followed within the origin before giving up; the same bound as verify and the MCP SDKs.
MAX_REDIRECTS = 5
_DEFAULT_PORTS = {"http": 80, "https": 443}
#: The statuses that keep the method and the body when followed.
_KEEP_THE_REQUEST = (307, 308)


class RedirectRefused(urllib.error.URLError):
    """A redirect `open_within_origin` did not follow. `origin` is the target's origin when the
    refusal is that it is another one, else ""."""

    def __init__(self, message: str, origin: str = "") -> None:
        super().__init__(message)
        self.origin = origin

    def __str__(self) -> str:
        return str(self.reason)


def _origin(parts: urllib.parse.SplitResult) -> tuple[str, str, int | None]:
    """(scheme, host, port) with the scheme's default port filled in. Raises ValueError on a port
    that is not a number in range."""
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or _DEFAULT_PORTS.get(scheme)


def shown_origin(parts: urllib.parse.SplitResult) -> str:
    """scheme://host[:port], written as a browser writes an origin: never a path, query or user
    info, which can carry a token."""
    scheme, host, port = _origin(parts)
    if not host:
        return f"{scheme}:"
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}" + ("" if port in (None, _DEFAULT_PORTS.get(scheme)) else f":{port}")


class _WithinOrigin(urllib.request.HTTPRedirectHandler):
    """urllib's redirect handler, deciding each hop by the rule in the module docstring."""

    # urllib's own loop guard (four visits to one URL, ten hops) stays above ours, so a loop is
    # refused by the hop count below, with its reason, and not as a bare HTTPError.
    max_repeats = max_redirections = MAX_REDIRECTS + 1

    def __init__(self, what: str) -> None:
        self.what = what

    @staticmethod
    def _close(fp: Any) -> None:
        try:
            fp.close()
        except Exception:                          # noqa: BLE001 - a refusal must not become a close error
            pass

    def http_error_302(self, req, fp, code, msg, headers):  # noqa: ANN001 - urllib's signature
        status = f"HTTP {code} from {self.what}"
        here = urllib.parse.urlsplit(req.full_url)
        location = headers.get("location") or headers.get("uri")
        try:
            target = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, location)) \
                if location else None
            other = target is not None and _origin(target) != _origin(here)
        except ValueError:                         # a port that is not a port
            target, other = None, False
        if target is None:
            self._close(fp)
            raise RedirectRefused(f"{status} is a redirect without a usable Location: not followed")
        if other:
            shown = shown_origin(target)
            self._close(fp)
            raise RedirectRefused(
                f"{status} redirects to another origin ({shown}): not followed, so neither the "
                f"request nor its headers were sent there", shown)
        if target.username is not None or target.password is not None:
            self._close(fp)
            raise RedirectRefused(
                f"{status} redirects to a URL with a user name or password in it: not followed")
        method = req.get_method()
        if code not in _KEEP_THE_REQUEST and method not in ("GET", "HEAD"):
            self._close(fp)
            raise RedirectRefused(
                f"{status} redirects within the same origin, but following a {code} turns the "
                f"{method} into a GET that drops the request (only 307 and 308 keep the request): "
                f"not followed")
        if getattr(req, "_within_origin_hops", 0) >= MAX_REDIRECTS:
            self._close(fp)
            raise RedirectRefused(
                f"more than {MAX_REDIRECTS} redirects from {self.what} within "
                f"{shown_origin(here)}: not followed further")
        return super().http_error_302(req, fp, code, msg, headers)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - urllib's signature
        """The next hop, which `http_error_302` has already allowed: the same method, body and
        headers, where urllib's own would have made it a GET without them."""
        new = urllib.request.Request(newurl, data=req.data, headers=dict(req.headers),
                                     method=req.get_method(), origin_req_host=req.origin_req_host,
                                     unverifiable=True)
        new._within_origin_hops = getattr(req, "_within_origin_hops", 0) + 1  # type: ignore[attr-defined]
        return new


def open_within_origin(req: urllib.request.Request | str, *, timeout: float, what: str):
    """`urllib.request.urlopen(req, timeout=timeout)` for a request that carries a secret or a body.
    `what` names the request in a refusal ("Lemon Squeezy", "the webhook"). Raises
    `RedirectRefused` on a redirect it does not follow; every other outcome is urlopen's own
    (an HTTPError for a status it does not follow, a URLError when unreachable)."""
    return urllib.request.build_opener(_WithinOrigin(what)).open(req, timeout=timeout)


def https_or_this_machine(url: str) -> bool:
    """https to anywhere, or http to this machine: the one rule for an identity provider's addresses
    (the plane's token verifier and `mcpgawk org login` both use it). Decided on the parsed host, so
    `127.0.0.1.example.com` is not this machine."""
    import ipaddress
    try:
        parts = urllib.parse.urlsplit(url)
        host = parts.hostname
    except ValueError:
        return False
    if not host:
        return False
    if parts.scheme == "https":
        return True
    if parts.scheme != "http":
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False
