"""What a NAMELESS server is, for matching it across an organisation's machines (FOUNDER 9 Dec 2026).

An MCP 2026-07-28 server says no name (`server/discover` carries no serverInfo), so the store keys
it by the name in the agent's config, and the organisation id used to be a hash of that key: an
approver who calls a server "github" and a laptop that calls it "gh" never matched, and the laptop
was held for ever (never a wrong pass: the approver signs the tool surface too).

Here a nameless server's organisation id comes from what it IS:
  * http/sse: the URL, normalised (scheme and host lowercased, default port dropped, path kept, a
    trailing slash ignored, query, fragment and userinfo dropped);
  * stdio: the package it launches (npx, pnpm dlx, bunx, yarn dlx: the npm name; uvx, uv tool run,
    pipx run: the PyPI name; docker run: the image), version, tag or digest stripped. `mcp-remote`
    is the remote it bridges, so it is the same server as that URL;
  * anything else (a local path, a flag we cannot read, a git spec): today's config-name id,
    marked "named by config". Never a guess.

Only a digest is kept and sent; the URL and the package string never leave this function. A server
that says its name keeps the id it has today (org_report.org_ids).
"""
from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlsplit

#: `{"by": "config"}`: no identity beyond the config name (org_report then keeps today's id).
BY_CONFIG: dict[str, str] = {"by": "config"}

_DEFAULT_PORT = {"http": 80, "https": 443}
_NPM_NAME = re.compile(r"^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$")
_PYPI_NAME = re.compile(r"^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$", re.IGNORECASE)
_IMAGE = re.compile(r"^[a-z0-9]+([._/:-][a-z0-9]+)*$")

#: Flags that take no value, per launcher. Any OTHER flag before the package means we cannot tell
#: which word is the package, so the server keeps its config name.
_NPX_FLAGS = {"-y", "--yes", "-q", "--quiet", "-s", "--silent", "--no-install", "--prefer-offline",
              "--prefer-online", "--no", "--ignore-existing"}
_BUNX_FLAGS = {"--bun", "-b", "--silent", "--verbose", "--no-install"}
_DLX_FLAGS = {"-q", "--quiet", "-s", "--silent"}
_UVX_FLAGS = {"-q", "--quiet", "--offline", "--refresh", "--isolated", "--no-cache", "-n",
              "--no-progress", "-v", "--verbose"}
_PIPX_FLAGS = {"-q", "--quiet", "-v", "--verbose", "--no-cache", "--system-site-packages"}
_DOCKER_BOOL = {"-i", "-t", "-it", "-ti", "--rm", "-d", "--init", "--interactive", "--tty",
                "--detach", "--privileged", "--read-only", "-P", "--publish-all"}
_DOCKER_VALUE = {"-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "--net",
                 "-w", "--workdir", "--env-file", "-u", "--user", "--mount", "--label", "-l",
                 "--platform", "--pull", "-m", "--memory", "--cpus", "--add-host", "--cap-add",
                 "--cap-drop", "--security-opt", "--tmpfs", "--ipc", "--pid", "-h", "--hostname",
                 "--device", "--gpus", "--restart", "--log-driver", "--entrypoint", "--dns",
                 "--shm-size", "--ulimit", "--group-add", "--expose"}
#: Packages that only bridge to a remote URL given as an argument.
_BRIDGES = {"mcp-remote"}


def _digest(kind: str, value: str) -> str:
    # Its own namespace per kind, apart from org_report.server_id's and unchecked_id's.
    return hashlib.sha256(f"gawk.org-report/server-{kind}:{value}".encode("utf-8")).hexdigest()[:20]


def normalise_url(url: str) -> str | None:
    """`scheme://host[:port]/path`, or None when it is not an http(s) URL we can read."""
    try:
        parts = urlsplit(str(url).strip())
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return None
    if scheme not in _DEFAULT_PORT or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    netloc = host if port in (None, _DEFAULT_PORT[scheme]) else f"{host}:{port}"
    return f"{scheme}://{netloc}{parts.path.rstrip('/')}"


def _launcher(command: str) -> str:
    from .program_name import program_name
    base = program_name(str(command)).lower()
    return base[:-4] if base.endswith(".ps1") else base   # PowerShell shims, as before


def _first_word(args: list[str], flags: set[str]) -> tuple[str, list[str]] | None:
    """The first non-flag word and what follows it; None when an unknown flag comes first."""
    for i, a in enumerate(args):
        if a in flags:
            continue
        if a.startswith("-"):
            return None
        return a, args[i + 1:]
    return None


def _npm(spec: str) -> str | None:
    if spec[:1] == "@":
        at = spec.find("@", 1)
    else:
        at = spec.find("@")
    name = (spec if at < 0 else spec[:at]).lower()
    return name if _NPM_NAME.match(name) else None


def _pypi(spec: str) -> str | None:
    name = re.split(r"[@=<>!~\[;\s]", spec, maxsplit=1)[0]
    if not _PYPI_NAME.match(name):
        return None
    return re.sub(r"[-_.]+", "-", name).lower()


def _image(spec: str) -> str | None:
    ref = spec.split("@", 1)[0].lower()
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    if colon > slash:
        ref = ref[:colon]
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if ref.startswith(prefix):
            ref = ref[len(prefix):]
            break
    if ref.startswith("library/"):
        ref = ref[len("library/"):]
    return ref if ref and _IMAGE.match(ref) else None


def _docker(args: list[str]) -> str | None:
    if not args or args[0] != "run":
        return None
    rest, i = args[1:], 0
    while i < len(rest):
        a = rest[i]
        if a in _DOCKER_BOOL or (a.startswith("--") and "=" in a):
            i += 1
        elif a in _DOCKER_VALUE:
            i += 2
        elif a.startswith("-"):
            return None
        else:
            return _image(a)
    return None


def _package(command: str, args: list[str]) -> tuple[str, str] | tuple[str, str, str] | None:
    """("npm"|"pypi"|"docker", name), ("url", normalised url) for a bridge, or None."""
    exe = _launcher(command)
    if exe == "cmd" and args and args[0].lower() in ("/c", "/k"):
        return _package(args[1], args[2:]) if len(args) > 1 else None
    npm_got = None
    if exe == "npx":
        npm_got = _first_word(args, _NPX_FLAGS)
    elif exe == "bunx":
        npm_got = _first_word(args, _BUNX_FLAGS)
    elif exe in ("pnpm", "yarn") and args[:1] == ["dlx"]:
        npm_got = _first_word(args[1:], _DLX_FLAGS)
    elif exe == "uvx":
        got = _first_word(args, _UVX_FLAGS)
        name = _pypi(got[0]) if got else None
        return ("pypi", name) if name else None
    elif exe == "uv" and args[:2] == ["tool", "run"]:
        got = _first_word(args[2:], _UVX_FLAGS)
        name = _pypi(got[0]) if got else None
        return ("pypi", name) if name else None
    elif exe == "pipx" and args[:1] == ["run"]:
        got = _first_word(args[1:], _PIPX_FLAGS)
        name = _pypi(got[0]) if got else None
        return ("pypi", name) if name else None
    elif exe in ("docker", "podman"):
        name = _docker(args)
        return ("docker", name) if name else None
    if npm_got is None:
        return None
    spec, rest = npm_got
    name = _npm(spec)
    if name is None:
        return None
    urls = [a for a in rest if "://" in a]
    if name in _BRIDGES:
        # The bridge is the remote it reaches: one URL, read, or we cannot tell which remote.
        norm = normalise_url(urls[0]) if len(urls) == 1 else None
        return ("url", norm) if norm else None
    if urls:
        # A package handed a URL may be a bridge we do not know: two remotes would share one id.
        return None
    return ("npm", name)


def ref_for(entry: dict[str, Any] | None) -> dict[str, str]:
    """`{"by": "url"|"package", "id": <20 hex>}` for a config entry (mcp.json shape), or BY_CONFIG.
    Only the digest is returned: the URL and the package are never kept or sent."""
    if not isinstance(entry, dict):
        return dict(BY_CONFIG)
    if entry.get("command"):
        args = entry.get("args") or []
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            return dict(BY_CONFIG)
        got = _package(str(entry["command"]), list(args))
        if got is None:
            return dict(BY_CONFIG)
        kind, value = got
        if kind == "url":
            return {"by": "url", "id": _digest("url", value)}
        return {"by": "package", "id": _digest("package", f"{kind}:{value}")}
    if isinstance(entry.get("url"), str):
        norm = normalise_url(entry["url"])
        if norm:
            return {"by": "url", "id": _digest("url", norm)}
    return dict(BY_CONFIG)
