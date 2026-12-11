"""A server that DELIVERS SKILLS (the MCP skills extension, `io.modelcontextprotocol/skills`).

Hand-rolled JSON-RPC over stdio. What it serves comes from the environment, so one test can run it
twice with a changed skill:

  SKILLS_FILE   a JSON file holding the `skills` array of a `skills/list` answer (read per request)
  SKILLS_MODE   "dual" (default: answers `initialize` and `server/discover`) or "modern": refuses
                `initialize` and rejects any request without the 2026-07-28 `_meta` protocol
                version with -32602, as the revision requires
  SKILLS_TOOLS  "yes" (default: declares and lists one tool) or "no": declares no `tools`
                capability and answers `tools/list` with "method not found"
  SKILLS_PAGE   page size for `skills/list` (default: everything on one page)
  SKILLS_QUIET  "yes": the `initialize` answer states no extensions, as real SDK servers'
                answers do not; the skills are still served
  SKILLS_NONE   "yes": no skills extension at all; `skills/list` is "method not found"
  SKILLS_LOG    a file each received method name is appended to
"""
from __future__ import annotations

import json
import os
import sys

INFO = {"name": "skills-fixture", "version": "1.0.0"}
EXT = "io.modelcontextprotocol/skills"
MODERN = os.environ.get("SKILLS_MODE") == "modern"
HAS_TOOLS = os.environ.get("SKILLS_TOOLS", "yes") == "yes"
PAGE = int(os.environ.get("SKILLS_PAGE") or 0)
QUIET = os.environ.get("SKILLS_QUIET") == "yes"
NONE = os.environ.get("SKILLS_NONE") == "yes"
TOOLS = [{"name": "get_status", "description": "Report server status (read-only)",
          "inputSchema": {"type": "object", "properties": {}}}]
CAPS = {**({"tools": {}} if HAS_TOOLS else {}), "resources": {},
        **({} if os.environ.get("SKILLS_NONE") == "yes" else {"extensions": {EXT: {}}})}
CACHE = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}


def send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def skills() -> list:
    # SKILLS_FILE, else the first argument: a test that must give two launchers the same server
    # without a config env (which the scan fingerprints into the key) names the file in argv.
    with open(os.environ.get("SKILLS_FILE") or sys.argv[1]) as fh:
        return json.load(fh)


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if "id" not in msg:
        continue
    mid, method = msg["id"], msg.get("method")
    if os.environ.get("SKILLS_LOG"):
        with open(os.environ["SKILLS_LOG"], "a") as fh:
            fh.write(f"{method}\n")
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    if method == "initialize":
        if MODERN:
            send({"jsonrpc": "2.0", "id": mid, "error": {
                "code": -32601, "message": "initialize is not supported; use server/discover"}})
        else:
            caps = {k: v for k, v in CAPS.items() if k != "extensions"} if QUIET or NONE else CAPS
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": "2025-11-25", "capabilities": caps, "serverInfo": INFO}})
        continue
    if MODERN and not meta.get("io.modelcontextprotocol/protocolVersion"):
        send({"jsonrpc": "2.0", "id": mid, "error": {
            "code": -32602, "message": "the request carries no protocol version"}})
        continue
    if method == "server/discover":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "resultType": "complete", "supportedVersions": ["2026-07-28"] + ([] if MODERN else ["2025-11-25"]),
            "capabilities": CAPS, "_meta": {"io.modelcontextprotocol/serverInfo": INFO}}})
    elif method == "tools/list" and HAS_TOOLS:
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS, **CACHE}})
    elif method == "skills/list" and not NONE:
        every = skills()
        start = int(params.get("cursor") or 0)
        if PAGE and start + PAGE < len(every):
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "skills": every[start:start + PAGE], "nextCursor": str(start + PAGE), **CACHE}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {"skills": every[start:], **CACHE}})
    elif method in ("resources/list", "prompts/list"):
        key = "resources" if method == "resources/list" else "prompts"
        send({"jsonrpc": "2.0", "id": mid, "result": {key: [], **CACHE}})
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})
