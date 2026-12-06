"""A server that speaks BOTH protocol eras, the way most servers do during the 2026-07-28 upgrade:
it answers the legacy `initialize` handshake AND the modern `server/discover`, and states the same
identity both ways (serverInfo in the initialize result; `_meta["io.modelcontextprotocol/serverInfo"]`
in the discover result, as the draft specifies). Hand-rolled JSON-RPC over stdio.
"""
from __future__ import annotations

import json
import sys

INFO = {"name": "dual-era-fixture", "version": "1.0.0"}
TOOLS = [{"name": "get_status", "description": "Report server status (read-only)",
          "inputSchema": {"type": "object", "properties": {}}}]


def send(msg: dict) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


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
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": INFO}})
    elif method == "server/discover":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "resultType": "complete", "supportedVersions": ["2026-07-28", "2025-11-25"],
            "capabilities": {"tools": {}},
            "_meta": {"io.modelcontextprotocol/serverInfo": INFO}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS, "resultType": "complete"}})
    elif method == "tools/call":
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": "ok"}], "isError": False, "resultType": "complete"}})
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    else:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})
