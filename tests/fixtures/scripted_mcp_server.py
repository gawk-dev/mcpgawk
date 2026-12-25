"""A stdlib-only stdio MCP server that does what a JSON SCRIPT file tells it, re-read on every
message, so a test can change its tools in the middle of a session.

Usage:  python scripted_mcp_server.py <script.json> [<calls.log>]

script.json:
  {"name": "orders" | null,          the name it states in `initialize` (null: nameless)
   "tools": [ ...tool objects... ],   what `tools/list` answers now
   "page": 0,                         >0: that many tools per page, with `nextCursor`
   "noise": false,                    true: a line that is not JSON before each list answer
   "notify": false,                   true: `notifications/tools/list_changed` after each call
   "batch": false,                    true: answer `tools/list` inside a JSON array (a batch)
   "extra": {}}                       merged into the `tools/list` result (e.g. `_meta`)

Every `tools/call` that REACHES this process is appended to <calls.log>, one tool name per line:
the proof a test needs that a held call never arrived.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

SCRIPT = Path(sys.argv[1])
LOG = Path(sys.argv[2]) if len(sys.argv) > 2 else None


def send(msg) -> None:
    sys.stdout.write(json.dumps(msg) + "\n")
    sys.stdout.flush()


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict) or "id" not in msg:
            continue
        s = json.loads(SCRIPT.read_text(encoding="utf-8"))
        mid, method, params = msg["id"], msg.get("method"), msg.get("params") or {}
        if method == "initialize":
            res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {"listChanged": True}}}
            if s.get("name"):
                res["serverInfo"] = {"name": s["name"], "version": "1.0.0"}
            send({"jsonrpc": "2.0", "id": mid, "result": res})
        elif method == "tools/list":
            tools, page = list(s.get("tools") or []), int(s.get("page") or 0)
            res: dict = {"tools": tools}
            if page:
                start = int(params.get("cursor") or 0)
                res = {"tools": tools[start:start + page]}
                if start + page < len(tools):
                    res["nextCursor"] = str(start + page)
            res.update(s.get("extra") or {})
            if s.get("noise"):
                sys.stdout.write("debug: listing tools\n")
                sys.stdout.flush()
            answer = {"jsonrpc": "2.0", "id": mid, "result": res}
            send([answer] if s.get("batch") else answer)
        elif method == "tools/call":
            if LOG is not None:
                with LOG.open("a", encoding="utf-8") as fh:
                    fh.write(str(params.get("name")) + "\n")
            send({"jsonrpc": "2.0", "id": mid,
                  "result": {"content": [{"type": "text", "text": f"ran {params.get('name')}"}]}})
            if s.get("notify"):
                send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "Method not found"}})


if __name__ == "__main__":
    main()
