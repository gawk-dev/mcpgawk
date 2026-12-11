// cross-spawn: Node's own spawn cannot start `npx` on Windows (it is npx.cmd), so a server that
// speaks only 2026-07-28 and is launched with npx could not start there at all.
import spawn from "cross-spawn";
import { createInterface } from "node:readline";
import { serverEnv } from "@gawk/sandbox";
import { fetchWithinOrigin } from "./safe-fetch.js";
export const MODERN_REVISION = "2026-07-28";
const HEADER = "MCP-Protocol-Version";
/** Default bound on one request. `timeoutMs` overrides it per call: the discover handshake is
 * bounded by the engine's connect timeout (see `connectTimeoutMs` in runner.ts), not by this. */
const REQUEST_TIMEOUT_MS = 30_000;
/** stdio: newline-delimited JSON-RPC to a child process, one in-flight request at a time —
 * verify's checks are sequential, so a queue is complexity without a customer. */
class StdioRpc {
    child;
    pending = new Map();
    nextId = 1;
    stderrTail = [];
    constructor(command, args, env) {
        this.child = spawn(command, args, {
            env: serverEnv(env), // F10: never the agent's environment
            stdio: "pipe",
        });
        createInterface({ input: this.child.stdout }).on("line", (line) => {
            let msg;
            try {
                msg = JSON.parse(line);
            }
            catch {
                return; // servers may log non-JSON to stdout; a strict parser would turn noise into failure
            }
            const id = msg.id;
            if (id === undefined)
                return;
            const waiter = this.pending.get(id);
            if (!waiter)
                return;
            this.pending.delete(id);
            if (msg.error) {
                const err = msg.error;
                waiter.reject(new Error(`MCP error ${err.code}: ${err.message}`));
            }
            else {
                waiter.resolve((msg.result ?? {}));
            }
        });
        createInterface({ input: this.child.stderr }).on("line", (line) => {
            this.stderrTail.push(line);
            if (this.stderrTail.length > 20)
                this.stderrTail.shift();
        });
        // BOTH terminal signals. "exit" fires for a process that ran and stopped; "error" fires for
        // one that never started (ENOENT and friends) — and an unhandled "error" event crashes the
        // whole node process. Missing the second made an unverifiable server HANG the CLI for the
        // full request timeout instead of failing in milliseconds (caught by the engine's own
        // partial-report test, not by reasoning).
        const die = (why) => {
            this.dead = new Error(why);
            for (const [, w] of this.pending)
                w.reject(this.dead);
            this.pending.clear();
        };
        this.child.on("error", (e) => die(`server could not start: ${e.message}`));
        this.child.on("exit", () => die(`server process exited${this.stderrTail.length ? `: ${this.stderrTail.join(" | ").slice(0, 300)}` : ""}`));
    }
    dead = null;
    request(method, params, timeoutMs = REQUEST_TIMEOUT_MS) {
        if (this.dead)
            return Promise.reject(this.dead);
        const id = this.nextId++;
        const p = new Promise((resolve, reject) => {
            this.pending.set(id, { resolve, reject });
            // A hung server must be a diagnosis, not a hang: verify's whole posture.
            setTimeout(() => {
                if (this.pending.delete(id)) {
                    reject(new Error(`timeout waiting for ${method} (${Math.round(timeoutMs / 1000)}s)`));
                }
            }, timeoutMs).unref();
        });
        this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params: params ?? {} })}\n`);
        return p;
    }
    async close() {
        this.child.kill();
    }
}
/**
 * The answer to request `id` in an event stream (review J11, 2026-11-14). A stream may carry a
 * notification, or another request's answer, before ours; the first `data:` line used to be
 * taken whatever it was. A line that is not JSON is skipped: it is not our answer either.
 */
function answerIn(stream, id, method) {
    for (const line of stream.split("\n")) {
        if (!line.startsWith("data:"))
            continue;
        let event;
        try {
            event = JSON.parse(line.slice(5));
        }
        catch {
            continue;
        }
        if (event && event.id === id && ("result" in event || "error" in event))
            return event;
    }
    throw new Error(`no answer to ${method} in the server's event stream`);
}
/** HTTP: one POST per request — the stateless core is the POINT of the modern revision, so a
 * request/response client IS the faithful implementation, not a shortcut. Answers may arrive as
 * plain JSON or as a single SSE event; both are real server behaviours, both are handled. */
class HttpRpc {
    url;
    headers;
    nextId = 1;
    constructor(url, headers) {
        this.url = url;
        this.headers = headers;
    }
    async request(method, params, timeoutMs = REQUEST_TIMEOUT_MS) {
        const id = this.nextId++;
        const res = await this.post(method, {
            method: "POST",
            headers: {
                "content-type": "application/json",
                accept: "application/json, text/event-stream",
                [HEADER]: MODERN_REVISION,
                ...this.headers,
            },
            body: JSON.stringify({ jsonrpc: "2.0", id, method, params: params ?? {} }),
            // One budget for the request and every hop it is redirected through.
            signal: AbortSignal.timeout(timeoutMs),
            // S2 (30 Nov 2026): fetch's default `follow` re-sent the user's configured headers to
            // whatever origin a redirect named, and on a 307 or 308 this request too. Node drops only
            // `Authorization` across origins, so an X-API-Key went with it. `post` decides each hop.
        });
        if (!res.ok)
            throw new Error(`HTTP ${res.status} from ${method}`);
        const text = await res.text();
        const msg = (res.headers.get("content-type") ?? "").includes("event-stream")
            ? answerIn(text, id, method)
            : JSON.parse(text);
        if (msg.error) {
            const err = msg.error;
            throw new Error(`MCP error ${err.code}: ${err.message}`);
        }
        return (msg.result ?? {});
    }
    /**
     * POST `init`, following a redirect only within the configured origin and only when it keeps
     * the request (safe-fetch.ts, the one policy for every request verify makes with a secret or a
     * body). The user's headers were configured for THIS server's origin, which is how the Fetch
     * standard scopes `Authorization` and how SDK 1.32's transports scope everything
     * (`redirectPolicy: 'same-origin'`). So a 307 or 308 to the same scheme, host and port is
     * followed with the same headers and body; `/mcp` answered with a redirect to `/mcp/` is the
     * common real case. Another origin, an http to https upgrade included, is refused: stricter
     * than the SDK, which follows that one.
     */
    post(method, init) {
        return fetchWithinOrigin(this.url, init, method);
    }
    async close() { }
}
export class ModernClient {
    rpc;
    protocolVersion;
    constructor(rpc, protocolVersion) {
        this.rpc = rpc;
        this.protocolVersion = protocolVersion;
    }
    /** Connect by probing `server/discover`. Throws if the server does not speak the modern
     * revision — the caller's legacy path owns that case, mirroring the Python probe's policy. */
    static async connect(rpc, opts = {}) {
        // The spec-faithful envelope: the version travels in params._meta under the
        // io.modelcontextprotocol keys — the server-side era router classifies the request by THAT,
        // not by the method name. A bare {protocolVersion} probe gets "Method not found" from real
        // SDK servers (measured against the SDK's own server before this was fixed).
        let disc;
        try {
            disc = await rpc.request("server/discover", {
                _meta: {
                    "io.modelcontextprotocol/protocolVersion": MODERN_REVISION,
                    "io.modelcontextprotocol/clientInfo": { name: "gawk-verify", version: "1.0.0" },
                    "io.modelcontextprotocol/clientCapabilities": {},
                },
            }, opts.timeoutMs);
        }
        catch (e) {
            // Close before rethrowing: over stdio the transport IS a child process, and a failed
            // handshake used to leave it running (review J11).
            await rpc.close().catch(() => { });
            throw e;
        }
        const versions = disc.supportedVersions ?? [];
        if (!versions.includes(MODERN_REVISION)) {
            await rpc.close();
            throw new Error(`server/discover answered but without ${MODERN_REVISION} (got: ${versions.join(", ") || "none"})`);
        }
        return new ModernClient(rpc, MODERN_REVISION);
    }
    static stdio(command, args, env = {}, opts = {}) {
        return ModernClient.connect(new StdioRpc(command, args, env), opts);
    }
    static http(url, headers = {}, opts = {}) {
        return ModernClient.connect(new HttpRpc(url, headers), opts);
    }
    async listTools() {
        const r = await this.rpc.request("tools/list");
        return { tools: r.tools ?? [] };
    }
    async callTool(params) {
        const r = await this.rpc.request("tools/call", params);
        return {
            content: r.content ?? [],
            isError: r.isError ?? false,
        };
    }
    async close() {
        await this.rpc.close();
    }
}
//# sourceMappingURL=modern-client.js.map