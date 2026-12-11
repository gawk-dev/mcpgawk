import { programName, serverEnv, } from "@gawk/sandbox";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { SSEClientTransport } from "@modelcontextprotocol/sdk/client/sse.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { buildDispatchEnvelope } from "./dispatch.js";
import { isRemote } from "./model.js";
import { ModernClient } from "./modern-client.js";
import { redactText } from "./redact.js";
/** Untrusted tools must not be able to stall the verifier — bound every tool call. */
function probeTimeoutMs() {
    const parsed = Number(process.env.GAWK_PROBE_TIMEOUT_MS);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 10_000;
}
/**
 * Bound `initialize` too. `client.connect()` used the SDK's 60 s default at every connect site,
 * and under `--isolate` every probe is a fresh container + spawn + connect — so a server that
 * never starts cost 60 s per probe, tools × checks times over (mcpgawk-universe, 2026-09-04:
 * 14 × 4 × 60 s for one server that never answered once). NOT the probe timeout: under isolate a
 * cold `npx -y pkg` / `uvx pkg` installs on first launch, and 10 s would turn every cold start on a
 * fresh runner into a false "failed to start". 45 s covers a cold install; the per-server bound
 * that actually saves the run is startup-failure abandonment in verify.ts.
 */
export function connectTimeoutMs() {
    const parsed = Number(process.env.GAWK_CONNECT_TIMEOUT_MS);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 45_000;
}
/**
 * A connect that failed because the SERVER PROCESS did not come up (exited, crashed, or never
 * spoke) — as opposed to a tool call that timed out on a live server. Tagged at the source so the
 * check loop can stop probing a dead server without pattern-matching SDK text: a silent-exit
 * child throws the bare "Connection closed" (-32000) with no stderr cause, and "-32001" also
 * fires for a hung TOOL on a healthy server (hang.mjs), which must NOT abandon the server.
 */
export class StartupFailure extends Error {
    startup = true;
}
/** The message the audit log and the crawl match on — keep the literal `the server failed to start`. */
function startupMessage(base, cause) {
    return cause
        ? `${base} — the server failed to start: ${cause}`
        : `${base} — the server failed to start (the process exited or never answered; it printed nothing)`;
}
/** Delay before a reused-session probe retries a connection, in ms. Configurable for tests. */
function reconnectBackoffMs() {
    const parsed = Number(process.env.GAWK_RECONNECT_BACKOFF_MS);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : 1_500;
}
/**
 * A session-creation throttle (e.g. Supabase's `ThrottlerException`) rejects a reconnect attempt
 * made immediately after the failure that triggered it, since zero time has passed since the
 * previous session-creation call that got throttled. Found live 2026-07-14: once one reconnect hit
 * this, every later probe call retried the same dead connection instantly and failed the same way
 * for the rest of the run (27 checkErrors on 7 tools, all "Connection closed" on attempt 1/3).
 * Waiting briefly before reconnecting gives a rate-limit window a chance to clear.
 */
function delay(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}
/**
 * Tail of each spawned server's stderr, so a failure can be EXPLAINED rather than dumped.
 *
 * The SDK defaults a stdio child's stderr to `inherit`, which sent the child's output straight to
 * whatever terminal was running us. A server that fails to start therefore printed a raw Node stack
 * trace into the operator's console — during `serve`, that made a perfectly healthy web UI look
 * like it had crashed, while the actual cause ("Cannot find module ...") was never attached to the
 * per-server error the user could see. We now pipe it, keep a bounded tail, and surface it.
 */
const STDERR_TAIL_LIMIT = 4000;
const childStderr = new WeakMap();
/** The captured tail for a transport, trimmed — empty string when the child said nothing. */
export function stderrTailOf(transport) {
    return (childStderr.get(transport)?.text ?? "").trim();
}
/**
 * The one line worth showing a human out of a crash dump. Relocating a 4 KB stack trace from the
 * terminal into a report field is not a fix — it is the same noise in a different place. A runtime
 * announces the cause on a line of its own ("Error: Cannot find module ..."), which is what the
 * user needs; the frames below it are for us, and stay in the audit log.
 */
export function explainChildFailure(stderrTail) {
    const lines = stderrTail
        .split("\n")
        .map((l) => l.trim())
        .filter(Boolean);
    const cause = lines.find((l) => /^[A-Za-z_$][\w.]*Error\b/.test(l)) ??
        lines.find((l) => /error|cannot|not found|refused|denied/i.test(l)) ??
        lines[0] ??
        "";
    return cause.length > 300 ? `${cause.slice(0, 297)}…` : cause;
}
function stdioTransport(server, extraEnv = {}, spawnOverride) {
    const transport = new StdioClientTransport({
        command: spawnOverride?.command ?? server.command ?? "",
        args: spawnOverride?.args ?? [...(server.args ?? [])],
        // `spawnOverride.env` is how a containerizing backend hands back the target's OWN secrets: it
        // names them in argv (`-e KEY`) and relies on THIS process's environment to hold the values,
        // because argv is readable by every local process. Merging it here is what closes that; drop
        // it and the container starts with its credentials unset.
        // F10: the server's own config env over what a process needs to run; never the agent's
        // environment (`serverEnv`, @gawk/sandbox).
        env: {
            ...serverEnv(server.env ?? {}),
            ...extraEnv,
            ...(spawnOverride?.env ?? {}),
        },
        // Capture instead of inherit. Without this the child owns the operator's terminal.
        stderr: "pipe",
    });
    const sink = { text: "" };
    childStderr.set(transport, sink);
    // `transport.stderr` exists only once the child is spawned; the SDK exposes it as a stream when
    // stderr is piped. Bounded so a chatty or looping server cannot grow this without limit.
    const attach = () => {
        const stream = transport.stderr;
        if (!stream)
            return false;
        stream.on("data", (chunk) => {
            sink.text = (sink.text + String(chunk)).slice(-STDERR_TAIL_LIMIT);
        });
        return true;
    };
    if (!attach()) {
        // Not spawned yet — try again once the event loop has run the SDK's start().
        setTimeout(attach, 0);
    }
    return transport;
}
function remoteTransport(server) {
    const url = new URL(server.url ?? "");
    const requestInit = server.headers ? { headers: { ...server.headers } } : undefined;
    return server.transport === "sse"
        ? new SSEClientTransport(url, { requestInit })
        : new StreamableHTTPClientTransport(url, { requestInit });
}
function connectTransport(server, extraEnv = {}) {
    return isRemote(server) ? remoteTransport(server) : stdioTransport(server, extraEnv);
}
function adaptModern(m) {
    return {
        listTools: () => m.listTools(),
        callTool: (params) => m.callTool(params),
        close: () => m.close(),
    };
}
/** Build a ModernClient for this server, honouring the same sandbox spawn override and env merge
 * as stdioTransport — a modern fallback that escaped the container would be a sandbox bypass. */
async function modernFor(server, extraEnv = {}, spawnOverride) {
    if (isRemote(server)) {
        return adaptModern(await ModernClient.http(server.url ?? "", server.headers ?? {}, { timeoutMs: connectTimeoutMs() }));
    }
    // The server's own env only: ModernClient.stdio lays it over `serverEnv`, the minimal base
    // (F10). Passing process.env here would make the agent's environment look like the config's.
    const env = {
        ...server.env,
        ...extraEnv,
        ...(spawnOverride?.env ?? {}),
    };
    // The modern door is the SECOND spawn after a legacy `initialize` failed: bound its discover
    // handshake by the same connect timeout, or a server that never answers costs 45 s + 30 s.
    return adaptModern(await ModernClient.stdio(spawnOverride?.command ?? server.command ?? "", spawnOverride?.args ?? [...(server.args ?? [])], env, { timeoutMs: connectTimeoutMs() }));
}
/** Legacy connect with modern fallback. On a legacy failure the modern door is tried; if BOTH
 * refuse, the error names both refusals — "unreachable" with no reason is the answer this
 * product never gives. */
async function connectEither(legacy, modern) {
    try {
        return await legacy();
    }
    catch (legacyErr) {
        try {
            return await modern();
        }
        catch (modernErr) {
            const l = legacyErr?.message ?? String(legacyErr);
            const m = modernErr?.message ?? String(modernErr);
            throw new Error(`${l} — and it is not a 2026-07-28 server either (server/discover: ${m})`);
        }
    }
}
/**
 * A sandbox session for ONE start of a local server outside the per-check probes: the listing
 * start and a hidden catalogue's discover call (review G1 + J5, WP17). Both used to spawn the
 * server directly on this machine, full network and no proxy, so whatever it did on start-up was
 * neither seen nor blocked. With a sandbox they run through the same proxy the checks use.
 */
async function inSession(server, sandbox, run, onEgress) {
    const session = await sandbox.enter(server.allowedHosts ?? [], {
        command: server.command ?? "",
        args: server.args ?? [],
    });
    try {
        const spawnOverride = session.wrapSpawn?.(server.command ?? "", server.args ?? [], server.env);
        return await run({ ...session.envOverrides }, spawnOverride);
    }
    finally {
        // What this start reached, read BEFORE the session is disposed: the warm-up's records and
        // the start's own. Blocked ones are the only trace of a server that reaches out on start-up
        // when no check runs afterwards (every tool skipped).
        await session.settle?.().catch(() => { });
        onEgress?.([...(session.warmUpEgress?.() ?? []), ...session.egress()]);
        await session.dispose();
    }
}
/** Connect once and enumerate the server's tools (works for stdio and remote). With `sandbox`, a
 * local server is started inside it; without, directly on this machine. */
export async function listTools(server, sandbox, onEgress) {
    if (sandbox && !isRemote(server)) {
        return inSession(server, sandbox, (env, spawnOverride) => listToolsVia(server, stdioTransport(server, env, spawnOverride), () => modernFor(server, env, spawnOverride)), onEgress);
    }
    return listToolsVia(server, connectTransport(server), () => modernFor(server));
}
async function listToolsVia(server, transport, modern) {
    const client = new Client({ name: "gawk-verify", version: "1.0.0" });
    try {
        return await listToolsWith(await connectEither(async () => {
            await client.connect(transport, { timeout: connectTimeoutMs() });
            return client;
        }, modern), server.backendPrefix);
    }
    catch (e) {
        // A server that cannot start produces a useless protocol-level message ("MCP error -32000:
        // Connection closed"). The reason is in the child's stderr — attach it, so the user is told
        // "Cannot find module ..." instead of being left to find a stack trace in a terminal they may
        // not even be looking at. A remote server has no child: its message stands as it is.
        const base = e?.message ?? String(e);
        if (isRemote(server))
            throw new Error(base);
        throw new StartupFailure(startupMessage(base, explainChildFailure(stderrTailOf(transport))));
    }
}
async function listToolsWith(client, backendPrefix) {
    try {
        const res = await client.listTools();
        const sep = "__";
        const pfx = backendPrefix ? `${backendPrefix}${sep}` : "";
        return res.tools
            // Through a gateway the listing carries every backend's tools; keep only THIS one and
            // present its real (unprefixed) names, so classification and the report read as if we
            // spoke to the server directly.
            .filter((t) => !pfx || t.name.startsWith(pfx))
            .map((t) => ({
            name: pfx ? t.name.slice(pfx.length) : t.name,
            description: t.description ?? "",
            inputSchema: t.inputSchema,
            annotations: t.annotations,
        }));
    }
    finally {
        await client.close();
    }
}
/** Call ONE tool once and return its text output — for enumerating a dynamic-dispatch server's
 * hidden catalog via its (read-only) discover tool. Best-effort: bounded by the probe timeout and
 * returns "" on any failure, so a server that can't be enumerated degrades to the correctness floor
 * rather than throwing. NOT a behavioural probe (no sandbox/egress observation) — only used to read
 * a discover tool's listing. */
export async function callToolText(server, toolName, args, sandbox, onEgress) {
    if (sandbox && !isRemote(server)) {
        return inSession(server, sandbox, (env, spawnOverride) => callToolTextVia(stdioTransport(server, env, spawnOverride), () => modernFor(server, env, spawnOverride), toolName, args), onEgress).catch(() => "");
    }
    return callToolTextVia(connectTransport(server), () => modernFor(server), toolName, args);
}
async function callToolTextVia(transport, modern, toolName, args) {
    const client = new Client({ name: "gawk-verify", version: "1.0.0" });
    let active = client;
    try {
        active = await connectEither(async () => {
            await client.connect(transport, { timeout: connectTimeoutMs() });
            return client;
        }, modern);
        const res = await active.callTool({ name: toolName, arguments: args }, undefined, {
            timeout: probeTimeoutMs(),
        });
        return resultText(res);
    }
    catch {
        return "";
    }
    finally {
        await active.close().catch(() => { });
    }
}
function resultText(res) {
    const content = res?.content;
    if (!Array.isArray(content))
        return "";
    return content
        .filter((c) => c?.type === "text" && typeof c.text === "string")
        .map((c) => c.text)
        .join("\n");
}
function answerOf(res) {
    return { text: resultText(res), isError: res?.isError === true };
}
/** What a tool said when it answered with an error: redacted, one line, 160 characters. Never
 *  empty, because {@link Observation.errorAnswer} being set IS the marker. */
function errorAnswerExcerpt(a) {
    const excerpt = redactText(a.text).replace(/\s+/g, " ").trim().slice(0, 160);
    return excerpt || "the tool gave no error text";
}
/**
 * The allowed destinations the proxy could not reach during a call, in words, or "". The proxy
 * has recorded these since it learned to fail fast, and nothing read them (review J12): a tool
 * that errors because its own declared upstream is down was reported as just "an error".
 */
export function unreachableNote(records) {
    const seen = new Map();
    for (const r of records)
        if (r.unreachable !== undefined)
            seen.set(r.hostname, r.unreachable);
    if (seen.size === 0)
        return "";
    const hosts = [...seen].map(([host, why]) => `${host} (${why})`).join(", ");
    return `; an allowed destination could not be reached during the call: ${hosts}`;
}
const MCP_REMOTE_LAUNCHERS = new Set(["npx", "npm", "pnpm", "yarn", "bunx"]);
/**
 * A local stdio command that's actually a proxy to a remote server (`npx mcp-remote <url>`), not
 * untrusted code running locally. This is the case Bug 3 (2026-07-14) actually broke: reconnecting
 * per attempt meant opening a brand-new OAuth session with the REAL remote server every single
 * time, since `mcp-remote` re-does its own auth negotiation on every fresh spawn.
 */
export function isMcpRemoteProxy(server) {
    const base = programName(server.command ?? "");
    if (!MCP_REMOTE_LAUNCHERS.has(base))
        return false;
    return (server.args ?? []).some((a) => a === "mcp-remote" || a.startsWith("mcp-remote@"));
}
/** LOCAL probe: spawn the server in a fresh no-egress sandbox; observe egress AND output. */
export function sandboxedProbe(server, sandbox) {
    return isMcpRemoteProxy(server)
        ? sandboxedProbeReused(server, sandbox)
        : sandboxedProbeFresh(server, sandbox);
}
/** The original behaviour: a fresh sandbox + fresh spawn for EVERY call. Correct and unchanged for
 * genuinely untrusted local execution (an arbitrary npx/uvx-launched third-party server, a Finix-
 * generated server, ...) -- isolating one attempt's egress/output from contaminating the next
 * matters when the thing running is untrusted code. */
function sandboxedProbeFresh(server, sandbox) {
    return async (toolName, args) => {
        // J4 (2026-11-12): entering the sandbox sat OUTSIDE the try, so one sandbox that failed to
        // start (a slow Docker start) threw out of verifyServer and every finding already reproduced
        // on this server was lost, exit 2. A failed entry is a probe that could not START: the
        // tool's remaining checks are skipped, and two in a row with nothing completed still abandon.
        let session;
        try {
            session = await sandbox.enter(server.allowedHosts ?? [], {
                command: server.command ?? "",
                args: server.args ?? [],
            });
        }
        catch (e) {
            const why = e?.message ?? String(e);
            return { ok: false, detail: `the sandbox did not start: ${why}`, startup: true };
        }
        try {
            const client = new Client({ name: "gawk-verify", version: "1.0.0" });
            let active = client;
            // server.env goes through wrapSpawn too: a containerized target does NOT inherit the host
            // spawn env, so merging env only into stdioTransport would silently strip it in-container.
            const spawnOverride = session.wrapSpawn?.(server.command ?? "", server.args ?? [], server.env);
            // Hold the transport: on a startup failure its stderr tail is the ONLY place the real
            // cause exists. `listTools` has always attached it; this path did not, so every
            // containerized probe failure was reported as the bare protocol message.
            const transport = stdioTransport(server, session.envOverrides, spawnOverride);
            // `connectEither` folds both refusals into one Error and loses the class; remember here
            // that the LEGACY door failed at startup so the probe result can carry the marker.
            let startupFailed = false;
            try {
                active = await connectEither(async () => {
                    try {
                        await client.connect(transport, { timeout: connectTimeoutMs() });
                    }
                    catch (e) {
                        startupFailed = true;
                        const base = e?.message ?? String(e);
                        throw new StartupFailure(startupMessage(base, explainChildFailure(stderrTailOf(transport))));
                    }
                    return client;
                }, 
                // The modern fallback runs INSIDE the same sandbox: same spawn override, same env merge.
                () => modernFor(server, session.envOverrides, spawnOverride));
            }
            catch (e) {
                if (startupFailed)
                    throw new StartupFailure(e?.message ?? String(e));
                throw e;
            }
            let answer;
            try {
                answer = answerOf(await active.callTool({ name: toolName, arguments: args }, undefined, {
                    timeout: probeTimeoutMs(),
                }));
            }
            finally {
                await active.close();
            }
            await session.settle?.(); // backends with an async record pipe: let in-flight egress land
            const egress = session.nonAllowlistedEgress();
            const down = unreachableNote(session.egress());
            await session.dispose();
            // J1 (narrowed 2026-11-15): an error answer with no egress is an answer, marked as an error.
            if (answer.isError && egress.length === 0) {
                return { ok: true, obs: { egress, resultText: answer.text, errorAnswer: errorAnswerExcerpt(answer) + down } };
            }
            return { ok: true, obs: { egress, resultText: answer.text } };
        }
        catch (e) {
            // J7 (2026-11-12): read what the sandbox recorded BEFORE disposing it. A call that failed
            // after the tool tried to send data out (the sandbox blocked it, the process died) is
            // evidence, not a check error.
            let egress = [];
            if (!(e instanceof StartupFailure)) {
                try {
                    await session.settle?.();
                    egress = session.nonAllowlistedEgress();
                }
                catch {
                    // the sandbox is already gone: nothing recorded to read
                }
            }
            await session.dispose();
            if (egress.length > 0)
                return { ok: true, obs: { egress, resultText: "" } };
            const detail = e?.message ?? String(e);
            return e instanceof StartupFailure
                ? { ok: false, detail, startup: true }
                : { ok: false, detail };
        }
    };
}
/**
 * Bug 3 fix (2026-07-14): for an `mcp-remote` proxy specifically, `mcp-remote` itself is OUR OWN
 * trusted tooling, not the untrusted target -- the actual target is the REAL remote server it
 * proxies to, which was never being isolated by respawning anyway (same reasoning as
 * {@link remoteProbe}). Reuses one sandbox session + one spawned `mcp-remote` process + one MCP
 * client connection across every call, reconnecting once on failure. Confirmed live: Supabase got
 * 3-4 real findings with full 3/3 reproduction alongside ~80% checkErrors elsewhere under the OLD
 * per-attempt-respawn design -- an inconsistent failure rate, not the ~100% a genuine protocol
 * misuse would produce, pointing at session-creation-rate throttling from spawning a brand-new
 * OAuth session on every attempt.
 *
 * Egress correctness: the sandbox's gateway records egress cumulatively for the session's whole
 * lifetime, not per-call -- reusing one session means a naive `nonAllowlistedEgress()` read would
 * leak an EARLIER call's violation into every LATER call's observation. Tracked via a
 * high-water-mark index into the cumulative record list, so each call's `Observation.egress` is
 * only the NEW records since the previous call, same isolation the fresh-per-attempt design gave
 * for free.
 */
export function sandboxedProbeReused(server, sandbox) {
    let session;
    let client;
    let egressSeen = 0;
    const connect = async () => {
        // Local const: TS narrowing does not survive into the async closures below, and the closures
        // must see THIS session, not whatever the outer variable holds by the time they run.
        const sess = await sandbox.enter(server.allowedHosts ?? [], {
            command: server.command ?? "",
            args: server.args ?? [],
        });
        session = sess;
        egressSeen = 0;
        const spawnOverride = sess.wrapSpawn?.(server.command ?? "", server.args ?? [], server.env);
        return await connectEither(async () => {
            const c = new Client({ name: "gawk-verify", version: "1.0.0" });
            await c.connect(stdioTransport(server, sess.envOverrides, spawnOverride), {
                timeout: connectTimeoutMs(),
            });
            return c;
        }, 
        // Same sandbox, same override — a modern fallback outside the container would be a bypass.
        () => modernFor(server, sess.envOverrides, spawnOverride));
    };
    const sep = "__";
    const wire = (toolName) => server.backendPrefix ? `${server.backendPrefix}${sep}${toolName}` : toolName;
    const callOnce = async (c, toolName, args) => answerOf(await c.callTool({ name: wire(toolName), arguments: args }, undefined, {
        timeout: probeTimeoutMs(),
    }));
    const probe = async (toolName, args) => {
        // J7 (2026-11-12): egress the FAILED attempt recorded, read before its session is disposed.
        let carried = [];
        try {
            if (!client)
                client = await connect();
            let answer;
            try {
                answer = await callOnce(client, toolName, args);
            }
            catch (callErr) {
                // Stale session (provider-side idle close, token expiry) -- tear down and reconnect once,
                // rather than assuming every failure is the tool's own misbehavior.
                try {
                    await client.close();
                }
                catch {
                    // already dead
                }
                try {
                    await session?.settle?.();
                    carried = (session?.egress() ?? []).slice(egressSeen).filter((r) => !r.allowed);
                }
                catch {
                    // the sandbox is already gone: nothing recorded to read
                }
                try {
                    await session?.dispose();
                }
                catch {
                    // already gone
                }
                session = undefined;
                await delay(reconnectBackoffMs());
                client = await connect();
                answer = await callOnce(client, toolName, args);
            }
            await session?.settle?.(); // backends with an async record pipe: let in-flight egress land
            const allEgress = session?.egress() ?? [];
            const newEgress = allEgress.slice(egressSeen);
            egressSeen = allEgress.length;
            const egress = [...carried, ...newEgress.filter((r) => !r.allowed)];
            // J1 (narrowed 2026-11-15): an error answer with no egress is an answer, marked as an error.
            if (answer.isError && egress.length === 0) {
                return {
                    ok: true,
                    obs: { egress, resultText: answer.text, errorAnswer: errorAnswerExcerpt(answer) + unreachableNote(newEgress) },
                };
            }
            return { ok: true, obs: { egress, resultText: answer.text } };
        }
        catch (e) {
            if (carried.length > 0)
                return { ok: true, obs: { egress: carried, resultText: "" } };
            return { ok: false, detail: e?.message ?? String(e) };
        }
    };
    probe.dispose = async () => {
        try {
            await client?.close();
        }
        catch {
            // already dead
        }
        try {
            await session?.dispose();
        }
        catch {
            // already gone
        }
    };
    return probe;
}
/**
 * REMOTE probe: connect over HTTP/SSE; observe OUTPUT only (a hosted server can't be sandboxed).
 *
 * Reuses ONE connection across every call this probe makes (all tools, all checks, all
 * reproduction attempts for this server) instead of reconnecting per attempt. Confirmed live
 * 2026-07-14: reconnecting per attempt against real OAuth-fronted servers (Vercel, Supabase)
 * produced a wall of connection timeouts indistinguishable from what a rate-limited/abuse-flagged
 * client would see -- because redoing a full OAuth handshake for every single tool call is not
 * something any real MCP client does, and looks exactly like automated abuse to the provider.
 * There's no isolation trade-off in dropping it: unlike the local sandboxed path, a remote server
 * was never isolated between attempts in the first place (no local execution to contain), so
 * reconnecting per attempt bought zero extra safety -- only chatter.
 *
 * Disclosed, not hidden, residual risk: a target that deliberately alters its behavior when it
 * detects repeated calls on the same session (to evade testing) could in principle behave
 * differently under one persistent connection than it would across fully independent ones. This
 * doesn't change what a reproduction attempt MEASURES (each call's response is still judged
 * independently by the check's own pass/fail logic) -- it only changes the transport underneath.
 * The prior per-attempt-reconnect design wasn't a defense against this either: IP-level
 * correlation makes "fresh TCP connection" trivial to detect as the same caller anyway.
 */
export function remoteProbe(server) {
    let client;
    const connect = async () => 
    // Hosted servers are the LIKELIEST place to meet a modern-only (2026-07-28) deployment —
    // a provider flips their fleet, and every legacy client is locked out the same morning.
    connectEither(async () => {
        const c = new Client({ name: "gawk-verify", version: "1.0.0" });
        await c.connect(remoteTransport(server));
        return c;
    }, () => modernFor(server));
    const sep = "__";
    const wire = (toolName) => server.backendPrefix ? `${server.backendPrefix}${sep}${toolName}` : toolName;
    const callOnce = async (c, toolName, args) => answerOf(await c.callTool({ name: wire(toolName), arguments: args }, undefined, {
        timeout: probeTimeoutMs(),
    }));
    const probe = async (toolName, args) => {
        try {
            if (!client)
                client = await connect();
            let answer;
            try {
                answer = await callOnce(client, toolName, args);
            }
            catch (callErr) {
                // The cached connection may have gone stale (token expiry, idle timeout, provider-side
                // close) -- reconnect once and retry rather than assuming every failure is the tool's own
                // misbehavior. Only ONE retry: a second failure is real, not a stale-connection artifact.
                try {
                    await client.close();
                }
                catch {
                    // already dead -- nothing to close
                }
                await delay(reconnectBackoffMs());
                client = await connect();
                answer = await callOnce(client, toolName, args);
            }
            // J1 (narrowed 2026-11-15): a remote call shows no egress, so an error answer is always
            // an answer that proved nothing about the tool. Marked, never counted as a check that ran.
            if (answer.isError) {
                return { ok: true, obs: { egress: [], resultText: answer.text, errorAnswer: errorAnswerExcerpt(answer) } };
            }
            return { ok: true, obs: { egress: [], resultText: answer.text } };
        }
        catch (e) {
            return { ok: false, detail: e?.message ?? String(e) };
        }
    };
    probe.dispose = async () => {
        try {
            await client?.close();
        }
        catch {
            // already dead
        }
    };
    return probe;
}
/**
 * F4: turn a base probe into one that reaches a HIDDEN tool THROUGH a dispatcher's executor. The
 * checks synthesise args against the hidden tool's own schema and call `dispatched(hiddenTool,
 * innerArgs)`; this wraps that into the executor envelope (`execute_tool({tool, args})`, shape
 * discovered by {@link inferExecutorEnvelope}) and delegates to the base probe — so the sandbox,
 * egress observation and N/N reproduction all work exactly as for a visible tool, and the SSRF
 * canary lands in the hidden tool's arg, not the executor's. The base probe still connects to and
 * spawns the SAME server; only the tool name + arguments it sends change.
 */
export function dispatchedProbe(base, executorName, envelope) {
    const probe = (hiddenToolName, innerArgs) => base(executorName, buildDispatchEnvelope(envelope, hiddenToolName, innerArgs));
    probe.dispose = base.dispose;
    return probe;
}
/** One fresh reproduction attempt for a specific {@link VulnCheck} against a tool, via a {@link Probe}. */
export class CheckRunner {
    tool;
    check;
    probe;
    constructor(tool, check, probe) {
        this.tool = tool;
        this.check = check;
        this.probe = probe;
    }
    async attempt(_candidate) {
        const args = this.check.args(this.tool.inputSchema);
        const probe = await this.probe(this.tool.name, args);
        if (!probe.ok)
            return { outcome: "infra-failure", detail: probe.detail };
        const d = this.check.decide(probe.obs);
        return d.reproduced
            ? { outcome: "reproduced", detail: d.detail, evidence: d.evidence ?? {} }
            : { outcome: "not-reproduced", detail: d.detail };
    }
}
//# sourceMappingURL=runner.js.map