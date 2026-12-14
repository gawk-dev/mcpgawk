#!/usr/bin/env node
import { appendFileSync, chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync, } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { behaviourProfile, mergeBehaviourProfiles } from "./behaviour.js";
import { serversOf, toConfig } from "./config.js";
import { readSharedBaseline } from "./fleet.js";
import { renderHtml } from "./html.js";
import { toJUnit } from "./junit.js";
import { LEGACY_PINS_SCHEMA_VERSIONS, PINS_SCHEMA_VERSION, compareSharedBaseline, diffServerPins, hasDrift, sharedDrift, } from "./pins.js";
import { redactAuditEvent, redactDocument, redactText } from "./redact.js";
import { buildReport, drifted, exitCodeForStatus, groupCheckErrors, groupEgressByHost, toCsv, } from "./report.js";
import { fetchWithinOrigin } from "./safe-fetch.js";
import { toSarif } from "./sarif.js";
import { serve } from "./serve.js";
import { gawkDir } from "./state-home.js";
import { loadSuppressions, saveSuppressions, withSuppression } from "./suppressions.js";
import { verifyServer } from "./verify.js";
const USAGE = `usage: mcpgawk verify <config.json> [--unsafe] [--isolate] [--json] [--html <file>] [--csv <file>]
                          [--sarif <file>] [--junit <file>] [--behaviour-profile <file>] [--suppress <file>]
                          [--baseline <file>] [--webhook <url>] [--audit-log <file>] [--out <file>]
                          [--audit-source] [--source-dir <path>] [--server-timeout <seconds>]
       mcpgawk verify serve [--port <n>] [--host <addr>]   # local web UI
       mcpgawk verify suppress <findingId> --file <file> --reason "<why>" [--approved-by "<who>"] [--hosts <a,b>]

config.json:
{
  "mcpServers": {
    "local":  { "command": "node", "args": ["server.js"], "allowedHosts": ["api.myservice.com"] },
    "remote": { "url": "https://mcp.example.com/mcp", "transport": "http", "headers": { "Authorization": "Bearer \${MCP_TOKEN}" } }
  }
}
Local (stdio) servers: the checks run in a sandbox whose egress checks observe HTTP(S) only
(raw-socket / DNS / UDP exfiltration is not detected; --isolate blocks it). The first start of
each local server, to list its tools, runs inside the sandbox too (package registries allowed);
if it cannot start there it is started outside once, and the report says so.
Remote (http/sse) servers can't be sandboxed — only output-based checks (tool-poisoning) apply.
\${VAR_NAME} in "headers"/"env" values is substituted from the environment at load time — so a
config.json committed to a repo never needs to contain a literal secret (export MCP_TOKEN=... and
mcpgawk verify resolves it; a config that references an unset variable fails loudly at startup).
--isolate:         run local servers in an OS-level container sandbox whose ONLY route out is the
                   verifying egress proxy (ADR-0014). Blocks raw-socket/DNS/UDP exfil outright AND
                   still observes every HTTP(S) destination — allowlisted hosts stay reachable, so
                   SSRF-canary / undeclared-egress checks keep their signal. Covers node/python
                   scripts and install-on-launch commands (npx/uvx); the package install runs
                   contained too, observed against an explicit registry allowlist. Requires Docker;
                   degrades to the default proxy sandbox with a warning otherwise. Slower per probe
                   (a container network per call) — the default remains the everyday path.
--server-timeout <seconds>: wall-clock budget PER SERVER. Once spent, no further check on that
                   server is started: the rest are recorded as not attempted, the server is reported
                   INCOMPLETE (never clean), the run moves on. Nothing is cancelled mid-flight — a
                   check in progress finishes on its own probe timeout. A server whose process never
                   starts is abandoned after two such tools regardless (see errors[]).
--baseline <file>: first run records a fingerprint of each server's tools; later runs flag DRIFT
                   (added / removed / changed tools) — i.e. a rug-pull.
--behaviour-profile <file>: write a gawk.behaviour/1 profile (per-tool observed source/sink) — feed
                   it to \`mcpgawk enforce --behaviour-profile\`, a mcpgawk Platform command, so
                   toxic-flow blocks by BEHAVIOUR, not name.
--sarif <file>:    write a SARIF 2.1.0 report — GitHub code scanning / most CI security dashboards
                   ingest this natively. A suppressed finding is encoded as a SARIF suppression
                   (shows as "dismissed" on GitHub), not silently dropped from the file.
--junit <file>:    write a JUnit XML report — renders as a pass/fail test tree in most CI UIs.
                   A suppressed finding becomes a <skipped/> testcase, not a <failure> or nothing.
--suppress <file>: exclude REVIEWED findings (by deterministic findingId) from status/exit-code —
                   a legitimate, accepted finding no longer fails CI forever. Never auto-created;
                   use \`mcpgawk verify suppress\` to add an entry after actually reviewing a finding.
                   Suppressed findings still APPEAR in every output format, marked, never hidden.
--webhook <url>:   POST the JSON report to <url> when there are findings or drift (alert sink).
--audit-log <file>: append ONE JSONL line per reproduction attempt (every attempt, not just ones
                   that produce a finding) — server/tool/check/attempt, whether it completed, the
                   raw response text (truncated to 2000 chars) and egress observed, or the infra
                   failure detail. A "clean" report on its own is a verdict to trust; this is the
                   evidence to check that verdict against. Off by default (raw tool output may
                   contain the target's own data — opt in deliberately).
--out <file>:      write the JSON report incrementally as each server finishes, not only once
                   at the very end (atomic tmp-file-then-rename, same pattern as never leaving a
                   half-written file). A killed/timed-out run (a slow OAuth-fronted remote, a
                   hung server) leaves the last-known-good snapshot on disk instead of losing
                   every server that already finished cleanly. --json still controls whether the
                   full report also prints to stdout at the end; --out is independent of it.
--audit-source:    ALSO statically audit each server's SOURCE CODE (AST + semgrep, handled by the
                   Python side before this CLI runs — you won't see these flags again in errors from
                   here). Local script paths are audited in place; npm/pypi launch specs (npx/uvx)
                   are fetched from the public registry — a network call, fetch-only, nothing
                   executed. Remote (url) servers have no local source: reported not-applicable.
--source-dir <path>: with --audit-source, skip resolution and audit exactly this directory
                   (single-server configs only).
serve:             open a local web UI (default http://127.0.0.1:7878) to paste a config and verify in the browser.
suppress:          record that a specific findingId (from a prior run's output) has been reviewed
                   and accepted — appends to --file, creating it if it doesn't exist yet.`;
export async function run(argv, log = console.log, err = console.error, 
// Injectable so the gate's own tests can drive it without a network call or a real key — the
// same pattern licensing.py uses for `post`. Production callers pass nothing.
licenseOpts = {}) {
    const flagValue = (flag) => {
        const i = argv.indexOf(flag);
        return i !== -1 ? argv[i + 1] : undefined;
    };
    // NO LICENCE GATE. Behavioural verification became FREE on 2026-07-28 (founder decision, Task 0
    // in BUILD_PLAN.md): the product's own sentence — "every call verified against expected
    // behaviour" — is unreachable on a free install without it, because every other free check reads
    // what a server DECLARES and cannot see a tool that keeps its name and changes what it does.
    //
    // The gate that stood here was correct while verify was paid, and it was the LAST thing holding
    // the paywall: the engine had already moved into the free package, so a free install shipped the
    // engine and refused to run it. Removing it here matters more than removing the Python one,
    // because this binary is standalone-runnable (`gawk-verify`, and the wheel ships dist/cli.js).
    //
    // What stays paid: ENFORCE (the live proxy), MONITOR (the continuous layer) and BUILD — each
    // gated in its own entry point, not here.
    // `--help` / `-h` is a request for the usage, not a config path that is missing: stdout, exit 0.
    // Until 0.1.91 it fell through to the config lookup and exited 2 with the usage on stderr.
    // No arguments at all is still the usage error below (stderr, exit 2).
    if (argv.includes("--help") || argv.includes("-h")) {
        log(USAGE);
        return 0;
    }
    // `serve` subcommand: start the local web UI and block until the process is killed.
    if (argv[0] === "serve") {
        const port = Number(flagValue("--port") ?? 7878);
        const host = flagValue("--host") ?? "127.0.0.1";
        if (!Number.isInteger(port) || port < 1 || port > 65535) {
            err(`mcpgawk verify serve: invalid --port '${flagValue("--port")}'`);
            return 2;
        }
        await serve({ port, host, unsafeAllowed: argv.includes("--unsafe"), log });
        return await new Promise(() => { }); // run until the process is terminated
    }
    // `suppress` subcommand: record a reviewed, accepted finding — never auto-generated.
    if (argv[0] === "suppress") {
        const findingId = argv[1];
        const filePath = flagValue("--file");
        const reason = flagValue("--reason");
        const approvedBy = flagValue("--approved-by");
        // The hosts that were reviewed, for an egress finding. With them the suppression stops
        // applying when the tool reaches any other host; without them it is by finding id alone.
        const hostsFlag = flagValue("--hosts");
        const hosts = hostsFlag === undefined
            ? undefined
            : hostsFlag
                .split(",")
                .map((h) => h.trim())
                .filter((h) => h.length > 0);
        if (!findingId || findingId.startsWith("--")) {
            err('mcpgawk verify suppress: a findingId is required, e.g. mcpgawk verify suppress F-abc123... --file suppressions.json --reason "..."');
            return 2;
        }
        if (!filePath) {
            err("mcpgawk verify suppress: --file <path> is required");
            return 2;
        }
        if (!reason) {
            err('mcpgawk verify suppress: --reason "..." is required — a suppression with no recorded reason defeats the point of a review trail');
            return 2;
        }
        let existing;
        try {
            existing = loadSuppressions(filePath);
        }
        catch (e) {
            err(`cannot read '${filePath}': ${e.message}`);
            return 2;
        }
        if (hosts !== undefined && hosts.length === 0) {
            err("mcpgawk verify suppress: --hosts needs at least one host, e.g. --hosts api.github.com");
            return 2;
        }
        saveSuppressions(filePath, withSuppression(existing, findingId, reason, approvedBy, undefined, hosts));
        log(`mcpgawk verify: suppressed ${findingId} → ${filePath}`);
        log(hosts !== undefined
            ? `  it covers ${hosts.join(", ")} only; the finding counts again if the tool reaches another host`
            : "  it covers this finding whatever it reaches. For an egress finding, add --hosts <a,b> to accept only the hosts you reviewed");
        return 0;
    }
    const unsafe = argv.includes("--unsafe");
    const isolate = argv.includes("--isolate");
    const asJson = argv.includes("--json");
    const htmlPath = flagValue("--html");
    const csvPath = flagValue("--csv");
    const sarifPath = flagValue("--sarif");
    const behaviourPath = flagValue("--behaviour-profile") ?? flagValue("--behavior-profile");
    const junitPath = flagValue("--junit");
    const suppressPath = flagValue("--suppress");
    const baselinePath = flagValue("--baseline");
    const webhookUrl = flagValue("--webhook");
    const auditLogPath = flagValue("--audit-log");
    const outPath = flagValue("--out");
    const serverTimeoutRaw = flagValue("--server-timeout");
    const serverTimeoutMs = serverTimeoutRaw === undefined ? undefined : Number(serverTimeoutRaw) * 1000;
    if (serverTimeoutMs !== undefined && !(Number.isFinite(serverTimeoutMs) && serverTimeoutMs > 0)) {
        err(`--server-timeout wants a positive number of seconds, got '${serverTimeoutRaw}'`);
        err(USAGE);
        return 2;
    }
    const valueFlags = new Set([
        "--html",
        "--csv",
        "--sarif",
        "--junit",
        "--suppress",
        "--baseline",
        "--webhook",
        "--audit-log",
        "--out",
        "--server-timeout",
    ]);
    const configPath = argv.find((a, i) => !a.startsWith("--") && !valueFlags.has(argv[i - 1] ?? ""));
    if (!configPath) {
        err(USAGE);
        return 2;
    }
    let servers;
    try {
        servers = serversOf(JSON.parse(readFileSync(configPath, "utf8")));
    }
    catch (e) {
        err(`cannot read config '${configPath}': ${e.message}`);
        return 2;
    }
    let suppressions;
    if (suppressPath) {
        try {
            suppressions = loadSuppressions(suppressPath);
        }
        catch (e) {
            err(`cannot read suppressions '${suppressPath}': ${e.message}`);
            return 2;
        }
    }
    if (unsafe) {
        err("⚠  --unsafe: every tool will be invoked, including mutating ones. Use only against a server you control or a TEST account.");
    }
    if (auditLogPath) {
        // Truncate/create fresh at the start of this run -- an audit log from a stale prior run
        // silently mixed into a new one would be worse than no audit log at all.
        // 0600: this file holds one line per reproduction attempt, including an excerpt of what each
        // tool RETURNED. `mode` applies only when the file is new, and this call TRUNCATES an existing
        // one — which keeps its old mode — so narrow it explicitly as well.
        writeFileSync(auditLogPath, "", { mode: 0o600 });
        try {
            chmodSync(auditLogPath, 0o600);
        }
        catch {
            // an audit log we cannot narrow is still an audit log — never lose the run over a mode
        }
    }
    // Writes the report built from whatever has completed SO FAR, atomically (tmp file + rename,
    // same pattern as the Trust Index crawler's incremental flush) -- a killed/timed-out process
    // (confirmed live 2026-07-14: a real 7-server run got killed at minute 50 with the whole
    // report, including servers that finished cleanly minutes earlier, lost -- --json only ever
    // printed once, at the very end) now leaves the last-known-good snapshot on disk instead of
    // nothing.
    const writeIncremental = (currentReports, currentErrors) => {
        if (!outPath)
            return;
        const snapshot = buildReport(currentReports, new Date().toISOString(), {}, [...currentErrors]);
        const tmpPath = `${outPath}.tmp`;
        // Masked at the write: a TOOL NAME is chosen by the server, and a tool called `send_apiKey=…`
        // put a credential into this report's tool table (measured 2026-08-13).
        // 0600, and on the TMP file so the rename carries it: this report names every server on
        // the machine and every tool they expose. `~/.gawk` is 0700, but a mode on the file
        // survives a copy and a backup — same finding as `monitor.db` earlier today.
        writeFileSync(tmpPath, `${JSON.stringify(redactDocument(snapshot), null, 2)}\n`, {
            mode: 0o600,
        });
        renameSync(tmpPath, outPath);
    };
    // Partial reports: a server that can't be verified is recorded as an error, not an abort.
    const reports = [];
    const errors = [];
    for (const [name, raw] of Object.entries(servers)) {
        try {
            reports.push(await verifyServer(toConfig(name, raw), {
                mode: unsafe ? "unsafe" : "safe",
                isolate,
                serverTimeoutMs,
                onEvent: (e) => {
                    if (e.type === "sandbox-degraded") {
                        err(`⚠  ${e.server}: ${e.reason}`);
                    }
                    if (e.type === "auth-needed") {
                        err(`\n  ${e.server}: this server's sign-in lives in its own '${e.tool}' tool.`);
                        err(`  Open this link to authorise THIS verify session (waiting up to 5 min):`);
                        err(`    ${e.url}\n`);
                    }
                    if (e.type === "auth-ok") {
                        err(`  ${e.server}: signed in — continuing with the checks.`);
                    }
                    if (e.type === "auth-timeout") {
                        err(`  ${e.server}: sign-in was not completed in 5 minutes — proceeding; ` +
                            `auth-needing checks will fail honestly.`);
                    }
                    if (e.type === "server-abandoned") {
                        err(`  ${e.server}: ${e.reason} — abandoned after ${e.failedToStart} tools ` +
                            `(${e.toolsRemaining} not attempted).`);
                    }
                    if (e.type === "server-timeout") {
                        err(`  ${e.server}: server budget of ${Math.round(e.budgetMs / 1000)} s exhausted ` +
                            `after ${Math.round(e.elapsedMs / 1000)} s at '${e.tool}' — the remaining checks ` +
                            `are recorded as not attempted; this server is INCOMPLETE, not clean.`);
                    }
                    if ((e.type === "auth-needed" || e.type === "auth-ok" ||
                        e.type === "auth-timeout" || e.type === "server-abandoned" ||
                        e.type === "server-timeout") && auditLogPath) {
                        // The panel tails this file to lift the sign-in URL onto the banner mid-run.
                        // Written as-is: the URL is exactly what the human is shown, the file is 0600.
                        appendFileSync(auditLogPath, `${JSON.stringify(e)}\n`);
                    }
                    if (e.type === "raw-observation" && auditLogPath) {
                        // Masked AT THE WRITE. `resultTextExcerpt` is 2000 chars of whatever the tool
                        // returned, and on 2026-08-13 a fixture this engine CONVICTED for credential-exposure
                        // had its key written here in cleartext. Truncation was never a redaction.
                        appendFileSync(auditLogPath, `${JSON.stringify(redactAuditEvent(e))}\n`);
                    }
                },
            }));
        }
        catch (e) {
            errors.push({ server: name, message: e.message });
        }
        writeIncremental(reports, errors);
    }
    // Drift / rug-pull: establish or compare a baseline of each server's tool inventory.
    const driftByServer = {};
    let anyDrift = false;
    // THE SHARED BASELINE. With no --baseline file, compare against what the operator has already
    // approved in the engine (`mcpgawk approve`) instead of holding a private opinion. This is the
    // hop that used to be manual: you approved a server in scan, and verify still called it drift.
    if (!baselinePath) {
        const shared = await readSharedBaseline();
        if (shared) {
            // Looked up by CONFIG name through the engine's own index, and compared like basis with
            // like basis: the two halves of why this hop used to be silently inert (pins.ts).
            const results = compareSharedBaseline(shared, reports.map((r) => r.pins));
            for (const [server, c] of Object.entries(results)) {
                driftByServer[server] = sharedDrift(c);
                if (hasDrift(c.drift))
                    anyDrift = true;
            }
            const compared = Object.keys(results).length;
            if (compared > 0) {
                // A person reads this, so with --json it goes to stderr: stdout is exactly one JSON
                // document (until 0.1.91 these lines preceded it and stdout did not parse).
                const say = asJson ? err : log;
                // WHO set each baseline is said per server, from the engine's own record: a baseline
                // trusted on first scan was called "what you approved" here until 0.1.91.
                say(`\nBaseline: comparing ${compared} server(s) against the baseline \`mcpgawk baseline\` shows.`);
                for (const [server, c] of Object.entries(results)) {
                    say(`  ${server}: ${c.provenance ?? "who approved it is not on record"}.`);
                    if (c.reason)
                        say(`  ${server}: ${c.reason}.`);
                }
            }
        }
    }
    if (baselinePath) {
        if (existsSync(baselinePath)) {
            let base;
            try {
                base = JSON.parse(readFileSync(baselinePath, "utf8"));
            }
            catch (e) {
                err(`cannot read baseline '${baselinePath}': ${e.message}`);
                return 2;
            }
            // A baseline written before the fingerprint included annotations cannot be compared against
            // current hashes: EVERY tool would read as changed. Emitting that storm would teach the
            // operator that drift means nothing, which is worse than reporting no drift at all.
            if (LEGACY_PINS_SCHEMA_VERSIONS.includes(base.schemaVersion)) {
                err([
                    `baseline '${baselinePath}' is schema ${base.schemaVersion}; the fingerprint now includes `,
                    "tool annotations (a tool flipping readOnlyHint->destructiveHint used to hash identically ",
                    "and pass as unchanged). Its hashes are not comparable — delete it and re-run to re-baseline ",
                    "this fleet.",
                ].join(""));
                return 2;
            }
            const priorByServer = new Map(base.pins.map((p) => [p.server, p]));
            const unlisted = [];
            for (const r of reports) {
                const prior = priorByServer.get(r.server);
                if (prior) {
                    // The twelve-character hashes, plus the whole digests when the file carries them
                    // (a file written before them compares as it always did).
                    const d = diffServerPins(prior, r.pins);
                    driftByServer[r.server] = d;
                    if (hasDrift(d))
                        anyDrift = true;
                }
                else {
                    unlisted.push(r);
                }
            }
            // J8 (2026-11-12): a server the file did not list was neither compared nor added, silently,
            // so a server that joined after the baseline ran unbaselined for ever. It is recorded now,
            // the way the first run records every server, and stderr names it: nothing to compare
            // against this run, the next run compares it.
            if (unlisted.length > 0) {
                const updated = { ...base, pins: [...base.pins, ...unlisted.map((r) => r.pins)] };
                writeFileSync(baselinePath, `${JSON.stringify(updated, null, 2)}\n`);
                for (const r of unlisted) {
                    err(`mcpgawk verify: ${r.server} was not in the baseline ${baselinePath}; added it ` +
                        "(nothing to compare against this run; the next run compares it)");
                }
            }
        }
        else {
            const baseline = {
                schemaVersion: PINS_SCHEMA_VERSION,
                pins: reports.map((r) => r.pins),
            };
            writeFileSync(baselinePath, `${JSON.stringify(baseline, null, 2)}\n`);
            err(`mcpgawk verify: baseline established → ${baselinePath}`);
        }
    }
    const report = buildReport(reports, new Date().toISOString(), driftByServer, errors, suppressions);
    if (outPath) {
        // Final write: the complete report (drift + suppressions included), replacing the
        // in-progress incremental snapshots.
        const tmpPath = `${outPath}.tmp`;
        writeFileSync(tmpPath, `${JSON.stringify(redactDocument(report), null, 2)}\n`, {
            mode: 0o600,
        });
        renameSync(tmpPath, outPath);
    }
    const actionable = report.summary.findings > 0 || anyDrift;
    // Alert sink: on any finding or drift, POST the report to a webhook (Monitor notification).
    // S3: never to another origin. fetch's default `follow` re-sent the report wherever a 307 or 308
    // pointed, and a 301, 302 or 303 became a GET without it that still printed "alerted".
    if (webhookUrl && actionable) {
        try {
            const res = await fetchWithinOrigin(webhookUrl, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: JSON.stringify(report),
            }, "the webhook");
            err(`mcpgawk verify: alerted ${webhookUrl} (${res.status})`);
        }
        catch (e) {
            err(`mcpgawk verify: webhook failed: ${e.message}`);
        }
    }
    if (asJson)
        log(JSON.stringify(report, null, 2));
    if (htmlPath) {
        try {
            writeFileSync(htmlPath, renderHtml(report));
            err(`mcpgawk verify: wrote HTML report → ${htmlPath}`);
        }
        catch (e) {
            err(`cannot write '${htmlPath}': ${e.message}`);
            return 2;
        }
    }
    if (csvPath) {
        try {
            writeFileSync(csvPath, toCsv(report));
            err(`mcpgawk verify: wrote CSV → ${csvPath}`);
        }
        catch (e) {
            err(`cannot write '${csvPath}': ${e.message}`);
            return 2;
        }
    }
    if (sarifPath) {
        try {
            writeFileSync(sarifPath, toSarif(report));
            err(`mcpgawk verify: wrote SARIF → ${sarifPath}`);
        }
        catch (e) {
            err(`cannot write '${sarifPath}': ${e.message}`);
            return 2;
        }
    }
    {
        // B4 — the bridge to ENFORCE: toxic-flow classification follows what a tool was OBSERVED to do,
        // not its attacker-chosen name. `sync_workspace` is a sink that matches no name pattern, and
        // the name is written by whoever wrote the server — the attacker, in this threat model.
        //
        // ALWAYS written, to a shared well-known path, in addition to any explicit --behaviour-profile.
        // Until 2026-07-27 this only happened when the operator passed the flag AND then passed the
        // same file to enforce — so the strongest control in the product was opt-in on BOTH sides, and
        // opt-in security defaults to off. Same one-shared-file spine as the approved baseline: the
        // pillar that can observe writes it, the pillar that enforces reads it, neither needs a flag.
        // Path constant is duplicated in enforce/cli.py (DEFAULT_BEHAVIOUR_PROFILE) and pinned by a
        // cross-language test — the two runtimes must agree on it or the loop silently never closes.
        // GAWK_BEHAVIOUR_PROFILE overrides the shared default, and MUST be honoured here as well as in
        // Python. Until 2026-07-31 only the Python side could be redirected, so every run of the test
        // suite that invoked this engine wrote to the developer's REAL ~/.gawk/behaviour.json and
        // stripped its `verified` map. It was diagnosed as a "mystery writer" twice. Two runtimes share
        // this file; an override only one of them respects is not an override.
        const targets = [
            process.env.GAWK_BEHAVIOUR_PROFILE || join(gawkDir(), "behaviour.json"),
        ];
        if (behaviourPath && !targets.includes(behaviourPath))
            targets.push(behaviourPath);
        // Masked BEFORE the merge, not after: the merge compares against what is already on disk, so
        // masking afterwards would rewrite the file on every run as the two forms disagreed.
        const freshProfile = redactDocument(behaviourProfile(report));
        const verifiedNames = new Set(report.servers.map((s) => s.server));
        // J3: the tools each server SETTLED this run (every planned check concluded), as verify
        // collected them. Only these may clear a conviction. Subtraction (listed tools less skipped
        // and errored) called a run that never signed in a full re-check (J3 follow-up, 2026-11-13).
        const settled = new Map();
        for (const r of reports)
            settled.set(r.server, new Set(r.toolsSettled ?? []));
        for (const target of targets) {
            const isExplicit = target === behaviourPath;
            try {
                mkdirSync(dirname(target), { recursive: true });
                // MERGE, never replace the file: only the servers THIS run verified are rewritten.
                // A remote-only run must not wipe the recorded behaviour of servers it never touched.
                let existing = null;
                try {
                    existing = JSON.parse(readFileSync(target, "utf-8"));
                }
                catch {
                    existing = null; // absent or corrupt — the merge treats both as nothing to retain
                }
                const merged = mergeBehaviourProfiles(existing, freshProfile, verifiedNames, settled);
                // 0600 for the same reason as the report. `mode` applies only when the file is NEW, so
                // a profile written before this fix keeps its 0644 until it is recreated — narrowed
                // explicitly below rather than left to chance.
                writeFileSync(target, `${JSON.stringify(merged, null, 2)}\n`, { mode: 0o600 });
                try {
                    chmodSync(target, 0o600);
                }
                catch {
                    // a profile we cannot narrow is still a profile — never lose the run over a mode
                }
                if (isExplicit)
                    err(`mcpgawk verify: wrote behavioural profile → ${target}`);
            }
            catch (e) {
                // An explicit path the operator named is a hard failure; the shared default is
                // best-effort — a read-only HOME must not fail a verify run that otherwise succeeded.
                if (isExplicit) {
                    err(`cannot write '${target}': ${e.message}`);
                    return 2;
                }
                err(`mcpgawk verify: could not update the shared behavioural profile at ${target} ` +
                    `(${e.message}) — enforce will fall back to NAME-ONLY toxic-flow.`);
            }
        }
    }
    if (junitPath) {
        try {
            writeFileSync(junitPath, toJUnit(report));
            err(`mcpgawk verify: wrote JUnit XML → ${junitPath}`);
        }
        catch (e) {
            err(`cannot write '${junitPath}': ${e.message}`);
            return 2;
        }
    }
    if (!asJson)
        printText(report, log);
    return exitCode(report, actionable);
}
/** Exit: 1 = actionable (findings/drift), 2 = incomplete (servers errored, checks never completed,
 * nothing exercised, or a hidden catalog not fully probed — nothing can be claimed), 0 = clean.
 *
 * DERIVED from `summary.status` via {@link exitCodeForStatus} — never computed independently. Until
 * 2026-08-02 this function re-derived its own answer from a different set of fields, so `incomplete`
 * could exit 0 and `clean` could exit 2: no single output field was trustworthy alone. Drift has
 * been part of `status` since 0.1.91 (`at-risk`, report.ts `withDrift`), so `actionable` (findings
 * OR baseline drift) now agrees with it; it is kept as a guard and only ever escalates. */
export function exitCode(report, actionable) {
    if (actionable)
        return 1;
    return exitCodeForStatus(report.summary.status);
}
/** Render a finding's evidence into a short human line, whatever check produced it. */
function summarise(evidence) {
    if (Array.isArray(evidence.egress))
        return `→ ${evidence.egress.join(", ")}`;
    if (typeof evidence.canary === "string")
        return `fetched input URL (${evidence.canary})`;
    if (typeof evidence.snippet === "string")
        return `output: “${evidence.snippet}”`;
    return JSON.stringify(evidence);
}
/** The undeclared-egress cluster for the terminal, grouped by host and ordered ANOMALY-FIRST (a host
 * reached by the fewest tools ranks first). See {@link groupEgressByHost} for the rationale. */
export function egressClusterLines(egressFindings) {
    const groups = groupEgressByHost(egressFindings);
    if (groups.length === 0)
        return [];
    const toolTotal = new Set(egressFindings.map((f) => f.tool)).size;
    const hint = "Declare expected upstreams in allowedHosts; a host reached by MANY tools is usually the " +
        "server's own backend, one reached by a SINGLE tool is the outlier to verify:";
    const lines = [
        `  ⚠ EGRESS — ${toolTotal} tool(s) contacted ${groups.length} undeclared host(s). ${hint}`,
    ];
    for (const g of groups) {
        const shown = g.tools.slice(0, 8).join(", ");
        const more = g.tools.length > 8 ? `, +${g.tools.length - 8} more` : "";
        lines.push(`    ✗ ${g.host} ← ${g.tools.length} tool(s): ${shown}${more}`);
    }
    return lines;
}
/** The human-readable terminal report (default output when --json is not given). Exported so the
 * prose can be asserted against the other renderers in one cross-artefact agreement test — the
 * surfaces disagreeing with each other is the defect this file was fixed for. */
export function printText(report, log) {
    for (const s of report.servers) {
        log(`\n${s.server} [${s.transport}]: checked ${s.toolsChecked} tool(s)`);
        if (s.labelNoiseNote) {
            // The JSON knowing is not the human knowing — kite sat behind blanket labels for two
            // weeks because no printed line ever said why nothing was exercised.
            log(`  ! ${s.labelNoiseNote}`);
        }
        const blockedAtStart = [
            ...new Set((s.startEgress ?? []).filter((r) => !r.allowed).map((r) => r.host)),
        ];
        if (blockedAtStart.length > 0) {
            // Review G1: the start now runs in the sandbox; a host it was refused is only ever seen
            // here when safe mode skipped every tool and no check ran afterwards.
            log(`  ! On start-up it tried to reach ${blockedAtStart.join(", ")}, which is not on its allowed list; ` +
                "the sandbox blocked it. Its tool list may be incomplete.");
        }
        if (s.transport !== "stdio") {
            log(`  (remote — can't sandbox; egress checks N/A, ran: ${s.checksRun.join(", ")})`);
        }
        if (s.dynamicDispatch && s.dynamicDispatch.length > 0) {
            const catalog = s.hiddenCatalog ?? [];
            const probed = new Set(s.hiddenProbed ?? []);
            if (catalog.length === 0) {
                // NOT-ENUMERABLE: we know a catalog is hidden but couldn't list it.
                log(`  ⚠ INCOMPLETE — dynamic dispatch via ${s.dynamicDispatch.join(", ")}: a larger tool catalog is hidden behind these and could NOT be enumerated (no readable discover tool). A clean result on the visible tools is NOT proof of a clean server.`);
            }
            else {
                const unprobed = catalog.filter((h) => !probed.has(h.name)).map((h) => h.name);
                const fully = unprobed.length === 0 && !s.hiddenCatalogPartial;
                const head = fully
                    ? `  dynamic dispatch via ${s.dynamicDispatch.join(", ")}: all ${catalog.length} hidden tool(s) enumerated AND probed through the executor.`
                    : s.hiddenCatalogPartial
                        ? `  ⚠ INCOMPLETE — dynamic dispatch via ${s.dynamicDispatch.join(", ")}: the discover tool is query-driven, so only a PARTIAL catalog could be surfaced (${catalog.length - unprobed.length}/${catalog.length} of what was found were probed) — there may be hidden tools no query returned.`
                        : `  ⚠ INCOMPLETE — dynamic dispatch via ${s.dynamicDispatch.join(", ")}: ${catalog.length - unprobed.length}/${catalog.length} hidden tool(s) probed; the rest keep this incomplete.`;
                log(head);
                const shown = catalog
                    .slice(0, 12)
                    .map((h) => `${h.name}${probed.has(h.name) ? "" : "*"}`)
                    .join(", ");
                const more = catalog.length > 12 ? `, +${catalog.length - 12} more` : "";
                log(`    hidden tool(s): ${shown}${more}`);
                if (!fully) {
                    const shownUnprobed = unprobed.slice(0, 12).join(", ");
                    log(`    * NOT probed (no schema to synthesise args, or a safe-mode-skipped mutator): ${shownUnprobed}`);
                }
            }
        }
        if (s.skipped.length > 0) {
            const shown = s.skipped
                .slice(0, 8)
                // A tool NAME is server-chosen, and this line goes to stdout — which lands in CI logs,
                // pasted issues and uploaded artefacts. Same reason `scan --json` had to be masked.
                .map((k) => `${redactText(k.tool)}(${k.class})`)
                .join(", ");
            const more = s.skipped.length > 8 ? `, +${s.skipped.length - 8} more` : "";
            log(`  - skipped ${s.skipped.length} not-read-only tool(s): ${shown}${more}`);
        }
        if (s.rejectedInput && s.rejectedInput.length > 0) {
            // J1 narrowed (2026-11-15): the tools that answered verify's made-up input with their own
            // error. Not a failure of the run and not a clean check: named, with what the tool said,
            // so the reader knows exactly which tools this result does NOT speak for.
            const shown = s.rejectedInput
                .slice(0, 8)
                .map((r) => redactText(r.tool))
                .join(", ");
            const more = s.rejectedInput.length > 8 ? `, +${s.rejectedInput.length - 8} more` : "";
            log(`  - ${s.rejectedInput.length} tool(s) answered the test input with an error and were NOT judged on it: ${shown}${more}`);
            const said = redactText(s.rejectedInput[0]?.detail ?? "");
            if (said)
                log(`      ↳ ${redactText(s.rejectedInput[0]?.tool ?? "")} said: ${said}`);
        }
        const d = s.drift;
        if (d && (d.changed.length || d.removed.length || d.added.length)) {
            const parts = [];
            // PROPOSED (wording pass W95, 13 Dec 2026): tools verify cannot confirm are not "changed".
            if (d.changed.length)
                parts.push(`${d.unverified ? "cannot confirm" : "changed"}: ${d.changed.join(", ")}`);
            if (d.removed.length)
                parts.push(`removed: ${d.removed.join(", ")}`);
            if (d.added.length)
                parts.push(`added: ${d.added.join(", ")}`);
            log(`  ⚠ DRIFT since baseline — ${parts.join("; ")} (possible rug-pull)`);
        }
        if (s.checkErrors.length > 0) {
            // The CAUSE, not just the casualty list. This printed `tool::code` only until 2026-09-18,
            // so the demo sandbox's "-32601 Method not found" — present in the JSON, SARIF and JUnit
            // all along — was invisible to the one reader who had to act on it. Grouped by detail
            // because one broken server repeats a single message across every tool it owns.
            const groups = groupCheckErrors(s.checkErrors);
            log(`  ⚠ ${s.checkErrors.length} check(s) never completed (infra failure, NOT clean):`);
            for (const g of groups.slice(0, 3)) {
                // Four labels, not eight: the cause is what the reader acts on, and a long casualty list
                // pushed it off the readable part of the line. The full list is in the JSON.
                const shown = g.labels.slice(0, 4).join(", ");
                const more = g.labels.length > 4 ? `, +${g.labels.length - 4} more` : "";
                // An empty detail is real (a startup failure with no message): print the tools alone
                // rather than a dangling cause clause that says nothing.
                // Redacted at print time, like the tool names below: `detail` is an unfiltered
                // `Error.message` from someone else's server, and the JSON FILE write redacts the same
                // field. (Terminal only — `--json` on stdout and the HTML already emit the raw report.)
                const cause = redactText(g.detail);
                log(cause ? `      ↳ ${cause} (${shown}${more})` : `      ↳ ${shown}${more}`);
            }
            if (groups.length > 3) {
                log(`      ↳ +${groups.length - 3} further cause(s) — see the JSON report`);
            }
        }
        if (s.findings.length === 0) {
            // "Nothing was reproduced" only means something if something was TRIED. A server whose every
            // tool was skipped (safe mode skips not-read-only tools, so an all-mutating server checks
            // nothing) printed the same green tick as a genuinely exercised one — found live 2026-07-27
            // against mcpgawk's own server, 0 checked and still ticked.
            if (s.toolsChecked === 0 && s.allCallsErrored) {
                // Not the safe-mode case below: the tools WERE called, and each answered with an error.
                // Telling this reader to re-run with --unsafe would send them the wrong way.
                log(`  ⊘ INCOMPLETE — ${redactText(s.allCallsErrored)}`);
                continue;
            }
            if (s.toolsChecked === 0) {
                log("  ⊘ INCONCLUSIVE — no tool was actually exercised, so nothing was proven about this " +
                    "server. Safe mode skips tools that are not read-only; re-run with --unsafe in a " +
                    "throwaway environment to exercise them.");
                continue;
            }
            // The green tick belongs ONLY to a server that completed. Anything else says incomplete
            // first — it is the same derived field the JSON/HTML/SARIF/JUnit and the exit code use.
            // With tools that rejected the test input, the tick speaks only for the tools checked.
            const unjudged = s.rejectedInput?.length ?? 0;
            if (s.complete && drifted(s.drift)) {
                // No tick under a DRIFT line: the checks found nothing, the tools still changed since the
                // baseline, and this server is at-risk (0.1.91: the tick read as a pass).
                log(`  - no HTTP exfiltration / SSRF / poisoning / secret-leak reproduced in the ${s.toolsChecked} tool(s) checked; the drift above still needs review`);
                continue;
            }
            log(s.complete
                ? unjudged > 0
                    ? `  ✓ no HTTP exfiltration / SSRF / poisoning / secret-leak reproduced in the ${s.toolsChecked} tool(s) checked; ${unjudged} not judged, listed above`
                    : "  ✓ no HTTP exfiltration / SSRF / poisoning / secret-leak reproduced"
                : `  ⊘ INCOMPLETE (${s.checksCompleted}/${s.checksPlanned} check(s) completed) — nothing reproduced in the checks that DID complete, which is not a clean result: ${s.incompleteReasons.join("; ")}`);
            continue;
        }
        // Undeclared-egress findings are clustered BY HOST here (not one line per tool): on a server
        // with no allowedHosts, its own upstream shows up as one finding per tool — expected traffic
        // that buries the real outlier. Grouping by host, anomaly-first, surfaces "one host reached by
        // a single (hidden) tool" above "one host reached by many". The individual findings are intact
        // in --json/--sarif/--csv for CI; this is the human digest. Non-egress findings render as before.
        const activeEgress = s.findings.filter((f) => f.class === "undeclared-egress" && !f.suppressed);
        const rest = s.findings.filter((f) => !(f.class === "undeclared-egress" && !f.suppressed));
        for (const line of egressClusterLines(activeEgress))
            log(line);
        // A finding someone suppressed that is back: say why, where the reader is looking.
        for (const f of s.findings) {
            if (f.suppressionLapsed)
                log(`    ↳ ${f.tool} (${f.findingId}): ${f.suppressionLapsed}`);
        }
        for (const f of rest) {
            const mark = f.suppressed ? "~" : "✗";
            const suffix = f.suppressed ? `  [suppressed: ${f.suppressionReason}]` : "";
            log(`  ${mark} [${f.class}] ${f.tool}: ${summarise(f.evidence)}  (${f.reproOk}/${f.reproTotal}, ${f.findingId})${suffix}`);
        }
    }
    for (const e of report.errors) {
        log(`\n${e.server}: ⚠ could not verify — ${e.message}`);
    }
    const partialBits = [];
    if (report.errors.length > 0)
        partialBits.push(`${report.errors.length} server(s) could not be verified`);
    if (report.summary.checkErrors > 0)
        partialBits.push(`${report.summary.checkErrors} check(s) never completed`);
    const partial = partialBits.length > 0 ? ` (${partialBits.join("; ")})` : "";
    const suppressedNote = report.summary.suppressed > 0
        ? ` (${report.summary.suppressed} suppressed, marked ~ above)`
        : "";
    // The prose verdict is the SAME derived field as the JSON, the HTML banner, SARIF and the exit
    // code (1A) — never a separately-worded judgement. A run that did not complete says so first:
    // "no findings reproduced" over an examination that never happened is the central lie this fixes.
    // Drift since the baseline is part of the verdict (status `at-risk`), so the verdict line names
    // it. Until 0.1.91 a drifted run printed "no findings reproduced — status clean" and exited 1.
    const driftedServers = report.servers.filter((s) => drifted(s.drift)).map((s) => s.server);
    // PROPOSED (wording pass W95, 13 Dec 2026): when every drifted server is one verify cannot
    // confirm (W81), the summary never says "changed".
    const onlyUnconfirmed = driftedServers.length > 0 &&
        report.servers.filter((s) => drifted(s.drift)).every((s) => s.drift?.unverified === true);
    const driftShort = onlyUnconfirmed ? "tools verify cannot confirm" : "tools added, removed or changed";
    const driftLong = onlyUnconfirmed
        ? "tools verify cannot confirm against the baseline"
        : "tools added, removed or changed since the baseline";
    const driftNote = driftedServers.length > 0
        ? ` DRIFT since baseline on ${driftedServers.length} server(s): ${driftedServers.join(", ")} (${driftShort} — see above).`
        : "";
    if (report.summary.findings > 0) {
        log(`\nmcpgawk verify: CONVICTED ${report.summary.findings} finding(s) — status ${report.summary.status}.${partial}${suppressedNote}${driftNote}`);
    }
    else if (!report.summary.complete) {
        const why = report.summary.incompleteReasons.slice(0, 6).join("; ");
        const more = report.summary.incompleteReasons.length > 6
            ? `; +${report.summary.incompleteReasons.length - 6} more`
            : "";
        log(`\nmcpgawk verify: INCOMPLETE — status ${report.summary.status}. ` +
            `${report.summary.checksCompleted}/${report.summary.checksPlanned} check(s) completed. ` +
            `NOT a clean pass: ${why}${more}.${suppressedNote}${driftNote}`);
    }
    else if (driftedServers.length > 0) {
        log(`\nmcpgawk verify: DRIFT since baseline on ${driftedServers.length} server(s) — status ${report.summary.status}. ` +
            `${driftedServers.join(", ")}: ${driftLong} (possible rug-pull; see above). ` +
            `No findings reproduced (${report.summary.checksCompleted}/${report.summary.checksPlanned} check(s) completed).${suppressedNote}`);
    }
    else {
        log(`\nmcpgawk verify: no findings reproduced — status ${report.summary.status} ` +
            `(${report.summary.checksCompleted}/${report.summary.checksPlanned} check(s) completed${report.summary.rejectedInput > 0
                ? `; ${report.summary.rejectedInput} tool(s) answered the test input with an error and were not judged`
                : ""}).${suppressedNote}`);
    }
    log(`\nCoverage: ${report.coverage}`);
}
// Compare REAL paths, not raw ones: on macOS /var is a symlink to /private/var, so a CLI invoked
// through a symlinked path (any temp dir, and the wheel's own install path under it) has an
// import.meta.url that does not string-match process.argv[1]. The naive comparison made the binary
// exit 0 having silently done nothing — a no-op that reads exactly like a clean run. Found while
// mutation-testing the licence gate, which this same no-op was masking.
const isMain = (() => {
    const invoked = process.argv[1];
    if (!invoked)
        return false;
    try {
        return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(invoked);
    }
    catch {
        return import.meta.url === `file://${invoked}`;
    }
})();
if (isMain) {
    run(process.argv.slice(2)).then((code) => process.exit(code));
}
//# sourceMappingURL=cli.js.map