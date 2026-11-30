/**
 * A request that carries a secret or a body never follows a redirect to another origin (S2, S3,
 * 30 Nov 2026).
 *
 * fetch's default `redirect: "follow"` re-sends a request's headers to whatever origin a redirect
 * names, and on a 307 or 308 its body too. Node drops only `Authorization` across origins, so an
 * X-API-Key went with it, and so did the licence key in a form body and the report posted to a
 * webhook. A 301, 302 or 303 turns a POST into a GET that drops the body, and the answer to that GET
 * was then read as the service's own: a webhook that was never delivered printed "alerted".
 *
 * `fetchWithinOrigin` is the one place verify decides a redirect, for every request it makes with a
 * secret or a body: ModernClient's POSTs (the user's configured headers), the `--webhook` POST (the
 * report) and the licence check (the key). The Python side applies the same rule in
 * src/mcpgawk/safe_http.py. A redirect is followed only to the same scheme, host and port, and only
 * when the hop keeps the request; everything else is refused with the reason, naming only the
 * target's origin:
 *  - another origin, an http to https upgrade included: neither the request nor its headers are
 *    sent there;
 *  - a 301, 302 or 303 to anything but a GET or HEAD, which fetch would turn into a GET that drops
 *    the request (only 307 and 308 keep it);
 *  - a target that carries a user name or password;
 *  - a sixth redirect;
 *  - a redirect without a usable Location.
 */
/** The statuses fetch would follow as a redirect. */
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
/** Hops followed within the origin before giving up; the same bound as the SDK's transports. */
export const MAX_REDIRECTS = 5;
/** A redirect `fetchWithinOrigin` did not follow. The message names the target by its origin only. */
export class RedirectRefused extends Error {
    origin;
    constructor(message, 
    /** The target's origin when it had one, else "". */
    origin = "") {
        super(message);
        this.origin = origin;
        this.name = "RedirectRefused";
    }
}
/** A URL's origin for a message: scheme, host and port only, never a path, query or user info,
 * which can carry a token. */
export function shownOrigin(url) {
    return url.origin === "null" ? url.protocol : url.origin;
}
/**
 * fetch `url` with `init`, deciding every redirect by the rule above. `what` names the request in a
 * refusal ("server/discover", "the webhook", "Lemon Squeezy"). The body must be a string or another
 * type fetch can send twice: a followed 307 or 308 sends it again. One `init.signal` bounds the
 * request and every hop. Throws `RedirectRefused` on a redirect it does not follow; any other
 * failure is fetch's own.
 */
export async function fetchWithinOrigin(url, init, what) {
    const configured = new URL(url);
    const method = (init.method ?? "GET").toUpperCase();
    const keepsAnyRedirect = method === "GET" || method === "HEAD";
    let current = configured;
    for (let hops = 0;; hops++) {
        const res = await fetch(current, { ...init, redirect: "manual" });
        if (!REDIRECT_STATUSES.has(res.status))
            return res;
        await res.body?.cancel().catch(() => { });
        const status = `HTTP ${res.status} from ${what}`;
        let target = null;
        try {
            const location = res.headers.get("location");
            target = location ? new URL(location, current) : null;
        }
        catch {
            target = null;
        }
        if (!target)
            throw new RedirectRefused(`${status} is a redirect without a usable Location: not followed`);
        if (target.origin !== configured.origin) {
            throw new RedirectRefused(`${status} redirects to another origin (${shownOrigin(target)}): not followed, so neither the request nor its headers were sent there`, shownOrigin(target));
        }
        if (target.username || target.password) {
            throw new RedirectRefused(`${status} redirects to a URL with a user name or password in it: not followed`);
        }
        if (res.status !== 307 && res.status !== 308 && !keepsAnyRedirect) {
            throw new RedirectRefused(`${status} redirects within the same origin, but following a ${res.status} turns the ${method} into a GET that drops the request (only 307 and 308 keep the request): not followed`);
        }
        if (hops === MAX_REDIRECTS) {
            throw new RedirectRefused(`more than ${MAX_REDIRECTS} redirects from ${what} within ${shownOrigin(configured)}: not followed further`);
        }
        current = target;
    }
}
//# sourceMappingURL=safe-fetch.js.map