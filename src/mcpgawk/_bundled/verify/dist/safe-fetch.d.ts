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
/** Hops followed within the origin before giving up; the same bound as the SDK's transports. */
export declare const MAX_REDIRECTS = 5;
/** A redirect `fetchWithinOrigin` did not follow. The message names the target by its origin only. */
export declare class RedirectRefused extends Error {
    /** The target's origin when it had one, else "". */
    readonly origin: string;
    constructor(message: string, 
    /** The target's origin when it had one, else "". */
    origin?: string);
}
/** A URL's origin for a message: scheme, host and port only, never a path, query or user info,
 * which can carry a token. */
export declare function shownOrigin(url: URL): string;
/**
 * fetch `url` with `init`, deciding every redirect by the rule above. `what` names the request in a
 * refusal ("server/discover", "the webhook", "Lemon Squeezy"). The body must be a string or another
 * type fetch can send twice: a followed 307 or 308 sends it again. One `init.signal` bounds the
 * request and every hop. Throws `RedirectRefused` on a redirect it does not follow; any other
 * failure is fetch's own.
 */
export declare function fetchWithinOrigin(url: string | URL, init: RequestInit, what: string): Promise<Response>;
//# sourceMappingURL=safe-fetch.d.ts.map