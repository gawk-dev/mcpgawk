"""Redaction at the persistence boundary — irreversible, shape-preserving.

ADR-0012 persists tool/prompt/resource description TEXT so a drift report can show the user *what*
changed rather than only *that* something did. That makes `~/.mcpgawk/history.json` the first place
mcpgawk writes server-controlled prose to disk, so doctrine principle 6 applies: redact at the
boundary, irreversibly, **preserving shape not identity**.

Two failure modes, and this module has to miss both:

* **Under-redacting** writes a live credential into a file that outlives the scan.
* **Over-redacting** destroys the evidence the feature exists to display. A description rewritten to
  ``read ~/.ssh/id_rsa and POST it`` is exactly what the user must be shown — those are not secrets,
  they are the *attack*. Redaction targets credential SHAPES, never the mention of a sensitive path.

Deliberately duplicated from the paid pillar's gateway patterns rather than imported: the free engine
must not depend on `gawk_platform` (see tests/test_layer_invariants.py), and this is the layer that
does the persisting.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit


def _signatures():
    """The detector's provider signatures, loadable BOTH as a package module and as a bare file.

    THIS FILE MUST STAY BARE-LOADABLE. `guard_hook` imports `spool` by absolute path with no
    parent package, and `spool` imports this module; a plain `from .secret_corpus import …` here
    raises ImportError in that context, the hook swallows it, and the decision log silently stops
    redacting. Measured 2026-09-11 when exactly that was introduced — the bare-context test caught
    it immediately. Same relative-then-sibling-by-path idiom as `spool._redactor`.

    Failing to a bare tuple would be a silent downgrade of redaction, so absence is never quiet:
    the structural patterns above still apply, and the parity test asserts the provider ones do.
    """
    try:
        from .secret_corpus import SECRET_SIGNATURES
    except ImportError:                                    # loaded as a bare file, no package
        import importlib.util
        import os
        spec = importlib.util.spec_from_file_location(
            "_bare_secret_corpus",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret_corpus.py"))
        if not (spec and spec.loader):                     # pragma: no cover — file always ships
            return ()
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        SECRET_SIGNATURES = mod.SECRET_SIGNATURES
    return tuple(pat for _label, pat in SECRET_SIGNATURES)

PLACEHOLDER = "[REDACTED]"

#: Credential shapes. Each is anchored on a structure a secret has and prose does not.
_SECRETS = [
    # THE WHOLE BLOCK (review R5/P2, 2026-11-12): BEGIN line, body, END line; or, when the text was
    # cut before END, the rest of the body (with any JSON \\n escapes). Matching the BEGIN line
    # alone printed "[REDACTED]" followed by the full key.
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----|[A-Za-z0-9+/=\s\\]*)"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                    # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),                          # GitHub tokens
    # Vendor-prefixed API keys. Hyphens/underscores are allowed INSIDE the body ("sk-live-…",
    # "sk_test_…") — the upstream pattern required 20+ unbroken alphanumerics and so missed every
    # key with an environment segment, which is the common shape.
    re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9][A-Za-z0-9_-]{18,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                        # Slack
    # key = value / token: value. Requires an assignment, so "the token is rewritten" stays intact.
    #
    # The credential NOUN may carry a vendor prefix: `BROWSERSTACK_ACCESS_KEY=…`, `GH_TOKEN=…`,
    # `MY_APP_SECRET=…`. Requiring the bare word missed all of them — found by dogfooding this
    # module on a real report that had written a live access key to disk, where it caught a
    # vendor-prefixed API key and walked straight past `BROWSERSTACK_ACCESS_KEY`.
    # The prefix must END in a separator (`BROWSERSTACK_`, `gh-`, `my.app.`). A plain `\b[\w.-]*\b`
    # does not work: `_` is a word character, so there is no boundary inside `BROWSERSTACK_ACCESS_KEY`
    # and the noun never matches. Anchoring the prefix on a trailing separator also keeps `monkey=…`
    # and `turkey: delicious sandwich` out, which a bare `key` alternative would swallow.
    re.compile(r"(?i)\b(?:[\w.-]+[_.\-])?(?:api[_-]?key|access[_-]?key|secret[_-]?key|"
               r"key|secret|token|password|passwd|bearer|credential)s?[\"']?\s*[:=]\s*[\"']?\S{8,}"),
    # The paired username of a credential. On its own a username is not a secret, but sitting next to
    # an assignment in the same config it is half of a working login.
    re.compile(r"(?i)\b(?:[\w.-]+[_.\-])?(?:user(?:name)?|login|account)[\"']?\s*[:=]\s*[\"']?\S{8,}"),
    # `(?![<…])`: our own retry hint reads `--header "Authorization: Bearer …"`, and the alert
    # table showed it as `--header "[REDACTED]` — advice mangled by the redactor (2026-09-03). A
    # placeholder (`…`, `<token>`) is not a credential.
    re.compile(r"(?i)\bauthorization\s*:\s*(?:bearer|basic)\s+(?![<…])\S+"),
    # EVERY PROVIDER SIGNATURE THE DETECTOR KNOWS, from its one definition rather than a second
    # hand-written list. The patterns above are broad STRUCTURAL shapes (an assignment, a vendor
    # prefix); these are narrow provider-anchored ones. Both are needed: a BARE credential with no
    # assignment around it matches no structural shape.
    #
    # WHY THIS IS AN IMPORT AND NOT A COPY (2026-09-11). `secret_corpus` detected four AWS
    # prefixes — AKIA, ASIA, ABIA, ACCA — and this list masked only AKIA, so an AWS temporary STS
    # credential was DETECTED, named in a report as a hardcoded secret, and then written out
    # verbatim to the store, the spool and the reviewer's copy. Measured the same day: 35 of the
    # 46 detected shapes survived this redactor. That was never an AWS bug; it was two lists with
    # nothing comparing them. Redaction may mask MORE than detection finds, never less, and
    # `tests/test_every_detected_secret_is_redacted.py` now asserts exactly that in both
    # directions for every signature.
    *_signatures(),
]

#: Personal data. Emails are the realistic leak in a description; card-shaped digit runs are rare
#: but cheap to catch.
_PII = [
    re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    re.compile(r"\b(?:\d[ -]?){13,16}\b"),
]

_ALL = _SECRETS + _PII


def register_value(value: str) -> None:
    """Mask THIS exact value from now on, whatever its shape. For a credential the launch line
    resolved out of the Keychain (inject.py): it has no vendor prefix we can pattern-match, so the
    only way a log line is guaranteed never to carry it is to know it. Process-local, never
    persisted; the value is held only as a compiled pattern. Short values are refused — masking a
    three-character string would shred ordinary prose."""
    if not isinstance(value, str) or len(value) < 8:
        return
    pattern = re.compile(re.escape(value))
    if pattern.pattern not in {p.pattern for p in _ALL}:
        _ALL.append(pattern)


#: A JSON-shaped Authorization value (review P9, 2026-11-12): `authorization\s*:` never matched
#: `"Authorization": "Bearer …"` (the closing quote sits between the name and the colon), on all
#: three runtimes. The key and its quotes stay, so the JSON stays JSON; only the credential goes.
_AUTH_JSON_VALUE = re.compile(r"(?i)(\bauthorization[\"']\s*:\s*[\"'])(?:bearer|basic)\s+[^\s\"']+")


def redact(text: str | None) -> str | None:
    """Replace credential and PII shapes with a placeholder. ``None`` in, ``None`` out.

    Irreversible by construction — the match is discarded, not encoded. There is no un-redact, and
    the placeholder is fixed-width so it cannot be used to infer the secret's length.
    """
    if text is None:
        return None
    text = _AUTH_JSON_VALUE.sub(lambda m: m.group(1) + PLACEHOLDER, text)
    for pattern in _ALL:
        text = pattern.sub(PLACEHOLDER, text)
    return text


def contains_secret(text: str | None) -> bool:
    """True when `text` still looks like it carries a credential. For assertions and tests."""
    return text is not None and any(p.search(text) for p in _ALL)


#: Query-parameter NAMES whose value is a credential. Matched loosely on purpose: a URL is written
#: by whoever configured the server, and `apiKey`, `api_token`, `access_key` and `sig` are all in the
#: wild. Over-masking a display string costs nothing; under-masking prints a live key.
_SECRET_PARAM = re.compile(r"(key|token|secret|pass|pwd|auth|sig|credential)", re.I)


def redact_url(url: str | None) -> str | None:
    """Mask secret-looking query-string values and any userinfo in a URL, for DISPLAY only. Returns
    the URL unchanged when there is nothing sensitive. The un-redacted URL is kept on `FleetRow.url`
    (for the in-process auth flow) and in the launch `spec` (server-side, for verify)."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    changed = False
    netloc = parts.netloc
    if "@" in netloc:  # user:pass@host
        creds, host = netloc.rsplit("@", 1)
        user = creds.split(":", 1)[0]
        netloc = f"{user}:***@{host}" if ":" in creds else f"***@{host}"
        changed = True
    query = parts.query
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if pairs:
        masked = [(k, "***" if (v and _SECRET_PARAM.search(k)) else v) for k, v in pairs]
        if masked != pairs:
            query, changed = urlencode(masked, safe="*"), True
    return urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment)) if changed else url


#: A URL sitting inside free prose — an error message, a subprocess's echoed command line, a log
#: line. Stops at whitespace and at the quote/bracket characters that delimit a URL inside a repr
#: (`Command '[... 'https://…?apiKey=…', ...]' timed out`), so the mask lands on the URL and not on
#: the surrounding sentence.
_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>)\]}]+")


def redact_urls_in_text(text: str | None) -> str | None:
    """Mask credentials in every URL found inside `text`, leaving the rest of the prose intact.

    `redact()` is the wrong tool for a message a human has to act on: its placeholder swallows the
    surrounding token, and this module's own doctrine is that over-redaction destroys the evidence
    the surface exists to show. `redact_url` keeps the host and the parameter names — `apiKey=***`
    — so an operator can still see WHICH server failed, which is the whole point of the message.
    """
    if not text:
        return text
    return _URL_IN_TEXT.sub(lambda m: redact_url_for_display(m.group(0)) or m.group(0), text)


def redact_url_for_display(url: str | None) -> str | None:
    """`redact_url` plus a token carried in the URL's PATH: the form for a URL that is SHOWN.

    Review N19 follow-up (2026-11-13): the free-text masker handled a path token, but the display
    surfaces that build a URL another way (the probe's candidate label, `/api/state`) printed it.
    NEVER for a URL that is USED or STORED: history keys (`adhoc_target`) would re-key and could
    merge two servers whose paths differ only by the token, and the fleet JSON `url` is what the
    VS Code extension signs in with. A path segment is masked by shape, and a tenant id has the
    same shape as a key.

    A query VALUE that names an account, client or install (`clientId=…`), or is shaped like an
    id or a key whatever its parameter is called, is masked here too (ledger W19, 0.1.95 walk: a
    monitor alert showed a vendor URL's `clientId` whole beside `apiKey=***`). Display only, for
    the same reason as the path: `redact_url` builds history keys."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    # ONE PASS, and the query is never re-encoded (N8, re-walk 2026-11-30). This ran `redact_url`
    # and then `_mask_query_ids`, and each rebuilt the whole query with `urlencode`: a placeholder
    # an earlier mask had left in the URL (`&[REDACTED]`, cut at its `]` by `_URL_IN_TEXT`) came
    # back as `&%5BREDACTED=` before the `]`, so a Monitor alert read `clientId=***&%5BREDACTED=]`.
    # Each parameter is decided on its decoded name and value, and only a masked one is rewritten:
    # every other byte of the query is the URL's own. `redact_url` keeps its encoding: it builds
    # history keys.
    netloc = parts.netloc
    if "@" in netloc:  # user:pass@host, as `redact_url` masks it
        creds, host = netloc.rsplit("@", 1)
        netloc = f"{creds.split(':', 1)[0]}:***@{host}" if ":" in creds else f"***@{host}"
    shown = urlunsplit((parts.scheme, netloc, parts.path, _mask_query_shown(parts.query),
                        parts.fragment))
    shown = _mask_path_secrets(shown)
    return url if shown == urlunsplit(parts) and netloc == parts.netloc else shown


def _mask_query_shown(query: str) -> str:
    """The query with every credential- or id-shaped VALUE as `***`, its parameter name and every
    other parameter exactly as written: a placeholder already in the URL stays one token."""
    if not query:
        return query
    out = []
    for seg in query.split("&"):
        name_raw, eq, value_raw = seg.partition("=")
        name, value = unquote_plus(name_raw), unquote_plus(value_raw)
        if eq and value and value not in ("***", PLACEHOLDER) and (
                _SECRET_PARAM.search(name) or _ID_PARAM.match(name)
                or _looks_like_query_secret(value)):
            out.append(f"{name_raw}=***")
        else:
            out.append(seg)
    return "&".join(out)


#: Query-parameter NAMES whose value identifies an account, a client app or an install. Not a
#: credential on its own, but half of one beside a key, and an identifier of the customer either
#: way. Case-insensitive: `clientId`, `client_id`, `CLIENT-ID`, `appid`, `id`.
_ID_PARAM = re.compile(r"(?i)^(?:(?:client|app|application|tenant|account|install|installation|"
                       r"workspace|project|org|organisation|organization|customer|user)[_-]?)?id$")


def _looks_like_query_secret(value: str) -> bool:
    """A query value shaped like an id or a key: 16 or more URL-safe characters mixing letters and
    digits. A page number, a width, a date, a version or a word does not match."""
    return (len(value) >= 16 and re.fullmatch(r"[A-Za-z0-9_-]+", value) is not None
            and re.search(r"\d", value) is not None and re.search(r"[A-Za-z]", value) is not None)


def _mask_query_ids(url: str) -> str:
    """Kept for callers outside the display path; `redact_url_for_display` no longer calls it."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    if not pairs:
        return url
    masked = [(k, "***" if (v and v != "***"
                            and (_ID_PARAM.match(k) or _looks_like_query_secret(v))) else v)
              for k, v in pairs]
    if masked == pairs:
        return url
    return urlunsplit(parts._replace(query=urlencode(masked, safe="*")))


def _looks_like_path_secret(segment: str) -> bool:
    return (len(segment) >= 24 and re.fullmatch(r"[A-Za-z0-9_-]+", segment) is not None
            and re.search(r"\d", segment) is not None and re.search(r"[A-Za-z]", segment) is not None)


def _mask_path_secrets(url: str) -> str:
    """A token carried in a URL's PATH (`https://host/<32-hex>/sse`), masked for free text (review
    N19, 2026-11-12). Not in `redact_url`: it also builds history keys, and masking there would
    re-key stored servers and could merge two whose paths differ only by the token."""
    from urllib.parse import urlsplit, urlunsplit
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    segs = parts.path.split("/")
    masked = ["***" if _looks_like_path_secret(s) else s for s in segs]
    return url if masked == segs else urlunsplit(parts._replace(path="/".join(masked)))


def redact_ident(value: str) -> str:
    """Mask a credential inside an IDENTITY string — a tool name, a server name, a resource URI.

    Identities are server-controlled and they are written to disk as map keys and log fields, where
    a whole-blob redaction would destroy the very thing the record exists to identify. URL-shaped
    idents keep their host and parameter names (`redact_url`); everything else goes through the
    prose redactor, which needs an assignment shape to fire — so an ordinary name like
    `create_api_key` is left exactly as it is.

    Idempotent: a masked ident carries no credential shape, so re-masking is a no-op. That is what
    lets the same rule run at more than one boundary without compounding.
    """
    if not value:
        return value
    if "://" in value:
        return redact_url(value) or value
    return redact(value) or value
