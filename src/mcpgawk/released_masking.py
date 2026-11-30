"""The masking releases 0.1.64 to 0.1.69 applied when they derived an identity KEY. FROZEN.

Those releases stored an ad-hoc target (a URL or a command line typed at `scan --http` or
`scan --stdio`) as `adhoc_target(target)`: the alias of a named server, and the key
`<transport>:<it>` of a nameless one. A store they wrote is found again through that same
derivation (`history._legacy_adhoc_target`, for `record`'s migration and `resolve_all`'s fallback),
so it has to compute exactly what they computed for as long as such a store can exist.

The live maskers cannot do that, because they keep tightening on purpose. `redact.redact` takes
every provider signature the detector learns (the mcpgawk trial key, 2026-11-16), and the display
masker (`redact_urls_in_text`, `redact_url_for_display`) masks more after each review (a path token,
2026-11-13; an id-named query value and any 16+ character id or key shape, W19 in 0.1.95). The key
derived through them moved with them: an `mcp-remote <url>?clientId=<id>` alias came out as
`clientId=***`, which no release wrote, and a `user:pass@host` URL carrying a trial key no longer
found the record 0.1.69 stored for it.

So this module is the released code COPIED, not imported: `redact`, `redact_url`,
`redact_urls_in_text` and `adhoc_target` as git 49444fbf (0.1.69) shipped them, with the 46 provider
signatures of `secret_corpus` at that commit, in its order. 0.1.64 to 0.1.68 shipped the same
masking: their redact.py and secret_corpus.py are byte-identical to 0.1.69's, and so is
`adhoc_target`. Standard library only, and no import of any other module of this package, so no
change made elsewhere can reach a key derived here.

NEVER EDIT A PATTERN OR A RULE HERE, not even to mask more: any change moves a key that an old
store was written under. Used only to FIND an old record, never to write, store or show anything.
tests/test_a_lookup_key_never_moves_with_the_display_masker.py holds it to both release fixtures,
byte for byte.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

PLACEHOLDER = "[REDACTED]"

#: `secret_corpus.SECRET_SIGNATURES` at 0.1.69, the patterns in its order (labels dropped).
_SIGNATURES = (
    # --- cloud ---
    re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),             # AWS access key id
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),                          # Google API key
    re.compile(r"\bGOCSPX-[A-Za-z0-9_\-]{28}\b"),                       # Google OAuth client secret
    re.compile(r"\bya29\.[0-9A-Za-z_\-]{20,}"),                         # Google OAuth access token
    re.compile(r"\"type\"\s*:\s*\"service_account\""),                  # GCP service-account JSON
    re.compile(r"AccountKey=[A-Za-z0-9+/]{86}=="),                      # Azure storage AccountKey
    re.compile(r"\bdop_v1_[a-f0-9]{64}\b"),                             # DigitalOcean token
    re.compile(r"\bhvs\.[A-Za-z0-9_\-]{90,120}\b"),                     # HashiCorp Vault token
    # --- source hosting / CI / registries ---
    re.compile(r"\bgh[posur]_[A-Za-z0-9]{36,}\b"),                      # GitHub token
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),                     # GitHub fine-grained PAT
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20}\b"),                        # GitLab PAT
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),                             # npm token
    re.compile(r"\bpypi-AgEN[A-Za-z0-9_\-]{40,}"),                      # PyPI token
    re.compile(r"\bdckr_pat_[A-Za-z0-9_\-]{27,}\b"),                    # Docker Hub PAT
    re.compile(r"\brubygems_[a-f0-9]{48}\b"),                           # RubyGems key
    re.compile(r"\bAKCp[A-Za-z0-9]{50,70}\b"),                          # JFrog API key
    re.compile(r"\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_\-=]{60,70}\b"),  # Terraform Cloud token
    re.compile(r"\bPMAK-[A-Za-z0-9]{24,64}\b"),                         # Postman API key
    # --- AI / LLM providers ---
    re.compile(r"\bsk-ant-(?:api03|admin01)-[A-Za-z0-9_\-]{93,}"),      # Anthropic API key
    re.compile(r"\bsk-proj-[A-Za-z0-9_\-]{40,}"),                       # OpenAI project key
    re.compile(r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b"),       # OpenAI key
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),                             # HuggingFace token
    # --- payments / commerce ---
    re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"),                        # Stripe live secret key
    re.compile(r"\bsk_test_[0-9A-Za-z]{24,}\b"),                        # Stripe test secret key
    re.compile(r"\bsq0atp-[0-9A-Za-z\-_]{22}\b"),                       # Square access token
    re.compile(r"\bsq0csp-[0-9A-Za-z\-_]{43}\b"),                       # Square OAuth secret
    re.compile(r"\bshpat_[a-fA-F0-9]{32}\b"),                           # Shopify access token
    re.compile(r"\bshpss_[a-fA-F0-9]{32}\b"),                           # Shopify shared secret
    # --- comms / messaging ---
    re.compile(r"\bxox[abpors]-[0-9A-Za-z\-]{10,48}\b"),                # Slack token
    re.compile(r"\bxapp-1-[A-Za-z0-9\-]{20,}"),                         # Slack app-level token
    re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),  # Slack webhook
    re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),     # SendGrid key
    re.compile(r"\bSK[0-9a-fA-F]{32}\b"),                               # Twilio API key
    re.compile(r"\b[MN][A-Za-z0-9]{23}\.[\w\-]{6}\.[\w\-]{27}\b"),      # Discord bot token
    re.compile(r"\b\d{8,10}:[A-Za-z0-9_\-]{35}\b"),                     # Telegram bot token
    re.compile(r"\bEAA[A-Za-z0-9]{90,}"),                               # Facebook access token
    # --- tooling / observability / secrets mgmt ---
    re.compile(r"\blin_api_[A-Za-z0-9]{40}\b"),                         # Linear API key
    re.compile(r"\bdapi[0-9a-f]{32}(?:-\d)?\b"),                        # Databricks PAT
    re.compile(r"\bdp\.pt\.[A-Za-z0-9]{40,44}\b"),                      # Doppler token
    re.compile(r"\bsl\.[A-Za-z0-9_\-]{130,140}\b"),                     # Dropbox short-lived token
    re.compile(r"\bglc_[A-Za-z0-9+/]{32,}={0,2}\b"),                    # Grafana Cloud token
    re.compile(r"\b(?:NRAA|NRAK|NRBR)-[A-F0-9]{27}\b"),                 # New Relic key
    re.compile(r"https://[a-f0-9]+@o[0-9]+\.ingest\.sentry\.io/[0-9]+"),  # Sentry DSN
    # --- generic high-signal shapes ---
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |PGP |OPENSSH )?PRIVATE KEY-----"),  # private key block
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),  # JSON Web Token
    re.compile(r"https?://[^/\s:@]+:[^/\s:@]{3,}@[^/\s]+"),             # basic-auth URL
)

#: `redact._SECRETS` at 0.1.69: the structural shapes, then the provider signatures.
_SECRETS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                                    # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),                          # GitHub tokens
    re.compile(r"\b(?:sk|pk|rk)[-_][A-Za-z0-9][A-Za-z0-9_-]{18,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                        # Slack
    re.compile(r"(?i)\b(?:[\w.-]+[_.\-])?(?:api[_-]?key|access[_-]?key|secret[_-]?key|"
               r"key|secret|token|password|passwd|bearer|credential)s?[\"']?\s*[:=]\s*[\"']?\S{8,}"),
    re.compile(r"(?i)\b(?:[\w.-]+[_.\-])?(?:user(?:name)?|login|account)[\"']?\s*[:=]\s*[\"']?\S{8,}"),
    re.compile(r"(?i)\bauthorization\s*:\s*(?:bearer|basic)\s+(?![<…])\S+"),
    *_SIGNATURES,
)

#: `redact._PII` at 0.1.69.
_PII = (
    re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"),
    re.compile(r"\b(?:\d[ -]?){13,16}\b"),
)

#: A tuple, so nothing can add to it: `redact._ALL` is a list that `register_value` appends to.
_ALL = _SECRETS + _PII

_SECRET_PARAM = re.compile(r"(key|token|secret|pass|pwd|auth|sig|credential)", re.I)

_URL_IN_TEXT = re.compile(r"https?://[^\s'\"<>)\]}]+")


def redact(text: str | None) -> str | None:
    """`redact.redact` at 0.1.69."""
    if text is None:
        return None
    for pattern in _ALL:
        text = pattern.sub(PLACEHOLDER, text)
    return text


def redact_url(url: str | None) -> str | None:
    """`redact.redact_url` at 0.1.69: a query value whose parameter is NAMED as a secret, and any
    userinfo, masked; the URL unchanged when there is nothing to mask."""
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


def redact_urls_in_text(text: str | None) -> str | None:
    """`redact.redact_urls_in_text` at 0.1.69: every URL in `text` through `redact_url` alone."""
    if not text:
        return text
    return _URL_IN_TEXT.sub(lambda m: redact_url(m.group(0)) or m.group(0), text)


def adhoc_target(target: str) -> str:
    """`history.adhoc_target` at 0.1.64-0.1.69: a URL through `redact_url` then `redact`, a
    command line with only its URLs masked."""
    if "://" in target and " " not in target.strip():
        return redact(redact_url(target) or target) or target
    return redact_urls_in_text(target) or target
