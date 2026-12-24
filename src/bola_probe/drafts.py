"""Markdown report drafts for vulnerable findings, in the shape bug bounty reports usually take.

A draft is a starting point, not a submission. It says so at the top, never contains tokens or
cookies, marks the response excerpt for redaction, and leaves severity for a person to assess.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from .compare import Verdict
from .config import Config, Identity
from .engine import EXCERPT_CHARS, Finding

REDACTED = "[REDACTED]"


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]


def _secrets(cfg: Config) -> list[str]:
    """Every credential value in the config, longest first so substrings don't leave fragments."""
    values: set[str] = set()
    for ident in cfg.identities.values():
        for v in [*ident.headers.values(), *ident.cookies.values()]:
            values.add(v)
            # "Bearer abc" -> also redact "abc" on its own, in case the API echoes the bare token.
            values.update(part for part in v.split() if len(part) >= 8)
    return sorted((v for v in values if len(v) >= 4), key=len, reverse=True)


def redact(text: str, cfg: Config) -> str:
    for secret in _secrets(cfg):
        text = text.replace(secret, REDACTED)
    return text


def _placeholder(identity: str, name: str) -> str:
    return "<" + re.sub(r"[^A-Z0-9]+", "_", f"{identity}_{name}".upper()).strip("_") + ">"


def _curl(method: str, url: str, who: Identity, body: str | None = None) -> str:
    """A curl command with placeholders such as <BOB_AUTHORIZATION> where credentials go."""
    parts = [f"curl -i -X {method} '{url}'"]
    if body is not None:
        parts.append("-H 'Content-Type: application/json'")
        parts.append("--data '" + body.replace("'", "'\\''") + "'")
    for name in who.headers:
        parts.append(f"-H '{name}: {_placeholder(who.name, name)}'")
    if who.cookies:
        cookies = "; ".join(f"{k}={_placeholder(who.name, k)}" for k in who.cookies)
        parts.append(f"-H 'Cookie: {cookies}'")
    # Continuation lines are indented to sit inside the numbered list's code block.
    return " \\\n     ".join(parts)


def render(f: Finding, cfg: Config) -> str:
    url = cfg.base_url + f.path
    owner = cfg.identities[f.owner]
    other = cfg.identities[f.identity]
    excerpt = redact(f.excerpt, cfg).strip() or "(empty body)"
    truncated = "\n…" if len(f.excerpt) >= EXCERPT_CHARS else ""
    title = f"Broken object-level authorization: `{f.identity}` can read `{f.owner}`'s object at `{f.target}`"
    return f"""# [Draft] {title}

> **This is a draft written by bola-probe from an automated check.** Before submitting it anywhere:
> reproduce it by hand, confirm the target is in the program's scope and the test is allowed by its
> rules, replace the placeholders, redact personal data, and assess severity yourself.

## Summary

`{f.target}` returns object `{f.object_id}`, which belongs to `{f.owner}`, when it is requested
with `{f.identity}`'s credentials. The server authenticates the caller but does not check that the
object belongs to them (broken object-level authorization, OWASP API1:2023, CWE-639).

## Steps to reproduce

1. Request the object as its owner, `{f.owner}`. The response is `{f.owner_status}`.

   ```bash
   {_curl(f.method, url, owner, f.request_body)}
   ```

2. Send the same request with `{f.identity}`'s credentials. The response is `{f.status}`.

   ```bash
   {_curl(f.method, url, other, f.request_body)}
   ```

3. Compare the two responses. bola-probe's evidence: {f.reason}.

## Evidence

Start of the response `{f.identity}` received. **Redact personal data before sharing.**
Credentials from the scan config have been replaced with `{REDACTED}`.

```text
{excerpt}{truncated}
```

## Impact

`{f.identity}` can read data that belongs to `{f.owner}`. Describe here what the object contains,
how an attacker could learn other users' IDs (sequential IDs, IDs exposed elsewhere), and how many
users are affected. Keep to what you have verified.

## Remediation

- Check on the server, for every request, that the object belongs to the authenticated user
  (or that the user has an explicit permission for it), and refuse with `404` or `403` otherwise.
- Take the user's identity from the session or token, never from IDs supplied in the request.
- Add a regression test that requests one user's object with another user's credentials.

## Severity

Not set. Assess it with the program's severity guidelines and the data actually exposed.

## References

- [OWASP API Security Top 10 2023, API1: Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
"""


def write_drafts(findings: Sequence[Finding], cfg: Config, directory: str | Path) -> list[Path]:
    """Write one draft per vulnerable finding. Returns the files written."""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    vulnerable = [f for f in findings if f.verdict is Verdict.VULNERABLE]
    for n, f in enumerate(vulnerable, start=1):
        path = out / f"{n:02d}-{_slug(f'{f.target} as {f.identity}')}.md"
        path.write_text(render(f, cfg), encoding="utf-8")
        written.append(path)
    return written
