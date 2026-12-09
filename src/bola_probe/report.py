"""Render findings as a terminal table or JSON."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict

from .compare import Verdict
from .engine import Finding

_ORDER = [Verdict.VULNERABLE, Verdict.REVIEW, Verdict.NO_BASELINE, Verdict.ENFORCED]
_COLOR = {
    Verdict.VULNERABLE: "\033[31m",
    Verdict.REVIEW: "\033[33m",
    Verdict.NO_BASELINE: "\033[90m",
    Verdict.ENFORCED: "\033[32m",
}
_RESET = "\033[0m"


def summary(findings: Sequence[Finding]) -> dict[str, int]:
    counts = Counter(f.verdict for f in findings)
    return {v.value: counts.get(v, 0) for v in _ORDER}


def to_json(findings: Sequence[Finding]) -> str:
    rows = [
        {**{k: v for k, v in asdict(f).items() if k != "excerpt"}, "verdict": f.verdict.value}
        for f in findings
    ]
    return json.dumps({"summary": summary(findings), "findings": rows}, indent=2)


def to_table(findings: Sequence[Finding], *, color: bool = False) -> str:
    ordered = sorted(findings, key=lambda f: _ORDER.index(f.verdict))
    header = ("VERDICT", "REQUEST", "OWNER", "AS", "STATUS", "WHY")
    rows = [
        (
            f.verdict.value,
            f"{f.method} {f.path}",
            f.owner,
            f.identity,
            f"{f.owner_status} -> {f.status}",
            f.reason or "-",
        )
        for f in ordered
    ]
    widths = [max(len(r[i]) for r in [header, *rows]) for i in range(len(header))]

    def line(r: tuple[str, ...], verdict: Verdict | None = None) -> str:
        text = "  ".join(c.ljust(w) for c, w in zip(r, widths, strict=True)).rstrip()
        if color and verdict is not None:
            return _COLOR[verdict] + text + _RESET
        return text

    out = [line(header)]
    out += [line(r, f.verdict) for r, f in zip(rows, ordered, strict=True)]
    counts = summary(findings)
    out.append("")
    out.append("  ".join(f"{k}: {v}" for k, v in counts.items()))
    return "\n".join(out)


SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_RULES = {
    Verdict.VULNERABLE: {
        "id": "BOLA001",
        "name": "BrokenObjectLevelAuthorization",
        "shortDescription": {"text": "Another identity can read an object it does not own"},
        "fullDescription": {
            "text": "The API returned an object to an identity that is not its owner. "
            "Check ownership on the server for every object access (OWASP API1:2023)."
        },
        "helpUri": "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["security", "authorization", "owasp-api-top-10"], "security-severity": "8.1"},
    },
    Verdict.REVIEW: {
        "id": "BOLA002",
        "name": "CrossIdentitySuccessNeedsReview",
        "shortDescription": {"text": "Another identity got a 2xx response that differs from the owner's"},
        "fullDescription": {
            "text": "A non-owner received a successful response whose body differs from the owner's. "
            "It may be a partial leak or an error served with 200. Check it by hand."
        },
        "helpUri": "https://github.com/kazeemabubakri20255-prog/bola-probe#how-it-works",
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "authorization"]},
    },
}


def to_sarif(findings: Sequence[Finding], *, config_path: str, version: str) -> str:
    """SARIF 2.1.0 for GitHub code scanning. Only vulnerable and review findings become results.

    Each result points at the line of the scan config that defines the object, since the
    flaw lives in the API, not in a file this tool can see.
    """
    results = []
    for f in findings:
        rule = _RULES.get(f.verdict)
        if rule is None:
            continue
        region = {"startLine": f.config_line} if f.config_line else {"startLine": 1}
        results.append(
            {
                "ruleId": rule["id"],
                "level": rule["defaultConfiguration"]["level"],
                "message": {
                    "text": f"{f.method} {f.path}: {f.identity} received {f.owner}'s object "
                    f"({f.owner_status} -> {f.status}; {f.reason})."
                    if f.verdict is Verdict.VULNERABLE
                    else f"{f.method} {f.path}: {f.identity} got {f.status} where the owner {f.owner} "
                    f"got {f.owner_status} ({f.reason}).",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": config_path.replace("\\", "/")},
                            "region": region,
                        }
                    }
                ],
                "partialFingerprints": {
                    "bolaProbe/v1": f"{f.method} {f.path} {f.owner} {f.identity}",
                },
                "properties": {
                    "owner": f.owner,
                    "identity": f.identity,
                    "ownerStatus": f.owner_status,
                    "status": f.status,
                    "similarity": f.similarity,
                },
            }
        )
    log = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "bola-probe",
                        "version": version,
                        "informationUri": "https://github.com/kazeemabubakri20255-prog/bola-probe",
                        "rules": list(_RULES.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(log, indent=2)
