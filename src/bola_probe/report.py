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
    rows = [{**asdict(f), "verdict": f.verdict.value} for f in findings]
    return json.dumps({"summary": summary(findings), "findings": rows}, indent=2)


def to_table(findings: Sequence[Finding], *, color: bool = False) -> str:
    ordered = sorted(findings, key=lambda f: _ORDER.index(f.verdict))
    header = ("VERDICT", "REQUEST", "OWNER", "AS", "STATUS", "SIMILARITY")
    rows = [
        (
            f.verdict.value,
            f"{f.method} {f.path}",
            f.owner,
            f.identity,
            f"{f.owner_status} -> {f.status}",
            f"{f.similarity:.2f}" if f.similarity else "-",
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
