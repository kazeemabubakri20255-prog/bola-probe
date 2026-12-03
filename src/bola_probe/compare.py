"""Decide whether a cross-identity response leaks the owner's object."""

from __future__ import annotations

import json
from difflib import SequenceMatcher
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    VULNERABLE = "vulnerable"  # another identity got the owner's data
    ENFORCED = "enforced"  # request was refused
    REVIEW = "review"  # 2xx, but the body differs from the owner's: check by hand
    NO_BASELINE = "no-baseline"  # the owner could not read its own object


def _strip(value: Any, ignore: frozenset[str]) -> Any:
    if isinstance(value, dict):
        return {k: _strip(v, ignore) for k, v in value.items() if k not in ignore}
    if isinstance(value, list):
        return [_strip(v, ignore) for v in value]
    return value


def normalize(body: str, ignore_fields: frozenset[str] = frozenset()) -> str:
    """Canonicalize JSON (sorted keys, volatile fields removed). Other bodies pass through trimmed."""
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return body.strip()
    return json.dumps(_strip(parsed, ignore_fields), sort_keys=True, separators=(",", ":"))


def similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


def classify(
    owner_status: int,
    owner_body: str,
    other_status: int,
    other_body: str,
    *,
    threshold: float = 0.9,
    ignore_fields: frozenset[str] = frozenset(),
) -> tuple[Verdict, float]:
    """Return the verdict and the body similarity (0.0 when not compared)."""
    if not 200 <= owner_status < 300:
        return Verdict.NO_BASELINE, 0.0
    if not 200 <= other_status < 300:
        # Redirects to a login page and 5xx are not leaks of the object itself.
        return Verdict.ENFORCED, 0.0
    score = similarity(normalize(owner_body, ignore_fields), normalize(other_body, ignore_fields))
    return (Verdict.VULNERABLE if score >= threshold else Verdict.REVIEW), score
