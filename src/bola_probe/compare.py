"""Decide whether a cross-identity response leaks the owner's object."""

from __future__ import annotations

import json
from difflib import SequenceMatcher
from enum import Enum
from typing import Any, NamedTuple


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


def _has_value(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_has_value(v) for v in value.values())
    if isinstance(value, list):
        return any(_has_value(v) for v in value)
    return value is not None


def graphql_view(body: str) -> tuple[str, str | None]:
    """Split a GraphQL response into the data to compare and, if access was refused, why.

    GraphQL servers usually answer 200 even when they refuse, putting null in `data` and the reason
    in `errors`. A response with no non-null value anywhere in `data` counts as a refusal.
    """
    try:
        parsed = json.loads(body)
    except (ValueError, TypeError):
        return body, None
    if not isinstance(parsed, dict):
        return body, None
    data = parsed.get("data")
    errors = parsed.get("errors") or []
    if _has_value(data):
        return json.dumps(data, ensure_ascii=False), None
    messages = [e.get("message") for e in errors if isinstance(e, dict) and e.get("message")]
    reason = f"GraphQL error: {messages[0]}" if messages else "GraphQL data is null"
    return json.dumps(data, ensure_ascii=False), reason


def similarity(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b, autojunk=False).ratio()


class Classification(NamedTuple):
    verdict: Verdict
    similarity: float  # 0.0 when bodies were not compared
    reason: str  # one line a human can check: which status, marker or score decided it


def classify(
    owner_status: int,
    owner_body: str,
    other_status: int,
    other_body: str,
    *,
    threshold: float = 0.9,
    ignore_fields: frozenset[str] = frozenset(),
    markers: tuple[str, ...] = (),
    owner_refused: str | None = None,
    other_refused: str | None = None,
) -> Classification:
    """Classify one cross-identity response against the owner's baseline.

    ``markers`` are strings that only the owner should ever see (an email, an order reference).
    When one appears in another identity's 2xx response, that is direct evidence of a leak,
    whatever the shape of the rest of the body.

    ``owner_refused`` / ``other_refused`` carry a refusal found inside a 2xx body (see graphql_view).
    """
    if not 200 <= owner_status < 300:
        return Classification(Verdict.NO_BASELINE, 0.0, f"owner got {owner_status}")
    if owner_refused:
        return Classification(Verdict.NO_BASELINE, 0.0, f"owner got {owner_refused}")
    missing = [m for m in markers if m not in owner_body]
    if missing:
        # A marker the owner can't see proves nothing when it's absent elsewhere: fix the config.
        return Classification(Verdict.NO_BASELINE, 0.0, f"owner response lacks marker {missing[0]!r}")
    if not 200 <= other_status < 300:
        # Redirects to a login page and 5xx are not leaks of the object itself.
        return Classification(Verdict.ENFORCED, 0.0, f"status {other_status}")
    if other_refused:
        return Classification(Verdict.ENFORCED, 0.0, other_refused)
    score = similarity(normalize(owner_body, ignore_fields), normalize(other_body, ignore_fields))
    leaked = [m for m in markers if m in other_body]
    if leaked:
        return Classification(Verdict.VULNERABLE, score, f"marker {leaked[0]!r} in response")
    if score >= threshold:
        return Classification(Verdict.VULNERABLE, score, f"body matches owner ({score:.2f})")
    return Classification(Verdict.REVIEW, score, f"2xx, body differs ({score:.2f})")
