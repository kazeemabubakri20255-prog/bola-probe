"""Replay each object request as every identity and classify the result."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

import httpx

from .compare import Verdict, classify, graphql_view
from .config import Config, Endpoint, Identity, TestObject

USER_AGENT = "bola-probe (authorized security testing)"
EXCERPT_CHARS = 600


@dataclass(frozen=True)
class Finding:
    method: str
    path: str
    object_id: str
    owner: str
    identity: str
    owner_status: int
    status: int
    similarity: float
    verdict: Verdict
    reason: str = ""
    config_line: int | None = None
    operation: str = ""
    # Start of the non-owner's response, kept only for vulnerable findings so report drafts can
    # quote it. It may hold another user's data, so it never goes into JSON or SARIF output.
    excerpt: str = field(default="", repr=False, compare=False)
    request_body: str | None = field(default=None, repr=False, compare=False)

    @property
    def target(self) -> str:
        where = f"{self.method} {self.path}"
        return f"{where} {self.operation}({self.object_id})" if self.operation else where


@dataclass(frozen=True)
class _Response:
    status: int
    body: str


class Scanner:
    def __init__(
        self,
        config: Config,
        *,
        client: httpx.Client | None = None,
        delay: float = 0.2,
        timeout: float = 10.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.delay = delay
        self._sleep = sleep
        self._client = client or httpx.Client(timeout=timeout, follow_redirects=False)
        self._sent = 0

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Scanner:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _send(self, ep: Endpoint, obj: TestObject, who: Identity) -> _Response:
        if self._sent and self.delay > 0:
            self._sleep(self.delay)
        self._sent += 1
        headers = {"User-Agent": USER_AGENT, **who.headers}
        # Cookies go in the header per request so identities never share a cookie jar.
        if who.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in who.cookies.items())
        body = ep.graphql_body(obj) if ep.is_graphql else None
        try:
            r = self._client.request(
                ep.method, self.config.base_url + ep.url_path(obj), headers=headers, json=body
            )
        except httpx.HTTPError as e:
            raise ScanError(f"{ep.method} {ep.url_path(obj)} as {who.name}: {e}") from e
        return _Response(r.status_code, r.text)

    def run(self) -> Iterator[Finding]:
        cfg = self.config
        for ep in cfg.endpoints:
            for obj in ep.objects:
                owner = cfg.identities[obj.owner]
                base = self._send(ep, obj, owner)
                for who in cfg.identities.values():
                    if who.name == owner.name:
                        continue
                    resp = self._send(ep, obj, who)
                    owner_body, other_body = base.body, resp.body
                    owner_refused = other_refused = None
                    if ep.is_graphql:
                        owner_body, owner_refused = graphql_view(base.body)
                        other_body, other_refused = graphql_view(resp.body)
                    result = classify(
                        base.status,
                        owner_body,
                        resp.status,
                        other_body,
                        threshold=cfg.similarity_threshold,
                        ignore_fields=cfg.ignore_fields,
                        markers=obj.markers,
                        owner_refused=owner_refused,
                        other_refused=other_refused,
                    )
                    yield Finding(
                        method=ep.method,
                        path=ep.url_path(obj),
                        object_id=obj.id,
                        owner=owner.name,
                        identity=who.name,
                        owner_status=base.status,
                        status=resp.status,
                        similarity=round(result.similarity, 3),
                        verdict=result.verdict,
                        reason=result.reason,
                        config_line=obj.line,
                        operation=ep.operation,
                        excerpt=resp.body[:EXCERPT_CHARS] if result.verdict is Verdict.VULNERABLE else "",
                        request_body=json.dumps(ep.graphql_body(obj)) if ep.is_graphql else None,
                    )


class ScanError(RuntimeError):
    """A request could not be completed (connection refused, timeout, ...)."""
