"""Load and validate a scan configuration."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_GQL_COMMENT = re.compile(r"#[^\n]*")
_GQL_WRITE = re.compile(r"(?:^|\})\s*(mutation|subscription)\b")
_GQL_OPNAME = re.compile(r"\bquery\s+([A-Za-z_]\w*)")
_GQL_FIELD = re.compile(r"\{\s*([A-Za-z_]\w*)")
_ID_SLOT = re.compile(r"\{id(?::int)?\}")


class ConfigError(ValueError):
    """Raised when a configuration file is missing fields or inconsistent."""


@dataclass(frozen=True)
class Identity:
    name: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class TestObject:
    id: str
    owner: str
    markers: tuple[str, ...] = ()
    line: int | None = field(default=None, compare=False)  # where it's defined in the config file
    raw_id: str | int | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    objects: tuple[TestObject, ...]
    query: str | None = None
    variables: dict[str, Any] | None = field(default=None, hash=False)

    @property
    def is_graphql(self) -> bool:
        return self.query is not None

    @property
    def operation(self) -> str:
        if self.query is None:
            return ""
        text = _GQL_COMMENT.sub("", self.query)
        m = _GQL_OPNAME.search(text) or _GQL_FIELD.search(text)
        return m.group(1) if m else "query"

    def url_path(self, obj: TestObject) -> str:
        return self.path.replace("{id}", obj.id)

    def graphql_body(self, obj: TestObject) -> dict[str, Any]:
        def fill(value: Any) -> Any:
            if value == "{id}":
                return obj.raw_id if obj.raw_id is not None else obj.id
            if value == "{id:int}":
                return int(obj.id)
            if isinstance(value, str):
                return value.replace("{id}", obj.id)
            if isinstance(value, dict):
                return {k: fill(v) for k, v in value.items()}
            if isinstance(value, list):
                return [fill(v) for v in value]
            return value

        return {"query": self.query, "variables": fill(self.variables or {})}


@dataclass(frozen=True)
class Config:
    base_url: str
    identities: dict[str, Identity]
    endpoints: tuple[Endpoint, ...]
    ignore_fields: frozenset[str] = frozenset()
    similarity_threshold: float = 0.9


def _expand_env(value: str) -> str:
    """Replace ${VAR} with the environment variable, so tokens stay out of config files."""

    def sub(m: re.Match[str]) -> str:
        name = m.group(1)
        if name not in os.environ:
            raise ConfigError(f"environment variable {name} is referenced but not set")
        return os.environ[name]

    return _ENV_REF.sub(sub, value)


def _str_map(raw: Any, where: str) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{where} must be a mapping")
    return {str(k): _expand_env(str(v)) for k, v in raw.items()}


def parse(
    data: Any,
    *,
    allow_unsafe_methods: bool = False,
    lines: dict[tuple[int, int], int] | None = None,
) -> Config:
    """Validate a decoded config. ``lines`` maps (endpoint, object) indexes to 1-based line numbers."""
    lines = lines or {}
    if not isinstance(data, dict):
        raise ConfigError("config root must be a mapping")

    base_url = data.get("base_url")
    if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
        raise ConfigError("base_url must be an http:// or https:// URL")

    raw_ids = data.get("identities")
    if not isinstance(raw_ids, dict) or len(raw_ids) < 2:
        raise ConfigError("identities must define at least two identities")
    identities = {
        name: Identity(
            name=name,
            headers=_str_map((spec or {}).get("headers"), f"identities.{name}.headers"),
            cookies=_str_map((spec or {}).get("cookies"), f"identities.{name}.cookies"),
        )
        for name, spec in raw_ids.items()
    }

    raw_eps = data.get("endpoints")
    if not isinstance(raw_eps, list) or not raw_eps:
        raise ConfigError("endpoints must be a non-empty list")

    endpoints = []
    for i, ep in enumerate(raw_eps):
        where = f"endpoints[{i}]"
        if not isinstance(ep, dict):
            raise ConfigError(f"{where} must be a mapping")
        query = variables = None
        if "graphql" in ep:
            method, path, query, variables = _graphql_endpoint(ep, where, allow_unsafe_methods)
        else:
            method = str(ep.get("method", "GET")).upper()
            if method not in SAFE_METHODS and not allow_unsafe_methods:
                raise ConfigError(
                    f"{where}: {method} can change server state; "
                    "pass --allow-unsafe-methods if you are authorized to do that"
                )
            path = ep.get("path")
            if not isinstance(path, str) or "{id}" not in path:
                raise ConfigError(f"{where}.path must contain an {{id}} placeholder")
        objs = []
        for j, o in enumerate(ep.get("objects") or []):
            if not isinstance(o, dict) or "id" not in o or "owner" not in o:
                raise ConfigError(f"{where}.objects[{j}] needs id and owner")
            if o["owner"] not in identities:
                raise ConfigError(f"{where}.objects[{j}].owner '{o['owner']}' is not a defined identity")
            raw_markers = o.get("marker", o.get("markers", []))
            if isinstance(raw_markers, (str, int)):
                raw_markers = [raw_markers]
            if not isinstance(raw_markers, list) or any(not str(m).strip() for m in raw_markers):
                raise ConfigError(
                    f"{where}.objects[{j}].marker must be a non-empty string or list of strings"
                )
            object_id = _expand_env(str(o["id"]))
            if variables is not None and "{id:int}" in repr(variables) and not object_id.isdigit():
                raise ConfigError(f"{where}.objects[{j}].id must be a whole number for {{id:int}}")
            objs.append(
                TestObject(
                    id=object_id,
                    owner=str(o["owner"]),
                    markers=tuple(_expand_env(str(m)) for m in raw_markers),
                    line=lines.get((i, j)),
                    raw_id=o["id"] if type(o["id"]) is int else None,
                )
            )
        if not objs:
            raise ConfigError(f"{where}.objects must list at least one object")
        endpoints.append(
            Endpoint(method=method, path=path, objects=tuple(objs), query=query, variables=variables)
        )

    threshold = float(data.get("similarity_threshold", 0.9))
    if not 0 < threshold <= 1:
        raise ConfigError("similarity_threshold must be in (0, 1]")

    return Config(
        base_url=base_url.rstrip("/"),
        identities=identities,
        endpoints=tuple(endpoints),
        ignore_fields=frozenset(map(str, data.get("ignore_fields") or [])),
        similarity_threshold=threshold,
    )


def _graphql_endpoint(
    ep: dict[str, Any], where: str, allow_unsafe_methods: bool
) -> tuple[str, str, str, dict[str, Any]]:
    path = ep["graphql"]
    if not isinstance(path, str) or not path.startswith("/"):
        raise ConfigError(f"{where}.graphql must be the endpoint's path, such as /graphql")
    query = ep.get("query")
    if not isinstance(query, str) or not query.strip():
        raise ConfigError(f"{where}.query must be a GraphQL query")
    m = _GQL_WRITE.search(_GQL_COMMENT.sub("", query))
    if m and not allow_unsafe_methods:
        raise ConfigError(
            f"{where}: a GraphQL {m.group(1)} can change server state; "
            "pass --allow-unsafe-methods if you are authorized to do that"
        )
    variables = ep.get("variables")
    if not isinstance(variables, dict) or not _ID_SLOT.search(repr(variables)):
        raise ConfigError(f'{where}.variables must pass the object id, e.g. {{id: "{{id}}"}}')
    return "POST", path, query, variables


def _object_lines(text: str) -> dict[tuple[int, int], int]:
    """Line number of every endpoints[i].objects[j] node, so reports can point back at the config."""
    out: dict[tuple[int, int], int] = {}
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        return out
    for key, value in root.value:
        if key.value != "endpoints" or not isinstance(value, yaml.SequenceNode):
            continue
        for i, ep in enumerate(value.value):
            if not isinstance(ep, yaml.MappingNode):
                continue
            for k, v in ep.value:
                if k.value == "objects" and isinstance(v, yaml.SequenceNode):
                    for j, obj in enumerate(v.value):
                        out[(i, j)] = obj.start_mark.line + 1
    return out


def load(path: str | Path, *, allow_unsafe_methods: bool = False) -> Config:
    try:
        text = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        lines = _object_lines(text)
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror}") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"invalid YAML in {path}: {e}") from e
    return parse(data, allow_unsafe_methods=allow_unsafe_methods, lines=lines)
