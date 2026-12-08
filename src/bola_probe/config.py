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


@dataclass(frozen=True)
class Endpoint:
    method: str
    path: str
    objects: tuple[TestObject, ...]

    def url_path(self, obj: TestObject) -> str:
        return self.path.replace("{id}", obj.id)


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
            objs.append(
                TestObject(
                    id=str(o["id"]),
                    owner=str(o["owner"]),
                    markers=tuple(_expand_env(str(m)) for m in raw_markers),
                    line=lines.get((i, j)),
                )
            )
        if not objs:
            raise ConfigError(f"{where}.objects must list at least one object")
        endpoints.append(Endpoint(method=method, path=path, objects=tuple(objs)))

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
