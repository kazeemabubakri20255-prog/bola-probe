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


def parse(data: Any, *, allow_unsafe_methods: bool = False) -> Config:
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
            objs.append(TestObject(id=str(o["id"]), owner=str(o["owner"])))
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


def load(path: str | Path, *, allow_unsafe_methods: bool = False) -> Config:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except OSError as e:
        raise ConfigError(f"cannot read {path}: {e.strerror}") from e
    except yaml.YAMLError as e:
        raise ConfigError(f"invalid YAML in {path}: {e}") from e
    return parse(data, allow_unsafe_methods=allow_unsafe_methods)
