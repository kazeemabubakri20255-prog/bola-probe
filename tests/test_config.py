import pytest

from bola_probe.config import ConfigError, load, parse


def base(**overrides):
    data = {
        "base_url": "http://127.0.0.1:8000/",
        "identities": {"alice": {"headers": {"Authorization": "Bearer a"}}, "bob": None},
        "endpoints": [{"path": "/orders/{id}", "objects": [{"id": 1, "owner": "alice"}]}],
    }
    data.update(overrides)
    return data


def test_valid_config_parses_with_defaults():
    cfg = parse(base())
    assert cfg.base_url == "http://127.0.0.1:8000"
    assert cfg.endpoints[0].method == "GET"
    assert cfg.endpoints[0].objects[0].id == "1"
    assert cfg.identities["bob"].headers == {}
    assert cfg.similarity_threshold == 0.9


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"base_url": "ftp://x"}, "base_url"),
        ({"identities": {"alice": {}}}, "at least two"),
        ({"endpoints": []}, "non-empty"),
        ({"endpoints": [{"path": "/orders", "objects": [{"id": 1, "owner": "alice"}]}]}, "{id}"),
        (
            {"endpoints": [{"path": "/o/{id}", "objects": [{"id": 1, "owner": "eve"}]}]},
            "not a defined identity",
        ),
        ({"endpoints": [{"path": "/o/{id}", "objects": []}]}, "at least one object"),
        ({"similarity_threshold": 0}, "similarity_threshold"),
    ],
)
def test_invalid_configs_are_rejected(overrides, message):
    with pytest.raises(ConfigError, match=message):
        parse(base(**overrides))


def test_state_changing_methods_need_explicit_opt_in():
    data = base(endpoints=[{"method": "delete", "path": "/o/{id}", "objects": [{"id": 1, "owner": "alice"}]}])
    with pytest.raises(ConfigError, match="allow-unsafe-methods"):
        parse(data)
    assert parse(data, allow_unsafe_methods=True).endpoints[0].method == "DELETE"


def test_env_references_are_expanded(monkeypatch):
    monkeypatch.setenv("ALICE_TOKEN", "secret")
    cfg = parse(
        base(identities={"alice": {"headers": {"Authorization": "Bearer ${ALICE_TOKEN}"}}, "bob": {}})
    )
    assert cfg.identities["alice"].headers["Authorization"] == "Bearer secret"


def test_missing_env_reference_is_an_error(monkeypatch):
    monkeypatch.delenv("NOPE", raising=False)
    with pytest.raises(ConfigError, match="NOPE"):
        parse(base(identities={"alice": {"cookies": {"sid": "${NOPE}"}}, "bob": {}}))


def test_load_reports_unreadable_and_bad_yaml(tmp_path):
    with pytest.raises(ConfigError, match="cannot read"):
        load(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("base_url: [unclosed")
    with pytest.raises(ConfigError, match="invalid YAML"):
        load(bad)
