import json

import httpx
import pytest

from bola_probe import cli
from bola_probe.compare import Verdict, graphql_view
from bola_probe.config import ConfigError, parse
from bola_probe.drafts import render
from bola_probe.engine import Scanner
from bola_probe.report import to_sarif

TOKENS = {"Bearer ada-token": "ada", "Bearer ben-token": "ben"}
ACCOUNTS = {
    "ada": [{"number": "0011223344", "memo": "rent", "payees": ["Chioma Okafor"]}],
    "ben": [{"number": "0055667788", "memo": "school fees", "payees": ["Uncle Tunde"]}],
}
ACCOUNT_IDS = {1: "ada", 2: "ben"}

NESTED = "query Accounts($u: String!) { user(username: $u) { accounts { number memo payees } } }"
DIRECT = "query($id: Int!) { account(id: $id) { number memo } }"


def fake_graphql(fixed: bool):
    """Like Ledgerline's GQL3: account(id:) is always checked, user { accounts } only when fixed."""

    def handler(request: httpx.Request) -> httpx.Response:
        caller = TOKENS.get(request.headers.get("Authorization", ""))
        if caller is None:
            return httpx.Response(401, json={"errors": [{"message": "Not authenticated"}]})
        body = json.loads(request.content)
        if "account(id:" in body["query"]:
            owner = ACCOUNT_IDS.get(body["variables"]["id"])
            account = ACCOUNTS[owner][0] if owner == caller else None
            return httpx.Response(
                200, json={"data": {"account": account and {k: account[k] for k in ("number", "memo")}}}
            )
        username = body["variables"]["u"]
        if fixed and username != caller:
            return httpx.Response(
                200,
                json={
                    "data": {"user": None},
                    "errors": [
                        {"message": "You can only list your own accounts.", "path": ["user", "accounts"]}
                    ],
                },
            )
        return httpx.Response(200, json={"data": {"user": {"accounts": ACCOUNTS[username]}}})

    return httpx.Client(transport=httpx.MockTransport(handler))


def raw_config(**overrides):
    data = {
        "base_url": "http://lab.test",
        "identities": {
            "ada": {"headers": {"Authorization": "Bearer ada-token"}},
            "ben": {"headers": {"Authorization": "Bearer ben-token"}},
            "anonymous": {},
        },
        "endpoints": [
            {
                "graphql": "/graphql",
                "query": NESTED,
                "variables": {"u": "{id}"},
                "objects": [{"id": "ben", "owner": "ben", "marker": "Uncle Tunde"}],
            },
            {
                "graphql": "/graphql",
                "query": DIRECT,
                "variables": {"id": "{id}"},
                "objects": [{"id": 2, "owner": "ben"}],
            },
        ],
    }
    data.update(overrides)
    return data


def config(**overrides):
    return parse(raw_config(**overrides))


def scan(fixed: bool):
    with Scanner(config(), client=fake_graphql(fixed), delay=0) as s:
        return {(f.target, f.identity): f for f in s.run()}


@pytest.mark.parametrize(
    ("body", "refused"),
    [
        ('{"data": {"user": {"accounts": [{"number": "1"}]}}}', None),
        ('{"data": {"account": null}}', "GraphQL data is null"),
        ('{"data": {"user": {"accounts": []}}}', "GraphQL data is null"),
        ('{"data": null, "errors": [{"message": "Staff only."}]}', "GraphQL error: Staff only."),
        ('{"data": {"user": {"accounts": null}}, "errors": [{"message": "No"}]}', "GraphQL error: No"),
        ("<html>gateway error</html>", None),
    ],
)
def test_graphql_view_spots_refusals_inside_a_200(body, refused):
    assert graphql_view(body)[1] == refused


def test_graphql_view_compares_data_only():
    a, _ = graphql_view('{"data": {"x": 1}, "extensions": {"cost": 3}}')
    b, _ = graphql_view('{"data": {"x": 1}, "extensions": {"cost": 9}}')
    assert a == b


def test_config_builds_a_post_with_the_id_in_the_variables():
    ep = config().endpoints[1]
    assert (ep.method, ep.path, ep.operation) == ("POST", "/graphql", "account")
    # An int id in the YAML stays an int, as an Int! variable needs.
    assert ep.graphql_body(ep.objects[0]) == {"query": DIRECT, "variables": {"id": 2}}
    assert config().endpoints[0].operation == "Accounts"


def test_config_refuses_mutations_unless_allowed():
    ep = {
        "graphql": "/graphql",
        "query": "# rename\nmutation { rename(id: $id) { ok } }",
        "variables": {"id": "{id}"},
        "objects": [{"id": 1, "owner": "ada"}],
    }
    with pytest.raises(ConfigError, match="GraphQL mutation can change server state"):
        config(endpoints=[ep])
    assert parse(raw_config(endpoints=[ep]), allow_unsafe_methods=True).endpoints[0].is_graphql


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"graphql": "graphql"}, "endpoint's path"),
        ({"query": ""}, "must be a GraphQL query"),
        ({"variables": {"u": "ben"}}, "must pass the object id"),
    ],
)
def test_config_validates_graphql_endpoints(change, message):
    ep = {
        "graphql": "/graphql",
        "query": NESTED,
        "variables": {"u": "{id}"},
        "objects": [{"id": "ben", "owner": "ben"}],
    }
    with pytest.raises(ConfigError, match=message):
        config(endpoints=[{**ep, **change}])


def test_nested_path_leak_is_vulnerable():
    f = scan(fixed=False)[("POST /graphql Accounts(ben)", "ada")]
    assert f.verdict is Verdict.VULNERABLE
    assert f.reason == "marker 'Uncle Tunde' in response"


def test_refusal_inside_a_200_is_enforced():
    findings = scan(fixed=True)
    f = findings[("POST /graphql Accounts(ben)", "ada")]
    assert (f.status, f.verdict, f.reason) == (
        200,
        Verdict.ENFORCED,
        "GraphQL error: You can only list your own accounts.",
    )
    direct = findings[("POST /graphql account(2)", "ada")]
    assert (direct.verdict, direct.reason) == (Verdict.ENFORCED, "GraphQL data is null")
    anon = findings[("POST /graphql Accounts(ben)", "anonymous")]
    assert (anon.verdict, anon.reason) == (Verdict.ENFORCED, "status 401")


def test_owner_refused_means_no_baseline():
    cfg = config(
        endpoints=[
            {
                "graphql": "/graphql",
                "query": DIRECT,
                "variables": {"id": "{id}"},
                "objects": [{"id": 1, "owner": "ben"}],
            }
        ]
    )
    with Scanner(cfg, client=fake_graphql(True), delay=0) as s:
        findings = list(s.run())
    assert {f.verdict for f in findings} == {Verdict.NO_BASELINE}
    assert findings[0].reason == "owner got GraphQL data is null"


def test_draft_reproduces_the_post_with_its_body():
    cfg = config()
    f = scan(fixed=False)[("POST /graphql Accounts(ben)", "ada")]
    draft = render(f, cfg)
    assert "curl -i -X POST 'http://lab.test/graphql'" in draft
    assert '--data \'{"query": "query Accounts' in draft
    assert '"variables": {"u": "ben"}' in draft
    assert "<ADA_AUTHORIZATION>" in draft and "ada-token" not in draft


def test_sarif_fingerprints_differ_per_object():
    findings = [f for f in scan(fixed=False).values()]
    results = json.loads(to_sarif(findings, config_path="scan.yaml", version="0"))["runs"][0]["results"]
    prints = [r["partialFingerprints"]["bolaProbe/v1"] for r in results]
    assert len(prints) == len(set(prints))


def test_cli_scans_graphql_endpoints(tmp_path, monkeypatch, capsys):
    path = tmp_path / "scan.yaml"
    path.write_text(
        """
base_url: http://lab.test
identities:
  ada: {headers: {Authorization: Bearer ada-token}}
  ben: {headers: {Authorization: Bearer ben-token}}
endpoints:
  - graphql: /graphql
    query: 'query Accounts($u: String!) { user(username: $u) { accounts { number memo payees } } }'
    variables: {u: "{id}"}
    objects:
      - {id: ben, owner: ben, marker: Uncle Tunde}
"""
    )
    real = Scanner.__init__

    def init(self, cfg, **kw):
        real(self, cfg, client=fake_graphql(False), delay=0)

    monkeypatch.setattr(Scanner, "__init__", init)
    assert cli.main([str(path), "--no-color"]) == cli.EXIT_FINDINGS
    assert "POST /graphql Accounts(ben)" in capsys.readouterr().out


def test_ids_from_the_environment_can_be_sent_as_numbers(monkeypatch):
    monkeypatch.setenv("BEN_ACCOUNT", "2")
    ep = {
        "graphql": "/graphql",
        "query": DIRECT,
        "variables": {"id": "{id:int}"},
        "objects": [{"id": "${BEN_ACCOUNT}", "owner": "ben"}],
    }
    parsed = config(endpoints=[ep]).endpoints[0]
    assert parsed.graphql_body(parsed.objects[0])["variables"] == {"id": 2}
    monkeypatch.setenv("BEN_ACCOUNT", "two")
    with pytest.raises(ConfigError, match="must be a whole number"):
        config(endpoints=[ep])


def test_rest_object_ids_expand_environment_variables(monkeypatch):
    monkeypatch.setenv("ORDER", "1001")
    cfg = config(endpoints=[{"path": "/orders/{id}", "objects": [{"id": "${ORDER}", "owner": "ada"}]}])
    assert cfg.endpoints[0].url_path(cfg.endpoints[0].objects[0]) == "/orders/1001"
