import json
from pathlib import Path

import httpx
import pytest

from bola_probe import cli
from bola_probe.compare import Verdict
from bola_probe.config import load, parse
from bola_probe.engine import ScanError, Scanner

DEMO_CONFIG = Path(__file__).resolve().parents[1] / "examples" / "demo.yaml"
TOKENS = {"Bearer alice-token": "alice", "Bearer bob-token": "bob"}
ORDERS = {"1001": "alice", "1002": "bob"}
ADDRESSES = {"1001": "12 Akoka Rd", "1002": "4 Yaba St"}  # the markers in examples/demo.yaml


def fake_api(fixed: bool):
    """Mirror of examples/demo_api.py's order logic, served in-process."""

    def handler(request: httpx.Request) -> httpx.Response:
        user = TOKENS.get(request.headers.get("Authorization", ""))
        if user is None:
            return httpx.Response(401, json={"error": "authentication required"})
        kind, oid = request.url.path.split("/")[2:4]
        if kind == "orders" and oid in ORDERS:
            if fixed and ORDERS[oid] != user:
                return httpx.Response(404, json={"error": "not found"})
            return httpx.Response(
                200,
                json={
                    "id": oid,
                    "owner": ORDERS[oid],
                    "address": ADDRESSES[oid],
                    "served_at": request.headers["X-T"],
                },
            )
        if kind == "users":
            return httpx.Response(200 if oid == user else 403, json={"user": oid})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


class Clock(httpx.BaseTransport):
    """Gives each request a different served_at so ignore_fields is exercised."""

    def __init__(self, transport):
        self.n = 0
        self.transport = transport

    def handle_request(self, request):
        self.n += 1
        request.headers["X-T"] = str(self.n)
        return self.transport.handle_request(request)


def scan(fixed: bool):
    cfg = load(DEMO_CONFIG)
    client = httpx.Client(transport=Clock(fake_api(fixed)))
    with Scanner(cfg, client=client, delay=0) as s:
        return list(s.run())


def test_vulnerable_api_flags_cross_user_order_access():
    findings = scan(fixed=False)
    vulns = {(f.path, f.identity) for f in findings if f.verdict is Verdict.VULNERABLE}
    assert vulns == {("/api/orders/1001", "bob"), ("/api/orders/1002", "alice")}


def test_anonymous_and_profiles_are_enforced():
    for f in scan(fixed=False):
        if f.identity == "anonymous" or f.path.startswith("/api/users/"):
            assert f.verdict is Verdict.ENFORCED, f


def test_fixed_api_has_no_findings():
    findings = scan(fixed=True)
    assert len(findings) == 8  # 4 objects x 2 non-owner identities
    assert all(f.verdict is Verdict.ENFORCED for f in findings)


def test_delay_is_applied_between_requests_only():
    pauses = []
    cfg = load(DEMO_CONFIG)
    client = httpx.Client(transport=Clock(fake_api(True)))
    with Scanner(cfg, client=client, delay=0.5, sleep=pauses.append) as s:
        list(s.run())
    assert pauses == [0.5] * 11  # 12 requests: 4 owner baselines + 8 cross-identity


def test_cookies_are_sent_per_identity():
    seen = []

    def handler(request):
        seen.append(request.headers.get("Cookie"))
        return httpx.Response(200, text="ok")

    cfg = parse(
        {
            "base_url": "http://t",
            "identities": {"a": {"cookies": {"sid": "1"}}, "b": {"cookies": {"sid": "2"}}},
            "endpoints": [{"path": "/x/{id}", "objects": [{"id": 1, "owner": "a"}]}],
        }
    )
    with Scanner(cfg, client=httpx.Client(transport=httpx.MockTransport(handler)), delay=0) as s:
        list(s.run())
    assert seen == ["sid=1", "sid=2"]


def test_connection_errors_become_scan_errors():
    def handler(request):
        raise httpx.ConnectError("refused", request=request)

    cfg = load(DEMO_CONFIG)
    with (
        Scanner(cfg, client=httpx.Client(transport=httpx.MockTransport(handler)), delay=0) as s,
        pytest.raises(ScanError, match="as alice"),
    ):
        list(s.run())


def test_cli_exit_codes_and_json(monkeypatch, tmp_path, capsys):
    real_init = Scanner.__init__

    def patched(fixed):
        def init(self, config, **kw):
            kw["client"] = httpx.Client(transport=Clock(fake_api(fixed)))
            kw["delay"] = 0
            real_init(self, config, **kw)

        monkeypatch.setattr(Scanner, "__init__", init)

    patched(fixed=False)
    out = tmp_path / "f.json"
    assert cli.main([str(DEMO_CONFIG), "--json", str(out), "--no-color"]) == cli.EXIT_FINDINGS
    report = json.loads(out.read_text())
    assert report["summary"]["vulnerable"] == 2
    assert "vulnerable: 2" in capsys.readouterr().out

    sarif = tmp_path / "f.sarif"
    assert cli.main([str(DEMO_CONFIG), "--sarif", str(sarif), "--fail-on", "never"]) == cli.EXIT_OK
    results = json.loads(sarif.read_text())["runs"][0]["results"]
    assert {r["ruleId"] for r in results} == {"BOLA001"}
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] > 1 for r in results)

    patched(fixed=True)
    assert cli.main([str(DEMO_CONFIG)]) == cli.EXIT_OK


def test_cli_config_error_exit_code(tmp_path, capsys):
    assert cli.main([str(tmp_path / "nope.yaml")]) == cli.EXIT_ERROR
    assert "config error" in capsys.readouterr().err
