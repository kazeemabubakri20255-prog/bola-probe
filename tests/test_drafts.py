import json

from bola_probe import cli
from bola_probe.compare import Verdict
from bola_probe.config import parse
from bola_probe.drafts import redact, render, write_drafts
from bola_probe.engine import Finding

TOKEN_A = "Bearer alice-secret-token-123"
TOKEN_B = "Bearer bob-secret-token-456"

CFG = parse(
    {
        "base_url": "https://api.example.test",
        "identities": {
            "alice": {"headers": {"Authorization": TOKEN_A}},
            "bob": {"headers": {"Authorization": TOKEN_B}, "cookies": {"session": "bob-cookie-789"}},
            "anonymous": {},
        },
        "endpoints": [{"path": "/orders/{id}", "objects": [{"id": 1, "owner": "alice"}]}],
    }
)


def finding(verdict=Verdict.VULNERABLE, identity="bob", excerpt='{"id": 1, "owner": "alice"}'):
    return Finding(
        method="GET",
        path="/orders/1",
        object_id="1",
        owner="alice",
        identity=identity,
        owner_status=200,
        status=200,
        similarity=1.0,
        verdict=verdict,
        reason="body matches owner (1.00)",
        config_line=7,
        excerpt=excerpt,
    )


def test_draft_never_contains_credentials():
    # The API echoes bob's bare token back; it must not survive into the draft.
    text = render(finding(excerpt='{"debug": "token bob-secret-token-456 cookie bob-cookie-789"}'), CFG)
    for secret in ("alice-secret-token-123", "bob-secret-token-456", "bob-cookie-789"):
        assert secret not in text
    assert "[REDACTED]" in text


def test_curl_uses_shell_safe_placeholders():
    text = render(finding(), CFG)
    assert "-H 'Authorization: <ALICE_AUTHORIZATION>'" in text
    assert "-H 'Authorization: <BOB_AUTHORIZATION>'" in text
    assert "-H 'Cookie: session=<BOB_SESSION>'" in text
    assert "https://api.example.test/orders/1" in text


def test_draft_says_it_is_a_draft_and_leaves_severity_open():
    text = render(finding(), CFG)
    assert text.startswith("# [Draft]")
    assert "Not set." in text
    assert "CVSS" not in text


def test_only_vulnerable_findings_get_drafts(tmp_path):
    findings = [finding(), finding(Verdict.REVIEW, identity="anonymous"), finding(Verdict.ENFORCED)]
    written = write_drafts(findings, CFG, tmp_path / "drafts")
    assert [p.name for p in written] == ["01-get-orders-1-as-bob.md"]


def test_redact_handles_values_that_contain_each_other():
    cfg = parse(
        {
            "base_url": "http://t",
            "identities": {
                "a": {"headers": {"X-Key": "abcdefgh"}},
                "b": {"headers": {"X-Key": "abcdefgh-longer"}},
            },
            "endpoints": [{"path": "/o/{id}", "objects": [{"id": 1, "owner": "a"}]}],
        }
    )
    assert redact("k=abcdefgh-longer", cfg) == "k=[REDACTED]"


def test_excerpt_stays_out_of_json():
    from bola_probe.report import to_json

    row = json.loads(to_json([finding()]))["findings"][0]
    assert "excerpt" not in row


def test_cli_writes_drafts_for_the_demo(tmp_path, monkeypatch):
    import httpx
    from test_engine import DEMO_CONFIG, Clock, fake_api

    from bola_probe.engine import Scanner

    real_init = Scanner.__init__

    def init(self, config, **kw):
        kw["client"] = httpx.Client(transport=Clock(fake_api(False)))
        kw["delay"] = 0
        real_init(self, config, **kw)

    monkeypatch.setattr(Scanner, "__init__", init)
    out = tmp_path / "drafts"
    assert cli.main([str(DEMO_CONFIG), "--drafts", str(out), "--fail-on", "never"]) == cli.EXIT_OK
    names = sorted(p.name for p in out.iterdir())
    assert names == ["01-get-api-orders-1001-as-bob.md", "02-get-api-orders-1002-as-alice.md"]
    assert "12 Akoka Rd" in (out / names[0]).read_text()
