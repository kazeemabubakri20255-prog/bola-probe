import json

from bola_probe.compare import Verdict
from bola_probe.engine import Finding
from bola_probe.report import to_json, to_sarif, to_table


def finding(verdict, identity="bob", line=6, reason="marker '12 Akoka Rd' in response"):
    return Finding(
        method="GET",
        path="/api/orders/1001",
        object_id="1001",
        owner="alice",
        identity=identity,
        owner_status=200,
        status=200 if verdict is not Verdict.ENFORCED else 403,
        similarity=1.0 if verdict is Verdict.VULNERABLE else 0.0,
        verdict=verdict,
        reason=reason,
        config_line=line,
    )


FINDINGS = [
    finding(Verdict.ENFORCED, identity="anonymous", reason="status 403"),
    finding(Verdict.VULNERABLE),
    finding(Verdict.REVIEW, identity="carol", reason="2xx, body differs (0.40)"),
]


def sarif():
    return json.loads(to_sarif(FINDINGS, config_path="scans\\orders.yaml", version="9.9.9"))


def test_sarif_has_one_result_per_failing_finding():
    run = sarif()["runs"][0]
    assert sarif()["version"] == "2.1.0"
    assert run["tool"]["driver"]["version"] == "9.9.9"
    assert [r["ruleId"] for r in run["results"]] == ["BOLA001", "BOLA002"]
    assert [r["level"] for r in run["results"]] == ["error", "warning"]


def test_sarif_points_at_the_config_line():
    loc = sarif()["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert loc == {"artifactLocation": {"uri": "scans/orders.yaml"}, "region": {"startLine": 6}}


def test_sarif_rules_cover_every_result_and_carry_severity():
    run = sarif()["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run["results"]} <= rule_ids
    vuln_rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "BOLA001")
    assert vuln_rule["properties"]["security-severity"] == "8.1"


def test_sarif_fingerprints_are_stable_and_unique():
    fps = [r["partialFingerprints"]["bolaProbe/v1"] for r in sarif()["runs"][0]["results"]]
    assert len(set(fps)) == len(fps)
    assert fps == [r["partialFingerprints"]["bolaProbe/v1"] for r in sarif()["runs"][0]["results"]]


def test_sarif_with_no_findings_is_still_valid():
    log = json.loads(
        to_sarif([finding(Verdict.ENFORCED, reason="status 403")], config_path="c.yaml", version="1")
    )
    assert log["runs"][0]["results"] == []


def test_table_lists_worst_first_with_reasons():
    lines = to_table(FINDINGS).splitlines()
    assert lines[0].split()[-1] == "WHY"
    assert lines[1].startswith("vulnerable") and "12 Akoka Rd" in lines[1]
    assert lines[3].startswith("enforced")
    assert lines[-1] == "vulnerable: 1  review: 1  no-baseline: 0  enforced: 1"


def test_json_includes_reason_and_line():
    row = json.loads(to_json(FINDINGS))["findings"][1]
    assert row["reason"].startswith("marker") and row["config_line"] == 6
