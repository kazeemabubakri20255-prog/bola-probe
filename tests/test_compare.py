from bola_probe.compare import Verdict, classify, normalize, similarity

OWNER = '{"id": 1, "owner": "alice", "total": 4500}'


def test_identical_body_is_vulnerable():
    assert classify(200, OWNER, 200, OWNER)[:2] == (Verdict.VULNERABLE, 1.0)


def test_key_order_does_not_matter():
    reordered = '{"total": 4500, "owner": "alice", "id": 1}'
    assert classify(200, OWNER, 200, reordered)[0] is Verdict.VULNERABLE


def test_denial_statuses_are_enforced():
    for status in (401, 403, 404):
        assert classify(200, OWNER, status, '{"error": "no"}')[:2] == (Verdict.ENFORCED, 0.0)


def test_redirect_and_server_error_are_not_leaks():
    assert classify(200, OWNER, 302, "")[0] is Verdict.ENFORCED
    assert classify(200, OWNER, 500, "boom")[0] is Verdict.ENFORCED


def test_different_2xx_body_needs_review():
    verdict, score, _ = classify(200, OWNER, 200, '{"error": "not yours", "code": 7}')
    assert verdict is Verdict.REVIEW
    assert score < 0.9


def test_owner_failure_means_no_baseline():
    assert classify(404, "", 200, OWNER)[:2] == (Verdict.NO_BASELINE, 0.0)


def test_ignore_fields_removes_volatile_values_at_any_depth():
    a = '{"id": 1, "meta": {"served_at": "10:00"}, "rows": [{"ts": 1}]}'
    b = '{"id": 1, "meta": {"served_at": "10:01"}, "rows": [{"ts": 2}]}'
    assert normalize(a, frozenset({"served_at", "ts"})) == normalize(b, frozenset({"served_at", "ts"}))
    assert classify(200, a, 200, b, ignore_fields=frozenset({"served_at", "ts"}))[0] is Verdict.VULNERABLE


def test_non_json_bodies_are_compared_as_text():
    assert normalize("  <h1>Order 1</h1>\n") == "<h1>Order 1</h1>"
    assert classify(200, "<h1>Order 1</h1>", 200, "<h1>Order 1</h1>")[0] is Verdict.VULNERABLE


def test_threshold_is_respected():
    a, b = '{"name": "alice", "n": 1}', '{"name": "alice", "n": 2}'
    score = similarity(normalize(a), normalize(b))
    assert classify(200, a, 200, b, threshold=score)[0] is Verdict.VULNERABLE
    assert classify(200, a, 200, b, threshold=min(1.0, score + 0.01))[0] is Verdict.REVIEW


def test_similarity_edge_cases():
    assert similarity("", "") == 1.0
    assert similarity("x", "") == 0.0


# Markers: values only the owner should ever see.

ORDER = '{"id": 1001, "owner": "alice", "email": "alice@example.test", "total": 4500}'


def test_marker_in_differently_shaped_response_is_vulnerable():
    # Same data, different envelope: similarity alone would only say "review".
    reshaped = '{"data": {"order": {"ref": 1001, "contact": "alice@example.test"}}, "ok": true}'
    plain = classify(200, ORDER, 200, reshaped)
    assert plain.verdict is Verdict.REVIEW
    marked = classify(200, ORDER, 200, reshaped, markers=("alice@example.test",))
    assert marked.verdict is Verdict.VULNERABLE
    assert "alice@example.test" in marked.reason


def test_marker_absent_falls_back_to_similarity():
    other = '{"error": "not yours"}'
    result = classify(200, ORDER, 200, other, markers=("alice@example.test",))
    assert result.verdict is Verdict.REVIEW


def test_marker_missing_from_owner_baseline_is_no_baseline():
    result = classify(200, ORDER, 200, ORDER, markers=("bob@example.test",))
    assert result.verdict is Verdict.NO_BASELINE
    assert "lacks marker" in result.reason


def test_marker_does_not_override_a_refusal():
    # A 403 that echoes the requested resource is still a refusal.
    result = classify(
        200,
        ORDER,
        403,
        '{"error": "forbidden", "email": "alice@example.test"}',
        markers=("alice@example.test",),
    )
    assert result[:2] == (Verdict.ENFORCED, 0.0)


def test_every_verdict_has_a_reason():
    cases = [(200, ORDER, 200, ORDER), (200, ORDER, 404, ""), (404, "", 200, ORDER), (200, ORDER, 200, "{}")]
    for args in cases:
        assert classify(*args).reason
