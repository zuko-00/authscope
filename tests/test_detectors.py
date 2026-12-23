import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from authscope.detectors import evaluate, extract_json_keys, key_similarity, sensitive_fields_in
from authscope.models import ProbeResult, Severity


def probe(status, body, profile="p"):
    return ProbeResult(
        profile_name=profile,
        status=status,
        elapsed_ms=1.0,
        body_text=body,
        content_length=len(body),
        headers={},
    )


def test_extract_json_keys_nested():
    keys = extract_json_keys('{"a": {"b": 1}, "c": [{"d": 2}]}')
    assert "a" in keys and "a.b" in keys and "c" in keys and "c[].d" in keys


def test_key_similarity_identical():
    assert key_similarity({"a", "b"}, {"a", "b"}) == 1.0


def test_key_similarity_empty_both():
    assert key_similarity(set(), set()) == 1.0


def test_evaluate_flags_cross_role_access():
    owner = probe(200, '{"id": 101, "email": "a@example.com"}')
    tested = probe(200, '{"id": 101, "email": "a@example.com"}')
    verdict = evaluate("GET", owner, tested, negative_control=None, expected_owner_status=200)
    assert verdict is not None
    severity, confidence, reason = verdict
    assert severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
    assert confidence == "confirmed"


def test_evaluate_ignores_correct_denial():
    owner = probe(200, '{"id": 101}')
    tested = probe(403, '{"error": "forbidden"}')
    verdict = evaluate("GET", owner, tested, negative_control=None, expected_owner_status=200)
    assert verdict is None


def test_evaluate_downgrades_when_endpoint_has_no_auth_at_all():
    owner = probe(200, '{"id": 101, "email": "a@example.com"}')
    tested = probe(200, '{"id": 101, "email": "a@example.com"}')
    anon = probe(200, '{"id": 101, "email": "a@example.com"}')
    verdict = evaluate("GET", owner, tested, negative_control=anon, expected_owner_status=200)
    assert verdict is not None
    severity, confidence, reason = verdict
    assert confidence == "needs_review"


def test_evaluate_ignores_unreliable_baseline():
    owner = probe(500, "")
    tested = probe(200, "{}")
    assert evaluate("GET", owner, tested, None, expected_owner_status=200) is None


def test_state_changing_method_scores_higher():
    owner = probe(200, '{"id": 101}')
    tested = probe(200, '{"id": 101}')
    get_verdict = evaluate("GET", owner, tested, None, 200)
    delete_verdict = evaluate("DELETE", owner, tested, None, 200)
    assert delete_verdict[0].rank > get_verdict[0].rank


def test_sensitive_fields_detected():
    hits = sensitive_fields_in('{"email": "a@b.com", "ssn": "123-45-6789", "name": "Sac"}')
    assert "email" in hits and "ssn" in hits and "name" not in hits
