from src.csp_audit import audit_csp


def test_strict_csp_scores_100():
    strict = "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'"
    res = audit_csp(strict)
    assert res["score"] == 100 and res["issues"] == []


def test_weak_csp_penalized():
    weak = "script-src 'unsafe-inline' 'unsafe-eval' *"
    res = audit_csp(weak)
    assert res["score"] <= 10
    assert len(res["issues"]) >= 4
