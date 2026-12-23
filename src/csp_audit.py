"""OWASP-aligned Content-Security-Policy (CSP) directive risk analyzer."""

def parse_csp(header: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in header.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def audit_csp(header: str) -> dict:
    d = parse_csp(header)
    score = 100
    issues = []
    if not d:
        return {"score": 0, "issues": ["Missing Content-Security-Policy header"]}
    if "default-src" not in d:
        score -= 20
        issues.append("Missing default-src fallback directive")
    if "object-src" not in d or "'none'" not in d["object-src"]:
        score -= 15
        issues.append("Recommend object-src 'none' to block legacy plugins")
    if "frame-ancestors" not in d:
        score -= 10
        issues.append("Missing frame-ancestors (clickjacking defense)")
    script = d.get("script-src", d.get("default-src", []))
    if "'unsafe-inline'" in script:
        score -= 30
        issues.append("script-src permits 'unsafe-inline' (XSS risk)")
    if "'unsafe-eval'" in script:
        score -= 25
        issues.append("script-src permits 'unsafe-eval' (code-injection risk)")
    if "*" in script:
        score -= 25
        issues.append("Wildcard '*' in script-src allows untrusted origins")
    return {"score": max(0, score), "issues": issues}
