from src.analyzer import SecurityAnalyzer
from src.models import TLSInfo


def test_all_security_headers_present():
    analyzer = SecurityAnalyzer()

    headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "Content-Security-Policy": "default-src 'self'; object-src 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "camera=(), microphone=()",
    }

    findings = analyzer.analyze_headers(headers)

    assert any(
        finding.name == "Strict-Transport-Security"
        and finding.status == "PASS"
        for finding in findings
    )

    assert any(
        finding.name == "Content-Security-Policy"
        and finding.status == "PASS"
        for finding in findings
    )

    assert any(
        finding.name == "X-Content-Type-Options"
        and finding.status == "PASS"
        for finding in findings
    )


def test_missing_security_headers():
    analyzer = SecurityAnalyzer()

    findings = analyzer.analyze_headers({})

    assert any(
        finding.name == "Strict-Transport-Security"
        and finding.status == "FAIL"
        for finding in findings
    )

    assert any(
        finding.name == "Content-Security-Policy"
        and finding.status == "FAIL"
        for finding in findings
    )


def test_hsts_short_max_age():
    analyzer = SecurityAnalyzer()

    headers = {
        "Strict-Transport-Security": "max-age=1000",
    }

    findings = analyzer.analyze_headers(headers)

    hsts = next(
        finding
        for finding in findings
        if finding.name == "Strict-Transport-Security"
    )

    assert hsts.status == "WARN"
    assert hsts.severity == "MEDIUM"


def test_csp_frame_ancestors_provides_clickjacking_protection():
    analyzer = SecurityAnalyzer()

    headers = {
        "Content-Security-Policy": (
            "default-src 'self'; frame-ancestors 'none'"
        ),
    }

    findings = analyzer.analyze_headers(headers)

    clickjacking = next(
        finding
        for finding in findings
        if finding.name == "Clickjacking Protection"
    )

    assert clickjacking.status == "PASS"


def test_weak_csp_is_detected():
    analyzer = SecurityAnalyzer()

    headers = {
        "Content-Security-Policy": (
            "default-src *; script-src 'unsafe-inline'"
        ),
    }

    findings = analyzer.analyze_headers(headers)

    csp = next(
        finding
        for finding in findings
        if finding.name == "Content-Security-Policy"
    )

    assert csp.status == "WARN"
    assert csp.severity == "MEDIUM"


def test_secure_cookie():
    analyzer = SecurityAnalyzer()

    cookies = [
        "session=abc123; Secure; HttpOnly; SameSite=Strict"
    ]

    findings = analyzer.analyze_cookies(cookies)

    assert any(
        finding.name == "Cookie Secure: session"
        and finding.status == "PASS"
        for finding in findings
    )

    assert any(
        finding.name == "Cookie HttpOnly: session"
        and finding.status == "PASS"
        for finding in findings
    )


def test_insecure_cookie():
    analyzer = SecurityAnalyzer()

    cookies = [
        "session=abc123"
    ]

    findings = analyzer.analyze_cookies(cookies)

    secure = next(
        finding
        for finding in findings
        if finding.name == "Cookie Secure: session"
    )

    assert secure.status == "FAIL"
    assert secure.severity == "HIGH"


def test_valid_tls():
    analyzer = SecurityAnalyzer()

    tls = TLSInfo(
        valid=True,
        hostname_match=True,
        tls_version="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
    )

    findings = analyzer.analyze_tls(tls)

    assert all(
        finding.status == "PASS"
        for finding in findings
    )


def test_invalid_tls_is_critical():
    analyzer = SecurityAnalyzer()

    tls = TLSInfo(
        valid=False,
        hostname_match=False,
        error="certificate verify failed",
    )

    findings = analyzer.analyze_tls(tls)

    certificate = next(
        finding
        for finding in findings
        if finding.name == "TLS Certificate"
    )

    assert certificate.status == "FAIL"
    assert certificate.severity == "CRITICAL"
    assert certificate.score_impact == 40


def test_empty_findings_have_perfect_score():
    analyzer = SecurityAnalyzer()

    score, risk = analyzer.calculate_score([])

    assert score == 100
    assert risk == "LOW"


def test_score_is_bounded():
    analyzer = SecurityAnalyzer()

    findings = [
        TLSInfo(
            valid=False,
            hostname_match=False,
        )
    ]

    # Deliberately test score boundaries directly.
    from src.models import SecurityFinding

    security_findings = [
        SecurityFinding(
            name="Critical issue",
            status="FAIL",
            severity="CRITICAL",
            description="Test",
            recommendation="Fix",
            score_impact=200,
        )
    ]

    score, risk = analyzer.calculate_score(security_findings)

    assert score == 0
    assert risk == "CRITICAL"