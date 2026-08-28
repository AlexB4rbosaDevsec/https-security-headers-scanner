import re
from http.cookies import SimpleCookie

from src.models import SecurityFinding, TLSInfo


class SecurityAnalyzer:

    SECURITY_HEADERS = {
        "strict-transport-security": {
            "severity": "HIGH",
            "impact": 15,
            "description": (
                "HSTS helps prevent protocol downgrade attacks "
                "and cookie hijacking over insecure connections."
            ),
            "recommendation": (
                "Configure Strict-Transport-Security with an appropriate "
                "max-age value."
            ),
        },
        "content-security-policy": {
            "severity": "HIGH",
            "impact": 15,
            "description": (
                "CSP provides defense-in-depth against XSS and "
                "other content injection attacks."
            ),
            "recommendation": (
                "Implement a restrictive Content-Security-Policy "
                "appropriate for the application."
            ),
        },
        "x-content-type-options": {
            "severity": "MEDIUM",
            "impact": 7,
            "description": (
                "Prevents browsers from MIME-sniffing certain responses."
            ),
            "recommendation": (
                "Set X-Content-Type-Options to 'nosniff'."
            ),
        },
        "referrer-policy": {
            "severity": "LOW",
            "impact": 3,
            "description": (
                "Controls how much referrer information is exposed "
                "to other origins."
            ),
            "recommendation": (
                "Configure an explicit Referrer-Policy such as "
                "strict-origin-when-cross-origin."
            ),
        },
        "permissions-policy": {
            "severity": "LOW",
            "impact": 2,
            "description": (
                "Controls access to browser features such as camera, "
                "microphone and geolocation."
            ),
            "recommendation": (
                "Configure Permissions-Policy according to the "
                "application's requirements."
            ),
        },
    }

    def analyze_headers(
        self,
        headers: dict,
    ) -> list[SecurityFinding]:

        findings = []

        normalized = {
            key.lower(): value.strip()
            for key, value in headers.items()
        }

        # ---------------------------------------------------------
        # HSTS
        # ---------------------------------------------------------

        if "strict-transport-security" in normalized:

            hsts = normalized["strict-transport-security"]

            max_age = self._extract_max_age(hsts)

            if max_age is None:

                findings.append(
                    SecurityFinding(
                        name="Strict-Transport-Security",
                        status="WARN",
                        severity="MEDIUM",
                        description=(
                            "HSTS is present but max-age could not "
                            "be validated."
                        ),
                        recommendation=(
                            "Configure HSTS with an explicit max-age."
                        ),
                        score_impact=5,
                    )
                )

            elif max_age < 31536000:

                findings.append(
                    SecurityFinding(
                        name="Strict-Transport-Security",
                        status="WARN",
                        severity="MEDIUM",
                        description=(
                            f"HSTS max-age is {max_age} seconds."
                        ),
                        recommendation=(
                            "Consider using max-age of at least "
                            "31536000 seconds."
                        ),
                        score_impact=5,
                    )
                )

            else:

                findings.append(
                    SecurityFinding(
                        name="Strict-Transport-Security",
                        status="PASS",
                        severity="INFO",
                        description=(
                            "HSTS is enabled with an appropriate "
                            "max-age."
                        ),
                        recommendation="No action required.",
                    )
                )

        else:

            findings.append(
                SecurityFinding(
                    name="Strict-Transport-Security",
                    status="FAIL",
                    severity="HIGH",
                    description=(
                        "HSTS is not present on this HTTPS response."
                    ),
                    recommendation=(
                        "Configure Strict-Transport-Security "
                        "with an appropriate max-age."
                    ),
                    score_impact=15,
                )
            )

        # ---------------------------------------------------------
        # CSP
        # ---------------------------------------------------------

        csp = normalized.get("content-security-policy")

        if csp:

            if self._is_weak_csp(csp):

                findings.append(
                    SecurityFinding(
                        name="Content-Security-Policy",
                        status="WARN",
                        severity="MEDIUM",
                        description=(
                            "CSP is present but contains potentially "
                            "weak directives."
                        ),
                        recommendation=(
                            "Review CSP directives and avoid overly "
                            "permissive sources such as '*'."
                        ),
                        score_impact=8,
                    )
                )

            else:

                findings.append(
                    SecurityFinding(
                        name="Content-Security-Policy",
                        status="PASS",
                        severity="INFO",
                        description=(
                            "A Content-Security-Policy is configured."
                        ),
                        recommendation="No action required.",
                    )
                )

        else:

            findings.append(
                SecurityFinding(
                    name="Content-Security-Policy",
                    status="FAIL",
                    severity="HIGH",
                    description=(
                        "Content-Security-Policy is not present."
                    ),
                    recommendation=(
                        "Implement a restrictive CSP appropriate "
                        "for the application."
                    ),
                    score_impact=15,
                )
            )

        # ---------------------------------------------------------
        # X-Content-Type-Options
        # ---------------------------------------------------------

        value = normalized.get("x-content-type-options")

        if value and value.lower() == "nosniff":

            findings.append(
                SecurityFinding(
                    name="X-Content-Type-Options",
                    status="PASS",
                    severity="INFO",
                    description=(
                        "MIME sniffing protection is enabled."
                    ),
                    recommendation="No action required.",
                )
            )

        else:

            findings.append(
                SecurityFinding(
                    name="X-Content-Type-Options",
                    status="FAIL",
                    severity="MEDIUM",
                    description=(
                        "X-Content-Type-Options is missing or "
                        "not configured as 'nosniff'."
                    ),
                    recommendation=(
                        "Set X-Content-Type-Options to 'nosniff'."
                    ),
                    score_impact=7,
                )
            )

        # ---------------------------------------------------------
        # Clickjacking protection
        # ---------------------------------------------------------

        x_frame = normalized.get("x-frame-options")

        frame_ancestors = self._has_frame_ancestors(csp)

        if x_frame or frame_ancestors:

            findings.append(
                SecurityFinding(
                    name="Clickjacking Protection",
                    status="PASS",
                    severity="INFO",
                    description=(
                        "The application exposes clickjacking "
                        "protection through X-Frame-Options or CSP."
                    ),
                    recommendation="No action required.",
                )
            )

        else:

            findings.append(
                SecurityFinding(
                    name="Clickjacking Protection",
                    status="WARN",
                    severity="MEDIUM",
                    description=(
                        "Neither X-Frame-Options nor CSP "
                        "frame-ancestors was detected."
                    ),
                    recommendation=(
                        "Configure X-Frame-Options or CSP "
                        "frame-ancestors where appropriate."
                    ),
                    score_impact=6,
                )
            )

        # ---------------------------------------------------------
        # Referrer Policy
        # ---------------------------------------------------------

        if "referrer-policy" in normalized:

            findings.append(
                SecurityFinding(
                    name="Referrer-Policy",
                    status="PASS",
                    severity="INFO",
                    description=(
                        "An explicit Referrer-Policy is configured."
                    ),
                    recommendation="No action required.",
                )
            )

        else:

            findings.append(
                SecurityFinding(
                    name="Referrer-Policy",
                    status="WARN",
                    severity="LOW",
                    description=(
                        "No explicit Referrer-Policy was detected."
                    ),
                    recommendation=(
                        "Configure an explicit Referrer-Policy."
                    ),
                    score_impact=3,
                )
            )

        # ---------------------------------------------------------
        # Permissions Policy
        # ---------------------------------------------------------

        if "permissions-policy" in normalized:

            findings.append(
                SecurityFinding(
                    name="Permissions-Policy",
                    status="PASS",
                    severity="INFO",
                    description=(
                        "Permissions-Policy is configured."
                    ),
                    recommendation="No action required.",
                )
            )

        else:

            findings.append(
                SecurityFinding(
                    name="Permissions-Policy",
                    status="INFO",
                    severity="LOW",
                    description=(
                        "Permissions-Policy was not detected."
                    ),
                    recommendation=(
                        "Consider configuring Permissions-Policy "
                        "for browser features used by the application."
                    ),
                    score_impact=0,
                )
            )

        return findings

    # -------------------------------------------------------------
    # Cookies
    # -------------------------------------------------------------

    def analyze_cookies(
        self,
        set_cookie_headers: list[str],
    ) -> list[SecurityFinding]:

        findings = []

        if not set_cookie_headers:

            findings.append(
                SecurityFinding(
                    name="Cookie Security",
                    status="INFO",
                    severity="INFO",
                    description=(
                        "No Set-Cookie headers were returned."
                    ),
                    recommendation=(
                        "No cookie-specific checks were applicable."
                    ),
                )
            )

            return findings

        for header in set_cookie_headers:

            cookie = SimpleCookie()

            try:
                cookie.load(header)
            except Exception:
                continue

            for name, morsel in cookie.items():

                # Secure
                if morsel["secure"]:

                    findings.append(
                        SecurityFinding(
                            name=f"Cookie Secure: {name}",
                            status="PASS",
                            severity="INFO",
                            description=(
                                "Cookie is restricted to HTTPS."
                            ),
                            recommendation="No action required.",
                        )
                    )

                else:

                    findings.append(
                        SecurityFinding(
                            name=f"Cookie Secure: {name}",
                            status="FAIL",
                            severity="HIGH",
                            description=(
                                "Cookie does not have the Secure attribute."
                            ),
                            recommendation=(
                                "Set the Secure attribute for cookies "
                                "that should only travel over HTTPS."
                            ),
                            score_impact=10,
                        )
                    )

                # HttpOnly
                if morsel["httponly"]:

                    findings.append(
                        SecurityFinding(
                            name=f"Cookie HttpOnly: {name}",
                            status="PASS",
                            severity="INFO",
                            description=(
                                "Cookie is protected from normal "
                                "JavaScript access."
                            ),
                            recommendation="No action required.",
                        )
                    )

                else:

                    findings.append(
                        SecurityFinding(
                            name=f"Cookie HttpOnly: {name}",
                            status="WARN",
                            severity="MEDIUM",
                            description=(
                                "Cookie does not have the HttpOnly "
                                "attribute."
                            ),
                            recommendation=(
                                "Use HttpOnly for cookies that do not "
                                "require client-side JavaScript access."
                            ),
                            score_impact=5,
                        )
                    )

                # SameSite
                if morsel["samesite"]:

                    findings.append(
                        SecurityFinding(
                            name=f"Cookie SameSite: {name}",
                            status="PASS",
                            severity="INFO",
                            description=(
                                f"SameSite is configured as "
                                f"{morsel['samesite']}."
                            ),
                            recommendation="No action required.",
                        )
                    )

                else:

                    findings.append(
                        SecurityFinding(
                            name=f"Cookie SameSite: {name}",
                            status="WARN",
                            severity="MEDIUM",
                            description=(
                                "Cookie does not have a SameSite "
                                "attribute."
                            ),
                            recommendation=(
                                "Configure SameSite according to "
                                "the application's cross-site requirements."
                            ),
                            score_impact=5,
                        )
                    )

        return findings

    # -------------------------------------------------------------
    # TLS
    # -------------------------------------------------------------

    @staticmethod
    def analyze_tls(tls: TLSInfo) -> list[SecurityFinding]:

        findings = []

        if not tls.valid:

            findings.append(
                SecurityFinding(
                    name="TLS Certificate",
                    status="FAIL",
                    severity="CRITICAL",
                    description=(
                        "TLS certificate validation failed."
                    ),
                    recommendation=(
                        "Install a valid certificate issued for "
                        "the target hostname."
                    ),
                    score_impact=40,
                )
            )

            return findings

        findings.append(
            SecurityFinding(
                name="TLS Certificate",
                status="PASS",
                severity="INFO",
                description=(
                    "TLS certificate validation succeeded."
                ),
                recommendation="No action required.",
            )
        )

        findings.append(
            SecurityFinding(
                name="Certificate Hostname",
                status="PASS",
                severity="INFO",
                description=(
                    "Certificate hostname validation succeeded."
                ),
                recommendation="No action required.",
            )
        )

        if tls.tls_version in {"TLSv1.2", "TLSv1.3"}:

            findings.append(
                SecurityFinding(
                    name="TLS Version",
                    status="PASS",
                    severity="INFO",
                    description=(
                        f"Negotiated TLS version: {tls.tls_version}."
                    ),
                    recommendation="No action required.",
                )
            )

        else:

            findings.append(
                SecurityFinding(
                    name="TLS Version",
                    status="FAIL",
                    severity="HIGH",
                    description=(
                        f"Potentially outdated TLS version: "
                        f"{tls.tls_version}."
                    ),
                    recommendation=(
                        "Use TLS 1.2 or TLS 1.3."
                    ),
                    score_impact=15,
                )
            )

        return findings

    # -------------------------------------------------------------
    # Scoring
    # -------------------------------------------------------------

    @staticmethod
    def calculate_score(
        findings: list[SecurityFinding],
    ) -> tuple[int, str]:

        score = 100

        for finding in findings:
            score -= finding.score_impact

        score = max(0, min(score, 100))

        if score >= 90:
            risk = "LOW"

        elif score >= 75:
            risk = "MEDIUM"

        elif score >= 50:
            risk = "HIGH"

        else:
            risk = "CRITICAL"

        return score, risk

    # -------------------------------------------------------------
    # Helpers
    # -------------------------------------------------------------

    @staticmethod
    def _extract_max_age(value: str):

        match = re.search(
            r"max-age\s*=\s*(\d+)",
            value,
            re.IGNORECASE,
        )

        if not match:
            return None

        return int(match.group(1))

    @staticmethod
    def _is_weak_csp(value: str) -> bool:

        weak_patterns = [
            r"default-src\s+\*",
            r"script-src\s+\*",
            r"script-src[^;]*'unsafe-inline'",
            r"script-src[^;]*'unsafe-eval'",
        ]

        return any(
            re.search(
                pattern,
                value,
                re.IGNORECASE,
            )
            for pattern in weak_patterns
        )

    @staticmethod
    def _has_frame_ancestors(csp: str | None) -> bool:

        if not csp:
            return False

        return bool(
            re.search(
                r"frame-ancestors\s+",
                csp,
                re.IGNORECASE,
            )
        )