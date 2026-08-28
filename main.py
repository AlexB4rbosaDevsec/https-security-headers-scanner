import argparse
import sys

from src.analyzer import SecurityAnalyzer
from src.scanner import HTTPSScanner


def print_finding(finding):
    status = finding.status

    if status == "PASS":
        symbol = "[PASS]"
    elif status == "WARN":
        symbol = "[WARN]"
    elif status == "FAIL":
        symbol = "[FAIL]"
    else:
        symbol = "[INFO]"

    print(
        f"{symbol:<8} "
        f"{finding.name:<35} "
        f"{finding.severity}"
    )


def print_report(data, findings, score, risk):
    print("\n" + "=" * 70)
    print("             HTTPS SECURITY HEADERS SCANNER")
    print("=" * 70)

    print(f"\nTarget: {data['url']}")
    print(f"HTTP Status: {data['status_code']}")

    print("\nSecurity Findings")
    print("-" * 70)

    for finding in findings:
        print_finding(finding)

    print("\n" + "=" * 70)
    print(f"SECURITY SCORE: {score}/100")
    print(f"RISK LEVEL: {risk}")
    print("=" * 70)

    recommendations = [
        finding
        for finding in findings
        if finding.status in ("FAIL", "WARN")
    ]

    if recommendations:
        print("\nRecommendations")
        print("-" * 70)

        for finding in recommendations:
            print(
                f"[{finding.severity}] "
                f"{finding.name}: "
                f"{finding.recommendation}"
            )

    print()


def main():
    parser = argparse.ArgumentParser(
        description="Passive HTTPS security headers scanner."
    )

    parser.add_argument(
        "target",
        help="Target HTTPS URL, for example https://example.com",
    )

    args = parser.parse_args()

    scanner = HTTPSScanner()
    analyzer = SecurityAnalyzer()

    try:
        print("\n[*] Scanning target...")

        data = scanner.scan(args.target)

        findings = []

        # Analyze HTTP security headers
        findings.extend(
            analyzer.analyze_headers(data["headers"])
        )

        # Analyze raw Set-Cookie headers
        findings.extend(
            analyzer.analyze_cookies(
                data["set_cookie_headers"]
            )
        )

        # Analyze TLS configuration
        findings.extend(
            analyzer.analyze_tls(data["tls"])
        )

        # Calculate final security score
        score, risk = analyzer.calculate_score(findings)

        # Display final report
        print_report(
            data,
            findings,
            score,
            risk,
        )

    except ValueError as error:
        print(f"\n[ERROR] {error}")
        sys.exit(1)

    except Exception as error:
        print(f"\n[ERROR] Scan failed: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()