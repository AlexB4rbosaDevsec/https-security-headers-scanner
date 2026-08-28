from dataclasses import dataclass, field
from typing import Optional


@dataclass
class SecurityFinding:
    name: str
    status: str
    severity: str
    description: str
    recommendation: str
    score_impact: int = 0


@dataclass
class TLSInfo:
    valid: bool
    hostname_match: bool
    tls_version: Optional[str] = None
    cipher: Optional[str] = None
    error: Optional[str] = None


@dataclass
class ScanResult:
    target: str
    final_url: str
    http_status: int
    https_enabled: bool
    tls: TLSInfo
    findings: list[SecurityFinding] = field(default_factory=list)
    score: int = 100
    risk_level: str = "LOW"

    @property
    def failed_findings(self) -> list[SecurityFinding]:
        return [
            finding
            for finding in self.findings
            if finding.status in {"FAIL", "WARN"}
        ]