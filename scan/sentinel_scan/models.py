"""Core data model for Sentinel-Scan findings."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[self.value]


@dataclass
class Finding:
    rule_id: str            # e.g. "SS-001"
    title: str
    severity: Severity
    file: str               # relative path of scanned artifact
    location: str           # e.g. "line 42" or "node: HTTP Request 'Ship msg'"
    line: int | None        # best-effort line number (None for n8n nodes)
    excerpt: str            # the matching line/fragment (SECRET MASKED)
    remediation: str
    category: str           # secrets | webhooks | injection | data-leak | config
    confidence: str         # high | medium | low
    fingerprint: str = field(default="", repr=False)

    def finalize(self) -> "Finding":
        h = hashlib.sha256(f"{self.rule_id}:{self.file}:{self.location}:{self.excerpt}".encode())
        self.fingerprint = h.hexdigest()[:16]
        return self

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


def mask_secret(text: str, keep: int = 4) -> str:
    """Mask the middle of a potential secret so reports never leak what they find."""
    s = text.strip()
    if len(s) <= keep * 2:
        return s[:keep] + "…" if len(s) > keep else s
    return s[:keep] + "…" + "*" * min(8, len(s) - keep * 2) + "…"


def summarize(findings: list[Finding]) -> dict:
    counts = {s.value: 0 for s in Severity}
    for f in findings:
        counts[f.severity.value] += 1
    return {
        "total": len(findings),
        "by_severity": counts,
        "verdict": _verdict(counts),
    }


def _verdict(c: dict) -> str:
    if c["critical"]:
        return "BLOCK — fix critical issues before production"
    if c["high"]:
        return "HOLD — high-severity issues require review"
    if c["medium"]:
        return "REVIEW — medium issues flagged, assess risk"
    return "PASS — no significant issues detected"


def findings_to_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2)