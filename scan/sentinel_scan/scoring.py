"""Security Score: 0-100 grade for scan results. Weighted severity deductions."""
from __future__ import annotations

# Deduction per finding, by severity. Tuned so a couple of criticals fail a scan.
DEDUCTIONS = {"critical": 40, "high": 15, "medium": 5, "low": 1, "info": 0}

GRADES = [
    (90, "A", "Production ready"),
    (75, "B", "Minor cleanup suggested"),
    (55, "C", "Fix before shipping"),
    (30, "D", "Significant risk — do not ship"),
    (0,  "F", "Critical exposure — block release"),
]


def security_score(findings: list) -> dict:
    """Compute a 0-100 score from a list of Finding objects."""
    deduction = 0
    by_sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.severity.value
        by_sev[sev] = by_sev.get(sev, 0) + 1
        deduction += DEDUCTIONS[sev]
    score = max(0, 100 - deduction)
    for floor, grade, label in GRADES:
        if score >= floor:
            return {"score": score, "grade": grade, "label": label, "by_severity": by_sev}
    return {"score": score, "grade": grade, "label": label, "by_severity": by_sev}