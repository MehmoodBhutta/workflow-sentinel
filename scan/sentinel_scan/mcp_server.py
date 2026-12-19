"""MCP server: exposes sentinel-scan as tools for AI agents.

Security properties:
- READ-ONLY: scans never modify scanned files. No fix tool is exposed here.
- PATH ALLOWLIST: only explicitly permitted root directories are scannable.
  Symlink escapes are rejected (paths are resolved before checking).
- SECRETS STAY LOCAL: scans run locally; excerpts are masked by the engine,
  so full secret values never appear in tool responses.
- NO EXECUTION: scanned files are read as text and never run.

Tools:
  scan              -> scan paths, cache results, return verdict + findings
  get_scan_report   -> retrieve a cached scan's full findings
  explain_finding   -> plain-English business explanation of one finding

Run: sentinel-scan-mcp          (stdio, for Claude Desktop / Cursor / etc.)
Env: SENTINEL_ALLOWED_DIRS      (colon-separated allowlist; required)
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from .engine import scan_paths
from .models import Finding, summarize
from .scoring import security_score

# ---------------------------------------------------------------------------
# Path allowlist
# ---------------------------------------------------------------------------

def _allowed_roots() -> list[Path]:
    roots = []
    raw = os.environ.get("SENTINEL_ALLOWED_DIRS", "")
    for part in raw.split(":"):
        part = part.strip()
        if not part:
            continue
        p = Path(part).expanduser().resolve()
        if p.is_dir() and p not in roots:
            roots.append(p)
    return roots


def _check_path(path: str) -> Path:
    """Resolve a user path and verify it sits inside an allowed root.

    Resolving first kills symlink escapes; the prefix check afterwards
    rejects any path outside the allowlist.
    """
    if not path or not path.strip():
        raise ValueError("Path is empty.")
    p = Path(path).expanduser().resolve()
    if not p.exists():
        raise ValueError(f"Path not found: {p}")
    roots = _allowed_roots()
    if not roots:
        raise ValueError(
            "No scan roots configured. Set SENTINEL_ALLOWED_DIRS to a "
            "colon-separated list of directories you permit the agent to scan."
        )
    for root in roots:
        if p == root or root in p.parents:
            return p
    raise ValueError(
        f"Path outside permitted roots: {p}. Permitted: "
        + ", ".join(str(r) for r in roots)
    )


# ---------------------------------------------------------------------------
# Scan session cache (in-memory, per-process)
# ---------------------------------------------------------------------------

_CACHE: dict[str, dict[str, Any]] = {}
_CACHE_TTL = 900.0  # seconds


def _cache_put(scan_id: str, payload: dict[str, Any]) -> None:
    now = time.time()
    for k in [k for k, v in _CACHE.items() if now - v["created"] > _CACHE_TTL]:
        _CACHE.pop(k, None)
    payload["created"] = now
    _CACHE[scan_id] = payload


def _cache_get(scan_id: str) -> dict[str, Any]:
    entry = _CACHE.get(scan_id)
    if entry is None or time.time() - entry["created"] > _CACHE_TTL:
        raise ValueError(f"Unknown or expired scan ID: {scan_id}")
    return entry


def _finding_to_public(f: Finding) -> dict[str, Any]:
    """Serialize a finding; the excerpt is already masked by the engine."""
    return f.to_dict()


# ---------------------------------------------------------------------------
# Plain-English explanations per rule category
# ---------------------------------------------------------------------------

_EXPLANATIONS = {
    "secrets": (
        "This is a hardcoded credential (an API key, token, or password written "
        "directly into the file). Anyone who gets this file — a freelancer, a "
        "leaked repo, a shared folder — gets working access to that account. "
        "Attackers scan public repos and workflow exports for exactly this "
        "pattern. Fix: move the value into an environment variable or your "
        "platform's credential store, and rotate the exposed key — treat it as "
        "compromised until rotated."
    ),
    "webhooks": (
        "This webhook endpoint can be triggered by anyone who knows the URL — "
        "there is no authentication check. Bots constantly probe for open "
        "webhooks; a trigger can cause data loss, duplicate actions, or abuse "
        "of your connected accounts. Fix: require a secret token header, or "
        "restrict access at the network level before going live."
    ),
    "injection": (
        "This pattern lets external input reach a code interpreter or shell "
        "command. If any part of the input comes from outside the system (a "
        "webhook payload, a form, a spreadsheet), someone can run arbitrary "
        "commands. Fix: avoid eval/exec/shell construction; use structured "
        "APIs and validated inputs instead."
    ),
    "data-leak": (
        "This sends customer or business data to an external service without "
        "a clear guard. Depending on the destination, this can breach privacy "
        "expectations, client contracts, or regulations (GDPR/CCPA). Fix: "
        "minimize what leaves the system, pseudonymize where possible, and "
        "confirm the destination has a data-processing agreement."
    ),
    "config": (
        "This configuration choice weakens the security posture — for example "
        "an overly permissive setting, a missing timeout, or plain HTTP where "
        "HTTPS is expected. Fix: apply the remediation noted in the finding "
        "and re-scan to confirm."
    ),
}


def _explain(f: Finding) -> str:
    base = _EXPLANATIONS.get(
        f.category,
        "This finding marks a pattern the scanner treats as a security risk. "
        "Review the excerpt and apply the remediation, then re-scan.",
    )
    conf = {
        "high": "The scanner is confident about this match.",
        "medium": "The scanner is fairly confident; review the context.",
        "low": "This is a possible match — check whether it applies here.",
    }.get(f.confidence, "")
    return f"{base}\n\n{conf}".strip()


# ---------------------------------------------------------------------------
# MCP server
# ---------------------------------------------------------------------------

mcp = FastMCP("sentinel-scan")


@mcp.tool
def scan(paths: list[str], min_confidence: str = "low") -> dict[str, Any]:
    """Scan n8n workflow exports and Python automation scripts for security
    problems (hardcoded secrets, unauthenticated webhooks, injection
    primitives, data-leak patterns). READ-ONLY — scanned files are never
    modified or executed.

    Args:
        paths: Files or directories to scan. Must be inside a directory
            listed in SENTINEL_ALLOWED_DIRS.
        min_confidence: Minimum confidence to include: "low" (default),
            "medium", or "high".

    Returns: scan_id, verdict (BLOCK/HOLD/REVIEW/PASS), score, grade,
    severity counts, and the findings. Use get_scan_report to retrieve
    this scan again later.
    """
    if min_confidence not in ("low", "medium", "high"):
        raise ValueError('min_confidence must be "low", "medium" or "high".')
    resolved = [_check_path(p) for p in paths]
    findings, scanned, missing = scan_paths([str(p) for p in resolved])
    if not scanned:
        raise ValueError(
            "Nothing was scanned (no Python or JSON files found). "
            "Refusing to report PASS."
        )
    order = {"high": 3, "medium": 2, "low": 1}
    if min_confidence != "low":
        findings = [f for f in findings if order[f.confidence] >= order[min_confidence]]
    findings.sort(key=lambda f: f.fingerprint)
    score = security_score(findings)
    verdict = summarize(findings)["verdict"]
    scan_id = f"scan-{int(time.time())}-{os.getpid()}"
    payload = {
        "scan_id": scan_id,
        "scanned_files": scanned,
        "all_findings": findings,
        "score": score,
        "verdict": verdict,
    }
    _cache_put(scan_id, payload)
    return {
        "scan_id": scan_id,
        "verdict": verdict,
        "score": score["score"],
        "grade": score["grade"],
        "label": score["label"],
        "by_severity": score["by_severity"],
        "scanned_count": len(scanned),
        "missing_paths": missing,
        "findings": [_finding_to_public(f) for f in findings],
        "note": (
            "This scanner is read-only. It never modifies files. "
            "Propose fixes yourself, have the developer approve them, "
            "then re-scan to confirm the verdict."
        ),
    }


@mcp.tool
def get_scan_report(scan_id: str) -> dict[str, Any]:
    """Retrieve the full findings from a previous scan in this session,
    without re-scanning. Scan IDs come from the scan tool's response.
    """
    entry = _cache_get(scan_id)
    return {
        "scan_id": scan_id,
        "verdict": entry["verdict"],
        "score": entry["score"],
        "scanned_files": entry["scanned_files"],
        "findings": [_finding_to_public(f) for f in entry["all_findings"]],
    }


@mcp.tool
def explain_finding(scan_id: str, fingerprint: str) -> dict[str, Any]:
    """Get a plain-English business explanation for one finding.

    Args:
        scan_id: The scan ID from a previous scan.
        fingerprint: The finding's fingerprint field (a stable per-finding ID).
    """
    entry = _cache_get(scan_id)
    for f in entry["all_findings"]:
        if f.fingerprint == fingerprint:
            return {
                "scan_id": scan_id,
                "fingerprint": fingerprint,
                "rule_id": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "file": f.file,
                "location": f.location,
                "excerpt": f.excerpt,
                "remediation": f.remediation,
                "explanation": _explain(f),
            }
    raise ValueError(f"No finding with fingerprint {fingerprint} in scan {scan_id}.")


def main() -> None:
    if not _allowed_roots():
        print(
            "sentinel-scan-mcp: SENTINEL_ALLOWED_DIRS is not set — refusing to "
            "start with unrestricted filesystem access.",
            file=sys.stderr,
        )
        sys.exit(2)
    mcp.run()


if __name__ == "__main__":
    main()
