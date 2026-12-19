"""Engine: scans Python scripts and n8n workflow JSONs, emits Findings."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Finding, Severity, mask_secret
from .rules.patterns import SECRET_RULES, WEBHOOK_RULES, DANGEROUS_PY_RULES

SECRET_NAMES = re.compile(r"(?i)(key|secret|token|password|credential)")


def _mk(rule, file, location, line, excerpt, confidence=None):
    rid, title, sev, cat, conf_default, pattern, rem = rule
    excerpt = re.sub(r"(AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}|xox[bpars]-\S+|gh[pousr]_\S+|ey[A-Za-z0-9_\-]{30,}\.[\S]+|SG\.\S+)", lambda m: mask_secret(m.group(0)), excerpt)
    # also mask any quoted value on a credential-named line
    excerpt = re.sub(r"([\"\'])[^\"\'\s]{6,}\1", lambda m: m.group(0)[:1] + mask_secret(m.group(0)[1:-1]) + m.group(0)[-1:], excerpt)
    # mask anything a secret rule matches, whatever its format, so reports never show a full key
    for srule in SECRET_RULES:
        excerpt = srule[5].sub(lambda m: mask_secret(m.group(0)), excerpt)
    return Finding(
        rule_id=rid, title=title, severity=Severity(sev), file=file,
        location=location, line=line, excerpt=excerpt.strip()[:200],
        remediation=rem or "Review and secure this endpoint/config before production.",
        category=cat, confidence=confidence or conf_default,
    ).finalize()


GENERIC_SECRET_IDS = {"SS-009", "SS-015"}  # suppressed when a named secret rule already matched the same line


def scan_python_text(text: str, file: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    for i, raw in enumerate(lines, 1):
        stripped = raw.strip()
        if stripped.startswith("#") and not SECRET_NAMES.search(stripped):
            continue  # skip most comments except credential-bearing ones
        named_hit = any(rule[5].search(raw) and rule[0] not in GENERIC_SECRET_IDS for rule in SECRET_RULES)
        for rule in SECRET_RULES:
            if rule[0] in GENERIC_SECRET_IDS and named_hit:
                continue  # a specific rule already explains this line — don't add generic noise
            if rule[5].search(raw):
                findings.append(_mk(rule, file, f"line {i}", i, raw))
        for rule in WEBHOOK_RULES:
            if rule[0] == "WH-001":
                continue  # python WH-001 handled by URL-context pass below
            if rule[5].search(raw):
                findings.append(_mk(rule, file, f"line {i}", i, raw))
        for rule in DANGEROUS_PY_RULES:
            if rule[5].search(raw):
                findings.append(_mk(rule, file, f"line {i}", i, raw))
    # WH-001: incoming webhook served without obvious auth
    for i, raw in enumerate(lines, 1):
        m = re.search(r"(?i)@?\w*\.?(route|app\.route|post)\s*\(\s*[\"\'](.*webhook[^\"']*)[\"\']", raw)
        if m and not re.search(r"(?i)(auth|verify|hmac|signature|secret|token|api[_-]?key)", text):
            rule = WEBHOOK_RULES[0]
            findings.append(_mk(rule, file, f"line {i}", i, raw, confidence="medium"))
    return findings


def scan_n8n_text(text: str, file: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        wf = json.loads(text)
    except json.JSONDecodeError as e:
        return [Finding("SS-ERR", "File is not valid JSON (is this an n8n export?)",
                        Severity("medium"), file, "parse", None, f"JSON error: {e}",
                        "Re-export the workflow from n8n (Download → Workflow JSON).",
                        "config", "high").finalize()]
    nodes = wf.get("nodes", [])
    for node in nodes:
        name = node.get("name", "?")
        ntype = node.get("type", "")
        loc = f"node '{name}' ({ntype.split('.')[-1]})"
        blob = json.dumps(node)

        for rule in SECRET_RULES + DANGEROUS_PY_RULES:
            if rule[5].search(blob):
                m = rule[5].search(blob)
                findings.append(_mk(rule, file, loc, None, m.group(0)))

        for rule in WEBHOOK_RULES:
            if rule[0] == "WH-001":
                if "webhook" in ntype.lower():
                    params = node.get("parameters", {})
                    auth = params.get("authentication") or params.get("authenticationMode") or "none"
                    has_check = any(k in json.dumps(params).lower() for k in ("header", "auth", "credential"))
                    if auth in (None, "none", "") or not has_check:
                        findings.append(Finding(
                            "WH-001", "Unauthenticated webhook node", Severity("high"), file,
                            loc, None,
                            f"webhook node with authentication='{auth or 'none'}'",
                            "Set webhook authentication (header auth credential) or add HMAC signature validation before production.",
                            "webhooks", "high").finalize())
                continue
            if rule[5].search(blob):
                m = rule[5].search(blob)
                findings.append(_mk(rule, file, loc, None, m.group(0)))

        # credentials referenced but check they use n8n credential store not literals
        if ntype.endswith("httpRequest"):
            params = node.get("parameters", {})
            headers = json.dumps(params.get("headerParameters", {})).lower()
            if "authorization" in headers and "credential" not in headers and SECRET_NAMES.search(headers):
                findings.append(Finding(
                    "WH-005", "Auth header built inline in HTTP Request node", Severity("high"),
                    file, loc, None, "Authorization header with literal value",
                    "Use n8n credential store (Header Auth / Generic credential) instead of inline header values.",
                    "secrets", "medium").finalize())
    return findings


def scan_file(path: Path, base: str) -> tuple[str, list[Finding]]:
    text = path.read_text(errors="replace")
    rel = str(path.relative_to(base)) if base != path else path.name
    if path.suffix == ".json":
        try:
            probe = json.loads(text)
            kind = "n8n" if ("nodes" in probe and "connections" in probe) else "python"
        except json.JSONDecodeError:
            kind = "python"
    elif path.suffix == ".py":
        kind = "python"
    else:
        kind = "python"  # scan everything else as text
    findings = scan_n8n_text(text, rel) if kind == "n8n" else scan_python_text(text, rel)
    return rel, findings


def scan_paths(paths: list[str], recursive: bool = True) -> tuple[list[Finding], list[str]]:
    """Scan files/dirs. Returns (findings, files_scanned)."""
    all_findings: list[Finding] = []
    scanned: list[str] = []
    missing: list[str] = []
    for p in paths:
        path = Path(p).expanduser().resolve()
        if path.is_dir():
            pattern = "**/*" if recursive else "*"
            files = [f for f in path.glob(pattern)
                     if f.is_file() and f.suffix in {".py", ".json", ".js", ".sh", ".yaml", ".yml", ".env", ".txt", ".md"}]
        elif path.is_file():
            files = [path]
        else:
            missing.append(p)
            continue
        for f in files:
            rel, findings = scan_file(f, f.parent if f.is_file() and not path.is_dir() else path)
            scanned.append(rel)
            all_findings.extend(findings)
    # dedupe by fingerprint
    seen, uniq = set(), []
    for f in all_findings:
        if f.fingerprint not in seen:
            seen.add(f.fingerprint)
            uniq.append(f)
    uniq.sort(key=lambda f: (f.severity.rank, f.file, f.rule_id))
    return uniq, scanned, missing