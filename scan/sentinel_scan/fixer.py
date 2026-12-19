"""Auto-fixer: applies safe, mechanical remediations for supported rules.

Design rules:
- Only fixes rules listed in FIXABLE. Everything else stays MANUAL REQUIRED.
- Original file is preserved as <name>.bak before the first write.
- Every fix records an entry (file, line, rule, what changed) for the report.
- Conservative: if the pattern doesn't match cleanly, skip — never guess.
"""
from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path

# Rule IDs this module can fix mechanically.
FIXABLE = {"SS-009", "SS-015", "SS-016", "SS-001", "SS-002", "SS-003", "SS-004",
           "SS-005", "SS-006", "SS-012", "SS-014", "DP-009", "WH-003"}

ENV_NAMING = {
    "SS-001": "AWS_ACCESS_KEY_ID",
    "SS-002": "GOOGLE_API_KEY",
    "SS-003": "OPENAI_API_KEY",
    "SS-004": "STRIPE_SECRET_KEY",
    "SS-005": "SLACK_TOKEN",
    "SS-006": "GITHUB_TOKEN",
    "SS-012": "SENDGRID_API_KEY",
    "SS-014": "TELEGRAM_BOT_TOKEN",
    "SS-016": "GEMINI_API_KEY",
}

SECRET_FIXABLE = set(ENV_NAMING) | {"SS-009", "SS-015"}

# value pattern per named rule (the secret literal itself)
_NAMED_VALUE = {
    "SS-001": r"AKIA[0-9A-Z]{16}",
    "SS-002": r"AIza[0-9A-Za-z\-_]{35}",
    "SS-003": r"sk-[A-Za-z0-9]{20,}",
    "SS-004": r"(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}",
    "SS-005": r"xox[bpars]-[0-9A-Za-z\-]{10,}",
    "SS-006": r"gh[pousr]_[0-9A-Za-z]{30,}",
    "SS-012": r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}",
    "SS-014": r"[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}",
    "SS-016": r"AQ\.Ab[0-9A-Za-z_\-]{40,}",
}

# LHS names a credential:  password = "..."  |  "api_key": "..."  |  AUTH_TOKEN='...'
_ASSIGN_RE = re.compile(
    r"""(?ix)
    (["']?(?:password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|token|credential\w*)["']?)
    (\s*[:=]\s*)
    (["'])([^"'\s]{6,})\3
    """)


@dataclass
class FixResult:
    file: str
    rule_id: str
    line: int
    action: str          # what was changed
    ok: bool = True
    note: str = ""


@dataclass
class FixReport:
    applied: list = field(default_factory=list)
    skipped: list = field(default_factory=list)

    def add(self, r: FixResult):
        (self.applied if r.ok else self.skipped).append(r)


def _env_name(rule_id: str, lhs: str, line: str) -> str:
    if rule_id in ENV_NAMING:
        return ENV_NAMING[rule_id]
    # derive from the variable name: "api_key" -> API_KEY
    name = re.sub(r"[\"']", "", lhs)
    name = re.sub(r"(?i)^(password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|token)$",
                  "API_KEY", name)
    return re.sub(r"[^A-Za-z0-9]", "_", name).upper().strip("_") or "SECRET_VALUE"


def fix_secret_line(line: str, rule_id: str) -> tuple[str, str] | None:
    """Return (new_line, env_var) or None if this line isn't cleanly fixable."""
    if rule_id in _NAMED_VALUE:
        val = _NAMED_VALUE[rule_id]
        m = re.search(val, line)
        if not m:
            return None
        # find the credential name on the same line
        a = _ASSIGN_RE.search(line)
        env = _env_name(rule_id, a.group(1) if a else "", line)
        # strip already-quoted key prefix if present (e.g. Bearer )
        new = re.sub(r'(["\'])' + val + r'\1', r'os.environ["' + env + r'"]', line)
        if new == line:  # value not quoted — replace bare
            new = line.replace(m.group(0), f'os.environ["{env}"]')
        return new, env

    # generic rules (SS-009 / SS-015)
    a = _ASSIGN_RE.search(line)
    if not a:
        return None
    env = _env_name(rule_id, a.group(1), line)
    start, end = a.span(4)
    return line[:start] + f'os.environ["{env}"]' + line[end:], env


def add_os_import(text: str) -> tuple[str, bool]:
    """Ensure `import os` exists. Returns (new_text, changed)."""
    if re.search(r"^\s*(import os\b|from os import\b|import os\.path\b)", text, re.M):
        return text, False
    lines = text.splitlines(keepends=True)
    for i, ln in enumerate(lines):
        if ln.startswith(("import ", "from ")) or (ln.startswith(("'", '"')) and ln.rstrip().endswith(("'", '"'))):
            lines.insert(i, "import os\n")
            return "".join(lines), True
    return "".join(["import os\n"] + lines), True


def fix_timeouts(text: str) -> tuple[str, list]:
    """DP-009: add timeout=30 to requests.* calls missing one."""
    changed = []
    out = []
    pat = re.compile(r"(requests\.(?:get|post|put|delete|patch|head|request)\()([^)]*)\)")
    for i, line in enumerate(text.splitlines(keepends=True), 1):
        m = pat.search(line)
        if m and "timeout" not in m.group(2):
            args = m.group(2).rstrip()
            new = line[:m.start(2)] + args + (", " if args.strip() else "") + "timeout=30)" + line[m.end():]
            out.append(new)
            changed.append(FixResult(file="", rule_id="DP-009", line=i,
                                     action="added timeout=30 to requests call"))
        else:
            out.append(line)
    return "".join(out), changed


def fix_https(text: str) -> tuple[str, list]:
    """WH-003: http:// -> https:// only for public hosts (localhost/internal left alone)."""
    changed = []
    out = []
    for i, line in enumerate(text.splitlines(keepends=True), 1):
        if re.search(r"http://", line) and not re.search(
                r"http://(localhost|127\.0\.0\.1|0\.0\.0\.0|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|crm\.internal|\.local|\.internal)", line, re.I):
            new = re.sub(r"http://", "https://", line)
            if new != line:
                changed.append(FixResult(file="", rule_id="WH-003", line=i,
                                         action="upgraded http:// to https://"))
                line = new
        out.append(line)
    return "".join(out), changed


def fix_file(path: Path, rule_ids: set[str], base: Path | None = None) -> list[FixResult]:
    """Apply all applicable fixes to one Python file. Returns results."""
    results: list[FixResult] = []
    rel = str(path.relative_to(base)) if base else path.name
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return [FixResult(rel, "SS-ERR", 0, "read failed", ok=False, note=str(path))]

    orig = text
    bak = path.with_suffix(path.suffix + ".bak")
    if not bak.exists():
        shutil.copy2(path, bak)

    lines = orig.splitlines()

    # --- secrets ---
    for idx, raw in enumerate(lines, 1):
        for rid in rule_ids:
            if rid not in FIXABLE or rid not in SECRET_FIXABLE:
                continue
            fixed = fix_secret_line(raw, rid)
            if fixed:
                new_line, env = fixed
                lines[idx - 1] = new_line
                results.append(FixResult(rel, rid, idx,
                                         f"replaced hardcoded secret with os.environ[\"{env}\"]"))
                break  # one fix per line

    text = "\n".join(lines) + ("\n" if orig.endswith("\n") else "")

    if any(r.rule_id.startswith("SS-") and r.ok for r in results):
        text, _ = add_os_import(text)

    # --- timeouts ---
    text, tc = fix_timeouts(text)
    for r in tc:
        r.file = rel
    results.extend(tc)

    # --- https ---
    if "WH-003" in rule_ids:
        text, hc = fix_https(text)
        for r in hc:
            r.file = rel
        results.extend(hc)

    if text != orig:
        path.write_text(text, encoding="utf-8")
    else:
        results.append(FixResult(rel, "SS-ERR", 0, "nothing safely fixable", ok=False))
    return results


def write_env_example(path: Path, results: list[FixResult]):
    """Create/append .env.example with the env vars introduced by fixes."""
    envs = set()
    for r in results:
        if r.ok:
            m = re.search(r'os\.environ\["([A-Z0-9_]+)"\]', r.action)
            if m:
                envs.add(m.group(1))
    if not envs:
        return None
    p = path / ".env.example"
    existing = set()
    if p.exists():
        existing = {ln.split("=")[0].strip() for ln in p.read_text().splitlines() if "=" in ln}
    new = sorted(e for e in envs if e not in existing)
    if not new:
        return p
    with p.open("a") as f:
        if p.exists() and p.stat().st_size:
            f.write("\n")
        for e in new:
            f.write(f"{e}=\n")
    return p
