"""Detailed branded HTML report for sentinel-scan. Self-contained, offline, print-ready."""
from __future__ import annotations

import html
from collections import Counter
from datetime import datetime

from .scoring import security_score

SEV_COLORS = {
    "critical": "#ff3b5c",
    "high": "#ff9f43",
    "medium": "#ffd166",
    "low": "#8d99ae",
    "info": "#4cc9f0",
}
VERDICT_COLORS = {"BLOCK": "#ff3b5c", "HOLD": "#ff9f43", "REVIEW": "#ffd166", "PASS": "#06d6a0"}
CAT_LABELS = {
    "secrets": "Hardcoded Secrets & Credentials",
    "webhooks": "Webhook & Endpoint Exposure",
    "injection": "Injection & Code Execution Risks",
    "data-leak": "Data Leakage & Privacy",
    "config": "Configuration Weaknesses",
}
NEXT_STEP = {
    "BLOCK": "Do not deploy. Critical secrets must be rotated and removed today — every hour they sit in code is exposure.",
    "HOLD": "Fix the high-severity findings before shipping. We can remediate all of them, typically within a day.",
    "REVIEW": "Medium-severity issues found — assess each against your data policies before go-live.",
    "PASS": "No significant issues detected. Safe to ship — re-scan after future changes.",
}

CATEGORY_TIPS = {
    "secrets": "Credentials belong in environment variables or a secret manager — never in code or workflow JSON. Any key that touched a shared file should be rotated: assume it is compromised.",
    "webhooks": "Every inbound webhook needs authentication (header auth or HMAC signature check). Outbound calls should always use HTTPS with explicit timeouts.",
    "injection": "Never pass user or LLM input to eval/exec/shell. Use parameterized SQL and argument lists. One injected string is enough for full system access.",
    "data-leak": "Apply data-minimization: log identifiers, not payloads. Hash or mask PII. Confirm a DPA covers any third-party AI endpoint receiving customer data.",
    "config": "Operational hygiene: timeouts on outbound calls, externalized config per environment, restrictive permissions on written files.",
}


def _ring(score: int, grade: str, label: str) -> str:
    color = "#06d6a0" if score >= 75 else "#ffd166" if score >= 55 else "#ff3b5c"
    return f"""<svg viewBox="0 0 120 120" class="ring">
      <circle cx="60" cy="60" r="52" stroke="#22243a" stroke-width="10" fill="none"/>
      <circle cx="60" cy="60" r="52" stroke="{color}" stroke-width="10" fill="none"
        stroke-dasharray="{327 * score / 100:.0f} 327" stroke-linecap="round" transform="rotate(-90 60 60)"/>
      <text x="60" y="58" text-anchor="middle" class="ring-num">{score}</text>
      <text x="60" y="80" text-anchor="middle" class="ring-grade">{grade}</text>
    </svg><p class="ring-label">{html.escape(label)}</p>"""


def _card(f, idx: int) -> str:
    c = SEV_COLORS[f.severity.value]
    loc = html.escape(f.location) if f.location else ""
    excerpt = f'<p><span class="k">Evidence</span> <code>{html.escape(f.excerpt)}</code></p>' if f.excerpt else ""
    return f"""<div class="card sev-{f.severity.value}" id="f{idx}">
      <div class="card-head">
        <span class="sev-badge" style="background:{c}">{f.severity.value.upper()}</span>
        <span class="rule-id">{f.rule_id}</span>
        <span class="title">{html.escape(f.title)}</span>
      </div>
      <div class="card-body">
        <p><span class="k">Where</span> {html.escape(f.file)}{(' · ' + loc) if loc else ''}</p>
        {excerpt}
        <p><span class="k">Why it matters</span> {html.escape(f.remediation)}</p>
        <p><span class="k">Risk if ignored</span> {html.escape(_risk(f))}</p>
      </div>
    </div>"""


def _risk(f) -> str:
    risks = {
        "secrets": "Anyone with the file (repo, backup, shared folder) gets working access to your paid services. Bills, data, and account control are all exposed.",
        "webhooks": "Unauthenticated endpoints can be triggered or probed by anyone on the internet — spam, data injection, or access to internal systems.",
        "injection": "Crafted input can execute arbitrary code on your machine or server — full compromise, not just data exposure.",
        "data-leak": "Customer PII or credentials written to logs or sent to third parties creates breach-notification and GDPR/CCPA liability.",
        "config": "Slower failure modes: hung workers, broken deployments between environments, world-readable files on shared hosts.",
    }
    return risks.get(f.category, "Unmitigated, this issue increases breach and downtime risk in production.")


def render_html_report(findings, scanned, verdict_text: str, client: str | None = None) -> str:
    s = security_score(findings)
    verdict = verdict_text.split(" — ")[0]
    vc = VERDICT_COLORS.get(verdict, "#8d99ae")
    now = datetime.now().strftime("%d %b %Y %H:%M")
    who = f"Prepared for <strong>{html.escape(client)}</strong>" if client else "Prepared by Tessox"

    by_cat = Counter(f.category for f in findings)
    cat_sections = []
    idx = 0
    for cat, label in CAT_LABELS.items():
        fs = [f for f in findings if f.category == cat]
        if not fs:
            continue
        items = "\n".join(_card(f, idx + i) for i, f in enumerate(fs))
        idx += len(fs)
        cat_sections.append(f"""
    <h2>{html.escape(label)} <span class="count">{len(fs)}</span></h2>
    <p class="tip">{html.escape(CATEGORY_TIPS.get(cat, ''))}</p>
    {items}""")

    # prioritized fix checklist: critical first, then by file
    prio = sorted(findings, key=lambda f: (f.severity.rank, f.file))
    checklist = "\n".join(
        f'<li><span class="sev-dot" style="background:{SEV_COLORS[f.severity.value]}"></span>'
        f'{html.escape(f.title)} — <em>{html.escape(f.file)}</em></li>'
        for f in prio[:12])

    counts = " · ".join(f"{v.upper()}: {s['by_severity'][v]}"
                        for v in ("critical", "high", "medium", "low"))
    top_files = Counter(f.file for f in findings)
    files_line = ", ".join(f"{html.escape(k)} ({v})" for k, v in top_files.most_common(5)) or "none"

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>sentinel-scan — Automation Security Report</title>
<style>
  :root {{ --bg:#0b0c14; --panel:#141628; --panel2:#1a1d33; --ink:#e8eaf6; --mut:#8d99ae; --acc:#06d6a0; }}
  * {{ box-sizing:border-box; margin:0; }}
  body {{ background:var(--bg); color:var(--ink); font:15px/1.65 -apple-system,'Segoe UI',sans-serif; padding:40px 20px; }}
  .wrap {{ max-width:860px; margin:0 auto; }}
  header {{ margin-bottom:28px; }}
  .brand {{ font-size:12px; letter-spacing:3px; color:var(--mut); text-transform:uppercase; }}
  h1 {{ font-size:28px; font-weight:700; margin:6px 0 4px; }}
  .meta {{ color:var(--mut); font-size:13px; }}
  .verdict {{ display:inline-block; padding:8px 18px; border-radius:8px; font-weight:700; font-size:18px; color:#0b0c14; background:{vc}; margin-top:12px; }}
  .panel {{ background:var(--panel); border-radius:14px; padding:24px; margin-bottom:22px; }}
  .top {{ display:flex; gap:30px; align-items:center; flex-wrap:wrap; }}
  .ring {{ width:150px; height:150px; flex-shrink:0; }}
  .ring-num {{ font-size:36px; font-weight:700; fill:var(--ink); }}
  .ring-grade {{ font-size:16px; fill:var(--mut); }}
  .ring-label {{ text-align:center; color:var(--mut); font-size:13px; margin-top:6px; }}
  h2 {{ font-size:18px; margin:30px 0 10px; }}
  h2 .count {{ color:var(--mut); font-weight:400; font-size:14px; margin-left:6px; }}
  .tip {{ color:var(--mut); font-size:13.5px; margin-bottom:14px; }}
  .summary-list {{ list-style:none; padding:0; }}
  .summary-list li {{ padding:6px 0; border-bottom:1px solid #22243a; font-size:14.5px; }}
  .card {{ background:var(--panel); border-radius:12px; padding:16px 18px; margin-bottom:14px; border-left:4px solid transparent; }}
  .sev-critical {{ border-color:{SEV_COLORS['critical']}; }}
  .sev-high {{ border-color:{SEV_COLORS['high']}; }}
  .sev-medium {{ border-color:{SEV_COLORS['medium']}; }}
  .sev-low {{ border-color:{SEV_COLORS['low']}; }}
  .card-head {{ display:flex; align-items:center; gap:10px; margin-bottom:10px; flex-wrap:wrap; }}
  .sev-badge {{ color:#0b0c14; font-weight:700; font-size:11px; padding:3px 9px; border-radius:5px; letter-spacing:1px; }}
  .rule-id {{ color:var(--mut); font-size:12px; font-family:ui-monospace,monospace; }}
  .title {{ font-weight:600; }}
  .k {{ color:var(--mut); font-size:11.5px; text-transform:uppercase; letter-spacing:1px; margin-right:8px; }}
  .card-body p {{ margin:5px 0; font-size:14.5px; }}
  code {{ background:#0b0c14; padding:3px 8px; border-radius:5px; font-size:12.5px; word-break:break-all; }}
  .sev-dot {{ display:inline-block; width:10px; height:10px; border-radius:50%; margin-right:8px; }}
  ol.check {{ padding-left:8px; list-style-position:inside; }}
  ol.check li {{ padding:6px 0; border-bottom:1px solid #22243a; font-size:14.5px; }}
  .empty {{ color:var(--mut); text-align:center; padding:40px; background:var(--panel); border-radius:12px; }}
  footer {{ margin-top:36px; color:var(--mut); font-size:12px; text-align:center; line-height:1.8; }}
  @media print {{ body {{ background:#fff; color:#111; }} .panel,.card {{ background:#f5f5f7; border-color:#ddd; }} code {{ background:#eee; }} h2 .count, .meta, .tip {{ color:#555; }} }}
</style></head><body>
<div class="wrap">
  <header>
    <div class="brand">▲ SENTINEL-SCAN · TESSOX</div>
    <h1>Automation Security Report</h1>
    <p class="meta">{who} · Generated {now} · 100% offline scan · secrets masked</p>
    <span class="verdict">{html.escape(verdict)}</span>
  </header>

  <div class="panel top">
    {_ring(s['score'], s['grade'], s['label'])}
    <div style="flex:1; min-width:280px">
      <h2 style="margin:0 0 10px">Executive Summary</h2>
      <ul class="summary-list">
        <li><strong>{len(scanned)}</strong> files scanned: {html.escape(', '.join(scanned) or '(none)')}</li>
        <li><strong>{len(findings)}</strong> findings — <span style="color:var(--mut)">{counts}</span></li>
        <li>Most affected: {files_line}</li>
        <li><strong>Verdict: {html.escape(verdict_text)}</strong></li>
      </ul>
    </div>
  </div>

  <div class="panel">
    <h2 style="margin:0 0 10px">Recommended Next Step</h2>
    <p>{html.escape(NEXT_STEP.get(verdict, ''))}</p>
  </div>

  <h2>Prioritized Fix Checklist</h2>
  <p class="tip">Work top to bottom — highest risk first.</p>
  <div class="panel"><ol class="check">{checklist or '<li>No fixes required.</li>'}</ol></div>

  {''.join(cat_sections) or '<div class="panel empty">No issues found — clean scan across all categories.</div>'}

  <h2>Methodology</h2>
  <div class="panel" style="font-size:14px; color:var(--mut)">
    <p>Findings are produced by sentinel-scan, a static analysis scanner for n8n workflows and Python automation. It pattern-matches against known secret formats, webhook authentication states, injection primitives, and data-handling anti-patterns. All analysis ran locally — no file contents or code left this machine. Secrets shown in this report are masked; the full values were never recorded. Severity reflects worst-case impact; confidence ratings are available in the machine-readable JSON output.</p>
  </div>

  <footer>
    sentinel-scan by Tessox — pre-production security for n8n workflows &amp; Python automation.<br>
    Verdict: {html.escape(verdict_text)} · Automation Security Score {s['score']}/100 ({s['grade']})
  </footer>
</div>
</body></html>"""