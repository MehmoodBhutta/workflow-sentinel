"""sentinel-scan CLI: scan automation scripts & n8n workflows for production blockers."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import scan_paths
from .models import summarize, findings_to_json
from .scoring import security_score
from .html_report import render_html_report

BANNER = r"""
  ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗
  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║
  ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║███████╗██║
  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║╚════██║██║
  ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████║███████╗
  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
        pre-production scanner for n8n workflows & Python automation
"""

ICON = {"critical": "[!!]", "high": "[! ]", "medium": "[ ]", "low": "[.]", "info": "[i]"}


def render_text(findings, scanned, summary, base_dir: str | None):
    out = [BANNER, ""]
    out.append(f"Scanned {len(scanned)} file(s): {', '.join(scanned) if scanned else '(none)'}")
    out.append("")
    if not findings:
        out.append("No issues found.")
    for f in findings:
        loc = f"  {f.location}" if f.location else ""
        out.append(f"{ICON[f.severity.value]} {f.severity.value.upper():8s} {f.rule_id} {f.title}")
        out.append(f"      file: {f.file}{loc}")
        if f.excerpt:
            out.append(f"      found: {f.excerpt}")
        out.append(f"      fix : {f.remediation}")
        out.append("")
    out.append("=" * 62)
    out.append(f"Verdict: {summary['verdict']}")
    b = summary["by_severity"]
    out.append(f"  critical: {b['critical']}   high: {b['high']}   medium: {b['medium']}   low: {b['low']}")
    sc = security_score(findings)
    out.append(f"  Security Score: {sc['score']}/100 (grade {sc['grade']} — {sc['label']})")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="sentinel-scan",
                                 description="Scan n8n workflows & Python automation for secrets, unsafe webhooks, and leak patterns.")
    ap.add_argument("paths", nargs="+", help="Files or directories to scan")
    ap.add_argument("--json", action="store_true", help="Output raw JSON findings")
    ap.add_argument("--report", metavar="FILE", help="Write a report file (.md or .json)")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], default=None,
                    help="Exit non-zero if findings at/above this severity exist (for CI)")
    ap.add_argument("--client", metavar="NAME", default=None, help="Client name to brand the report with")
    ap.add_argument("--min-confidence", choices=["high", "medium", "low"], default="low",
                    help="Only show findings at or above this confidence")
    ap.add_argument("--fix", action="store_true",
                    help="Auto-apply safe fixes (secrets -> env vars, timeouts, https). Originals kept as .bak")
    args = ap.parse_args(argv)

    conf_rank = {"high": 0, "medium": 1, "low": 2}

    # --- scan ---
    findings, scanned, missing = scan_paths(args.paths)
    findings = [f for f in findings if conf_rank[f.confidence] <= conf_rank[args.min_confidence]]
    summary = summarize(findings)

    # --- fix loop: apply safe fixes, rescan, repeat (max 3 passes) ---
    if args.fix and findings:
        from .fixer import FIXABLE, fix_file, write_env_example, FixResult
        from .engine import scan_paths as _scan_paths

        base = Path(args.paths[0]).expanduser().resolve()
        fix_dir = base if base.is_dir() else base.parent
        for _pass in range(3):
            rule_ids = {f.rule_id for f in findings} & FIXABLE
            if not rule_ids:
                break
            targets = sorted({Path(f.file) for f in findings if f.rule_id in FIXABLE})
            all_results: list[FixResult] = []
            for t in targets:
                # findings store rel paths; resolve against scan base
                cand = [fix_dir / t, Path(t)]
                fp = next((c for c in cand if c.is_file()), None)
                if fp is None:
                    continue
                all_results.extend(fix_file(fp, rule_ids, base=fix_dir))
            if not any(r.ok for r in all_results):
                break
            for d in [fix_dir, fix_dir.parent, Path.cwd()]:
                if d.is_dir():
                    write_env_example(d, all_results)
            findings, scanned, missing2 = _scan_paths(args.paths)
            findings = [f for f in findings if conf_rank[f.confidence] <= conf_rank[args.min_confidence]]
            summary = summarize(findings)

        n_ok = sum(1 for r in all_results if r.ok)
        print(f"sentinel-scan: applied {n_ok} auto-fix(es); originals kept as *.bak", file=sys.stderr)
        for r in all_results:
            if r.ok:
                print(f"  [fixed] {r.file}:{r.line} {r.rule_id} — {r.action}", file=sys.stderr)
        remaining = [f for f in findings if f.rule_id in FIXABLE]
        if remaining:
            print(f"sentinel-scan: {len(remaining)} fixable-looking finding(s) remain — manual review needed "
                  f"(JSON files and non-Python paths are not auto-fixed yet).", file=sys.stderr)

    if missing:
        print(f"sentinel-scan: ERROR — path(s) not found: {', '.join(missing)}", file=sys.stderr)
        if not scanned:
            print("sentinel-scan: nothing was scanned. Refusing to report PASS.", file=sys.stderr)
            sys.exit(2)
        print("sentinel-scan: continuing with the paths that exist.", file=sys.stderr)

    if args.json:
        print(findings_to_json(findings))
    else:
        base = str(Path(args.paths[0]).resolve().parent if Path(args.paths[0]).is_file() else Path(args.paths[0]).resolve())
        print(render_text(findings, scanned, summary, base))

    if args.report:
        rp = Path(args.report)
        if rp.suffix == ".json":
            rp.write_text(json.dumps({"summary": summary, "findings": [f.to_dict() for f in findings]}, indent=2))
        elif rp.suffix == ".html":
            base = str(Path(args.paths[0]).resolve().parent if Path(args.paths[0]).is_file() else Path(args.paths[0]).resolve())
            verdict_text = summary["verdict"]
            rp.write_text(render_html_report(findings, scanned, verdict_text, client=args.client))
        else:
            base = str(Path(args.paths[0]).resolve().parent if Path(args.paths[0]).is_file() else Path(args.paths[0]).resolve())
            rp.write_text(render_text(findings, scanned, summary, base))
        print(f"Report written: {rp}", file=sys.stderr)

    if args.fail_on:
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        cutoff = rank[args.fail_on]
        bad = [f for f in findings if rank[f.severity.value] <= cutoff]
        if bad:
            print(f"\nsentinel-scan: {len(bad)} finding(s) at/above {args.fail_on} — failing.", file=sys.stderr)
            sys.exit(1)
    sys.exit(0 if summary["total"] == 0 else 0)  # plain scan never fails; CI uses --fail-on


if __name__ == "__main__":
    main()