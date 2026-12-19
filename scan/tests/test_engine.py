"""Test engine + fixer end to end against fixtures. Run: PYTHONPATH=. python3 tests/test_engine.py"""
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "tests" / "fixtures"
ENV = dict(os.environ, PYTHONPATH=str(ROOT))
results = []


def run_cli(args, cwd=None):
    """Returns (stdout, combined_output, returncode). stderr contains warnings —
    stdout is the only authoritative channel for verdict/JSON checks."""
    r = subprocess.run([sys.executable, "-m", "sentinel_scan.cli"] + args,
                       capture_output=True, text=True, cwd=str(cwd or ROOT), env=ENV)
    return r.stdout, r.stdout + r.stderr, r.returncode


def check(name, ok):
    results.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name)


# --- 1. fixtures block, clean file passes ---
out, _, rc = run_cli([str(FIX)])
check("fixtures scan -> BLOCK", "BLOCK" in out)
out, _, _ = run_cli([str(FIX / "clean_automation.py")])
check("clean file -> PASS", "PASS" in out)

# --- 2. named secret rule wins over generic (no SS-009 next to SS-016 etc.) ---
out, _, _ = run_cli([str(FIX / "bad_automation.py"), "--json"])
try:
    js = json.loads(out)
    lines = {(f["file"], f.get("line")) for f in js}
    dup = any(sum(1 for g in js if (g["file"], g.get("line")) == ln and g["rule_id"].startswith("SS")) > 2 for ln in lines)
    check("no triple-stacked secret findings on one line", not dup)
except Exception:
    check("--json valid on fixture", False)

# --- 3. --fix: leaky file -> PASS + .bak + .env.example + valid python ---
d = Path(tempfile.mkdtemp())
shutil.copy(ROOT / "tests" / "file_assistant.py", d)
out_fix, combined, _ = run_cli([str(d), "--fix"])
check("fix flips verdict to PASS", "PASS" in out_fix and "applied" in combined)
check(".bak backup created", (d / "file_assistant.py.bak").exists())
check(".env.example written", (d / ".env.example").exists() and
      "GEMINI_API_KEY" in (d / ".env.example").read_text())
src = (d / "file_assistant.py").read_text()
check("secret replaced with os.environ + import os added",
      'os.environ["GEMINI_API_KEY"]' in src and "AQ.Ab" not in src and "import os" in src)
try:
    ast.parse(src); v = True
except SyntaxError:
    v = False
check("fixed file is valid Python", v)

# restoring .bak reintroduces the leak
shutil.copy(d / "file_assistant.py.bak", d / "file_assistant.py")
out, _, _ = run_cli([str(d)])
check("restoring .bak reintroduces BLOCK", "BLOCK" in out)

# --- 4. clean file: fix is a no-op, no .bak litter ---
d2 = Path(tempfile.mkdtemp())
shutil.copy(FIX / "clean_automation.py", d2)
out, _, _ = run_cli([str(d2), "--fix"])
check("clean file PASS and fix is no-op", "PASS" in out)
check("no .bak for clean file", not (d2 / "clean_automation.py.bak").exists())

# --- 5. timeout + https applied; eval/shell untouched; idempotent ---
d3 = Path(tempfile.mkdtemp())
(d3 / "bad_automation.py").write_text((FIX / "bad_automation.py").read_text())
out, _, _ = run_cli([str(d3), "--fix"])
src_after = (d3 / "bad_automation.py").read_text()
check("timeout=30 added to requests calls", "timeout=30" in src_after)
check("eval / shell=True left for manual review", "shell=True" in src_after and "eval(" in src_after)
h1 = src_after
run_cli([str(d3), "--fix"])
check("second --fix run is a no-op (idempotent)", (d3 / "bad_automation.py").read_text() == h1)

# --- 6. CLI safety: missing path never fake-PASSes; CI gate exits ---
out, _, rc = run_cli(["/tmp/does-not-exist-xyz"])
check("missing path -> error, exit 2, no PASS", rc == 2 and "PASS" not in out)
_, _, rc = run_cli([str(FIX), "--fail-on", "high"])
check("--fail-on high exits 1 on fixtures", rc == 1)

# --- 7. --json remains valid JSON ---
out, _, rc = run_cli([str(d), "--json"])
try:
    json.loads(out); ok = True
except Exception:
    ok = out.strip() == "[]"
check("--json output valid", ok)

# --- 8. reports never show a full secret, in Python files or n8n workflows ---
fakes = {
    "gemini": "AQ.Ab" + "X" * 45,
    "google": "AIza" + "Y" * 35,
    "stripe": "sk_live_" + "Z" * 24,
    "telegram": "123456789:AA" + "W" * 33,
    "openai": "sk-" + "V" * 30,
}
d4 = Path(tempfile.mkdtemp())
nodes = [{"name": f"Node {k}", "type": "n8n-nodes-base.httpRequest",
          "parameters": {"url": "https://example.com", "jsonBody": f'={{ "k": "{v}" }}'}}
         for k, v in fakes.items()]
(d4 / "wf.json").write_text(json.dumps({"nodes": nodes, "connections": {}}))
(d4 / "keys.py").write_text("\n".join(f"KEY_{k.upper()} = {v}" for k, v in fakes.items()) + "\n")
out, _, _ = run_cli([str(d4), "--json"])
txt_out, _, _ = run_cli([str(d4)])
leaked = [k for k, v in fakes.items() if v in out or v in txt_out]
check("no full secret in text or JSON output", not leaked)
check("every fake key is flagged", all(k in out for k in ("SS-016", "SS-002", "SS-004", "SS-014", "SS-003")))
shutil.rmtree(d4, ignore_errors=True)

shutil.rmtree(d, ignore_errors=True)
shutil.rmtree(d2, ignore_errors=True)
shutil.rmtree(d3, ignore_errors=True)

print(f"\n{sum(v for _, v in results)}/{len(results)} passed")
sys.exit(0 if all(v for _, v in results) else 1)
