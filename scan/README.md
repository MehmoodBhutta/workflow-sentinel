# sentinel-scan

Pre-production security scanner for **n8n workflows** and **Python automation scripts**.
Point it at a client's automation before it ships and it gives a verdict: **BLOCK / HOLD / REVIEW / PASS**, a 0-100 security score, and a fix for every finding.

It's the "before you ship" half of Workflow Sentinel. For alerts when live workflows fail, see the three monitoring workflows in the [main README](../README.md).

## What it catches

| Category | Examples |
|---|---|
| Hardcoded secrets (SS-xxx) | AWS, Google and Gemini, OpenAI, Stripe, Slack, GitHub, Twilio, SendGrid and Telegram keys, JWTs, connection strings with passwords, private keys, `password=` literals, Supabase service-role keys |
| Unsafe webhooks (WH-xxx) | Webhook nodes with no authentication, localhost and internal IPs, plain-HTTP endpoints, hardcoded production hostnames, auth headers typed into HTTP Request nodes |
| Injection (DP-xxx) | `shell=True`, `eval`/`exec`, SQL built from strings, unsafe pickle and YAML loads, TLS verification turned off |
| Data leakage (DP-xxx) | Payloads and PII in logs, customer data sent to third-party AI APIs |

Every finding has a severity, a location (line number or n8n node), a masked excerpt and a fix. **Reports never show a full secret**: keys are cut down to their first few characters.

## Install

```bash
git clone https://github.com/MehmoodBhutta/workflow-sentinel
cd workflow-sentinel/scan
pip install -e .
```

This gives you two commands: `sentinel-scan` and `sentinel-scan-mcp`. Python 3.10 or newer.

## Use

```bash
sentinel-scan ~/client-project/                 # scan a folder
sentinel-scan workflow.json                     # scan one n8n export
sentinel-scan path/ --json                      # machine-readable findings
sentinel-scan path/ --report report.html --client "Acme Ltd"   # client-facing HTML report
sentinel-scan path/ --report report.md          # plain-text report
sentinel-scan path/ --fail-on high              # CI gate: exit 1 on high or critical
sentinel-scan path/ --min-confidence medium     # hide low-confidence matches
```

See [`docs/sample-report.html`](docs/sample-report.html) for what the HTML report looks like.

### Auto-fix

```bash
sentinel-scan path/ --fix
```

For Python files, `--fix` moves hardcoded keys into environment variables (and writes the names to `.env.example`), adds `timeout=30` to `requests` calls, and switches public `http://` URLs to `https://`. It keeps the original as `<file>.bak`, rescans, and leaves anything risky (`eval`, `shell=True`, n8n JSON) for a person to review. Running it twice changes nothing the second time.

Moving a key out of the code doesn't make it safe. **Revoke any key that was ever committed or shared**, then load the new one from the environment.

### For AI agents (MCP)

`sentinel-scan-mcp` runs the scanner as an MCP server for Claude Desktop, Cursor and other MCP clients. It's read-only: it never changes or runs the files it scans, and it only reads folders you allow:

```bash
SENTINEL_ALLOWED_DIRS=~/client-projects sentinel-scan-mcp
```

Tools: `scan`, `get_scan_report`, and `explain_finding` (a plain-English explanation of one finding for a non-technical client).

## Verdicts

- **BLOCK**: at least one critical finding, such as a live credential. Rotate it before anything ships.
- **HOLD**: high-severity findings, such as an open webhook or `eval`.
- **REVIEW**: medium findings to check against your data policies.
- **PASS**: nothing significant found.

## What it isn't

It's a pattern scanner. It catches the common leaks (hardcoded credentials, open webhooks, careless data handling), but a PASS doesn't prove nothing leaks. Also scan your git history for secrets, and re-scan workflows after every change: `--fail-on` makes that easy in CI.

## Tests

From the `scan/` folder:

```bash
PYTHONPATH=. python3 tests/test_engine.py
```

The files in `tests/` contain **fake** keys on purpose, so the scanner has something to find.

## Contributing

Issues and pull requests are welcome, especially new secret formats, more n8n node checks and fewer false positives. Please add a test with any new rule, and use fake keys only. See [CONTRIBUTING.md](../CONTRIBUTING.md).

## Licence

MIT. See [LICENSE](../LICENSE).
