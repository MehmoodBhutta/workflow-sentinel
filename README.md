<div align="center">

![Workflow Sentinel  your n8n workflows fail quietly. Sentinel doesn't.](docs/assets/sentinel-banner.svg)

Security and reliability for self-hosted n8n.<br>
A scanner that catches leaked keys and open webhooks **before you ship**,<br>
and three importable workflows that alert you in Slack when anything fails **after**.

[![n8n](https://img.shields.io/badge/built%20for-n8n-EA4B71?logo=n8n&logoColor=white)](https://n8n.io)
[![License: MIT](https://img.shields.io/badge/license-MIT-2BD576)](LICENSE)
[![Self-hosted](https://img.shields.io/badge/self--hosted-AWS%20%7C%20Docker%20%7C%20anywhere-0B1220)](#-quick-start)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-FFB454)](#-contributing)

**[Landing page](https://mehmoodbhutta.github.io/workflow-sentinel/)** · **[Scan before you ship](#-before-you-ship-sentinel-scan)** · **[Quick start](#-quick-start)** · **[How it works](#-the-three-sentinels)** · **[FAQ](#-faq)**

</div>

---

## 😴 The 3 A.M. Problem

You self-host n8n. It's brilliant  until a workflow dies at 3 a.m. and nobody finds out until a client asks why their report never arrived.

Out of the box, n8n gives you an executions list you have to *remember to look at*. That's not monitoring. That's hoping.

**Workflow Sentinel flips the model:** failures come to you, in Slack, within seconds  with the workflow name, the exact node that failed, the error message, and a one-click link to the execution. Plus a daily digest so silent degradation (a workflow at 80% success rate) never sneaks past you.

> This kit is extracted from a real production setup: **10+ workflows on self-hosted AWS, 12 months, zero unplanned downtime, ~60% fewer production incidents** after standardizing exactly this pattern. It's not a demo  it's the seatbelt I actually wear.

---

## 🛰️ The Three Sentinels

| # | Workflow | Trigger | What it does |
|---|----------|---------|--------------|
| 01 | **Error Sentinel** | n8n Error Trigger | Instant Slack alert the moment *any* workflow fails: workflow name, failed node, truncated error, deep-link button to the execution. |
| 02 | **Execution Watchdog** | Every 5 minutes | Polls the n8n API for `status=error` executions and catches what the Error Trigger *can't* see (workflows with no error workflow set, edge cases). Dedupes via workflow static data  every failure alerts **exactly once**. |
| 03 | **Daily Digest** | Every morning, 9:00 | One Slack message: 24-hour success rate, total runs, failures  per workflow, worst offenders first, 🟢🟡🔴 at a glance. |

<div align="center">

![Three layers, three time horizons: Error Sentinel (seconds), Execution Watchdog (minutes), Daily Digest (days)  all reporting to Slack](docs/assets/sentinel-pipeline.svg)

</div>

Three layers, three time horizons: **seconds** (alert), **minutes** (safety net), **days** (trends). Most outages hide in one of the gaps between those  Sentinel covers all three.

---

## 🔍 Before You Ship: Sentinel Scan

The workflows above tell you when something breaks. [`scan/`](scan/) stops the avoidable breaks from shipping at all. It reads n8n workflow exports and Python automation scripts and gives a verdict (**BLOCK / HOLD / REVIEW / PASS**) with a fix for every finding:

- **Leaked keys:** OpenAI, Google and Gemini, AWS, Stripe, Slack, GitHub, Telegram and more, plus passwords in connection strings. Reports never show the full key.
- **Open webhooks:** webhook nodes with no authentication, plain-HTTP and internal endpoints, auth headers typed into HTTP Request nodes.
- **Risky code and data handling:** `eval`, `shell=True`, SQL built from strings, customer data in logs or sent to AI APIs.

```bash
cd scan && pip install -e .
sentinel-scan ~/client-project/ --report report.html --client "Acme Ltd"
sentinel-scan path/ --fail-on high      # CI gate
sentinel-scan path/ --fix               # move keys to env vars, add timeouts (Python files)
```

It also runs as an MCP server, so Claude Desktop, Cursor and other AI agents can scan a project read-only. Full details: [scan/README.md](scan/README.md).

---

## ⚡ Quick Start

**You need:** a self-hosted n8n instance, an [n8n API key](https://docs.n8n.io/api/authentication/), and a [Slack incoming webhook](https://api.slack.com/messaging/webhooks). Total setup: ~5 minutes.

**1 · Set four environment variables** where n8n runs (e.g. your `docker-compose.yml` or `.env`):

```bash
N8N_BASE_URL=https://n8n.yourdomain.com   # no trailing slash
N8N_API_KEY=n8n_api_xxxxxxxxxxxx          # Settings → n8n API
SENTINEL_SLACK_WEBHOOK=https://hooks.slack.com/services/T000/B000/xxxx
N8N_BLOCK_ENV_ACCESS_IN_NODE=false        # required on n8n 2.x, see below
```

> **On n8n 2.x, don't skip the last one.** These workflows read their settings through `$env`, which n8n 2.x blocks by default. Without it every Sentinel run stops with `access to env vars denied` and **no alert is sent**. It lets any workflow on the instance read environment variables, so only set it where you trust everyone who can edit workflows. Restart n8n after changing it.

**2 · Import the three workflows**  in n8n: *Workflows → Import from File* → pick each JSON in [`/workflows`](workflows/). Activate all three.

**3 · Wire the Error Sentinel into your existing workflows**  open each production workflow → *Settings → Error Workflow* → select **Sentinel · 01 · Error Sentinel**. (One minute per workflow, and the single highest-leverage minute you'll spend on reliability.)

**4 · Break something on purpose.** 🔨 Add a node that throws, run it, and watch the alert land in Slack. If you don't test your alerting, you don't have alerting  you have decoration.

---

## 🔧 Configuration

| Variable | Used by | Purpose |
|----------|---------|---------|
| `SENTINEL_SLACK_WEBHOOK` | all three | Where alerts and digests are posted |
| `N8N_BASE_URL` | 02, 03 | Your instance URL, used for API calls + deep links |
| `N8N_API_KEY` | 02, 03 | Read-only access to `/executions` and `/workflows` |

Knobs worth turning (edit in the workflow itself):

- **Watchdog frequency**  default 5 min; drop to 1 min for latency-sensitive ops.
- **Digest hour**  default 09:00 server time.
- **Dedupe memory**  Watchdog remembers the last 500 alerted execution IDs in workflow static data; raise it if you run very high volume.
- **Digest health thresholds**  🟢 zero failures · 🟡 ≥ 90% success · 🔴 below that.

---

## 🧠 Design Decisions (the why, not just the what)

**Why both an Error Trigger *and* an API watchdog?** The Error Trigger is fast but opt-in  it only fires for workflows that have an error workflow configured. The Watchdog is the safety net that assumes humans forget. Defense in depth, the same way you'd pair app-level logging with infrastructure monitoring.

**Why a raw Slack webhook instead of the Slack node?** Zero credential setup, works on a fresh instance in one paste, and trivially swappable for Discord/Teams/anything that accepts JSON.

**Why workflow static data for deduplication?** No database dependency. The kit stays drop-in: import → set env vars → done. State survives restarts because n8n persists static data with the workflow.

**Why Block Kit instead of plain text?** Alerts at 3 a.m. are read by a half-asleep human. Field layout + a red "Open execution →" button shortens time-to-context to one glance and one click.

---

## 🚧 What Sentinel Won't Do (honesty section)

- **It can't tell you n8n itself is down.** A monitor that lives inside the thing it monitors shares its fate. Pair Sentinel with one external check (a free UptimeRobot ping on `/healthz`) and you're fully covered.
- **It won't page your phone.** It posts to Slack; routing Slack → PagerDuty/phone is a Slack-side concern.
- **It's not historical analytics.** The digest covers a rolling 24h window from the live API. Long-term trends belong in a database (on the roadmap).

Tools that hide their limits get uninstalled. These are the limits.

---

## 🗺️ Roadmap

- [ ] SQLite-backed execution history + weekly trend report
- [ ] Discord & Microsoft Teams payload variants
- [ ] Per-workflow alert routing (map workflow → channel)
- [ ] Latency tracking: alert when a workflow runs 3× slower than its baseline
- [ ] One-command installer via n8n API (`npx sentinel-install`)
- [ ] Scanner: auto-fix n8n workflow JSON, not just Python
- [ ] Scanner: SARIF output for GitHub code scanning

---

## ❓ FAQ

**Does this work on n8n Cloud?**
Workflows 01 and 03 yes; the Watchdog needs API access to your own instance, which is a self-hosted superpower. This kit is built for self-hosters.

**Will the Watchdog double-alert failures the Error Sentinel already caught?**
Possibly once, by design  it's a safety net, and a duplicate beats a miss. If it bothers you, tag handled executions or extend the dedupe logic (PRs welcome).

**Is the API key safe in an env var?**
It never leaves your instance  the workflows read it at runtime via `$env`. Never hard-code it in a node, and never commit workflow exports containing secrets.

---

## 🤝 Contributing

Issues and PRs welcome, especially alert formats for other chat platforms, smarter digest math, and new scanner rules. Start with the [open issues](https://github.com/MehmoodBhutta/workflow-sentinel/issues) and [CONTRIBUTING.md](CONTRIBUTING.md). Keep the three workflows dependency-free: if a contribution needs community nodes or external services, it probably belongs in the roadmap's "history" track instead. Scanner rules need a test and fake keys only.

---

## 👋 About

Built by **[Mehmood Jamal Bhutta](https://github.com/MehmoodBhutta)**  automation developer running self-hosted n8n in production on AWS (10+ workflows, 12 months, zero unplanned downtime). This repo is the monitoring layer that made that number possible.

📫 [LinkedIn](https://linkedin.com/in/mehmood-jb) · mehmoodjbhutta@gmail.com

**MIT licensed**  take it, ship it, sleep at night.
