# Contributing to Workflow Sentinel

Thanks for wanting to help. Sentinel has two parts:

- **`workflows/`**: three importable n8n workflows that tell you when your other workflows fail.
- **`scan/`**: a Python scanner that checks n8n workflows and automation scripts for leaked keys, open webhooks and risky code before they ship.

Contributions of any size are welcome: a bug report, a fix, a new alert channel, a new scanner rule, or a better README.

## Where to start

- Issues labelled **good first issue** are small and self-contained.
- Issues labelled **help wanted** are bigger, and we'd love someone to own them.
- Have an idea that isn't in the issues? Open one first, so we can agree on the shape before you build it.

## Ground rules

- **Workflows: built-in nodes only.** Anyone should be able to import the JSON into a fresh n8n and have it work. No community nodes and no extra services.
- **Scanner: fake keys only.** Test files must never contain a real key, token or password, even an expired one.
- **No secrets in exports.** Never commit API keys, webhook URLs, credentials or your instance URL. Check the JSON before you open a PR.
- **One alert per failure.** Whatever you add, it must not spam: dedupe, group, or summarise.
- **Say what you tested on.** n8n version, and self-hosted or Cloud.

## Running the workflows locally

You need Docker and about 10 minutes.

1. Start n8n:

   ```bash
   docker run -it --rm -p 5678:5678 \
     -e N8N_BASE_URL=http://localhost:5678 \
     -e N8N_API_KEY=your_local_api_key \
     -e SENTINEL_SLACK_WEBHOOK=https://your-test-webhook \
     -e N8N_BLOCK_ENV_ACCESS_IN_NODE=false \
     n8nio/n8n
   ```

   For the webhook you don't need a real Slack workspace. Any URL that accepts a POST works, for example a free request bin, so you can see the exact payload.

2. Open http://localhost:5678, create an owner account, then create an API key under *Settings → n8n API*. Restart the container with that key in `N8N_API_KEY`.
3. Import the three files from [`workflows/`](workflows/) and activate them.
4. Make a test workflow that fails on purpose (a Code node that runs `throw new Error('test')`), set its error workflow to **Sentinel · 01 · Error Sentinel**, and run it.

## Making a change

1. Fork the repo and create a branch.
2. Edit the workflow in n8n, then export it (*Workflow menu → Download*) and replace the file in `workflows/`.
3. Keep the diff small. Don't rename nodes you didn't change, and remove anything instance-specific (credentials, your instance URL, pinned test data).
4. If you change setup or behaviour, update the README in the same PR.

## Testing checklist

Before opening a PR, check what applies:

- [ ] A failing workflow produces exactly one alert, with the right workflow name, node and error.
- [ ] The Watchdog run after it doesn't alert the same execution again.
- [ ] The Daily Digest still runs and its numbers match the executions list.
- [ ] The exported JSON contains no secrets or URLs from your instance.

## Working on the scanner

```bash
cd scan
pip install -e .
PYTHONPATH=. python3 tests/test_engine.py
```

All tests must pass. Rules live in [`scan/sentinel_scan/rules/patterns.py`](scan/sentinel_scan/rules/patterns.py). For a new rule:

- [ ] Add it with a clear title, severity and fix.
- [ ] Add a fake example to `scan/tests/fixtures/` and a test that it's flagged.
- [ ] Check the clean fixture still passes, so the rule doesn't cause false alarms.
- [ ] Check the report masks the value, never showing the full secret.

## Pull requests

Describe what changed and why, the n8n version you tested on, and paste a screenshot or the JSON of the alert it sends. Small PRs get reviewed fastest.

## Licence

Sentinel is MIT licensed. By contributing, you agree your contribution is released under the same licence.
