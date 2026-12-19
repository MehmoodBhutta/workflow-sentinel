"""Rule packs: regex patterns for secrets, unsafe webhooks, and dangerous patterns.

Each rule: (rule_id, title, severity, category, confidence, pattern, remediation)
Excerpt masking happens in the engine, so patterns may capture secrets safely.
"""
import re

# --- Secret patterns -------------------------------------------------------
# rule_id, title, severity, category, confidence, compiled regex, remediation
SECRET_RULES = [
    ("SS-001", "AWS Access Key ID", "critical", "secrets", "high",
     re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "Move credentials to environment variables or a secret manager (vault). Rotate the exposed key immediately — assume it is compromised."),
    ("SS-002", "Google API key", "critical", "secrets", "high",
     re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
     "Revoke and rotate the key in Google Cloud Console; load it from environment variables."),
    ("SS-003", "OpenAI API key", "critical", "secrets", "high",
     re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
     "Revoke the key at platform.openai.com and store it in an environment variable."),
    ("SS-004", "Stripe secret key", "critical", "secrets", "high",
     re.compile(r"\b(sk|rk)_(live|test)_[0-9a-zA-Z]{16,}\b"),
     "Rotate the Stripe key in the dashboard; inject via environment variable."),
    ("SS-005", "Slack bot/app token", "critical", "secrets", "high",
     re.compile(r"\bxox[bpars]-[0-9A-Za-z\-]{10,}\b"),
     "Revoke the token in Slack app settings; use environment variables."),
    ("SS-006", "GitHub token", "critical", "secrets", "high",
     re.compile(r"\bgh[pousr]_[0-9A-Za-z]{30,}\b"),
     "Revoke the token in GitHub settings; load from environment variables."),
    ("SS-007", "Twilio credentials", "critical", "secrets", "medium",
     re.compile(r"\bAC[0-9a-f]{32}\b|\bSK[0-9a-f]{32}\b"),
     "Treat as Twilio Account/SID secret — regenerate auth token, use env vars."),
    ("SS-008", "Bearer token / JWT hardcoded", "high", "secrets", "medium",
     re.compile(r"[\"\'](Bearer\s+)?ey[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}[\"\']"),
     "JWTs in code are static credentials — fetch at runtime from auth flow or vault."),
    ("SS-009", "Generic password literal", "high", "secrets", "medium",
     re.compile(r"(?i)(password|passwd|pwd|secret|api[_-]?key|auth[_-]?token)[\"\']?\s*[=:]\s*[\"\']([^\"\'\s]{6,})[\"\']"),
     "Replace hardcoded credential with environment variable lookup (os.environ / n8n credential store)."),
    ("SS-010", "Private key block", "critical", "secrets", "high",
     re.compile(r"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
     "Never embed private keys in scripts — load from a secure file with restricted permissions or a secret manager."),
    ("SS-011", "Connection string with credentials", "critical", "secrets", "high",
     re.compile(r"(?i)\b(postgres|mysql|mongodb(\+srv)?|redis|amqp|ftp)://[^\s/:@\"\']+:[^\s/:@\"\']+@"),
     "Credentials embedded in URL — use env vars for user/password portions."),
    ("SS-012", "SendGrid / Mailgun key", "high", "secrets", "high",
     re.compile(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b|\bkey-[0-9a-zA-Z]{32}\b"),
     "Rotate the key in the provider dashboard; inject via environment."),
    ("SS-013", "Supabase service role key", "critical", "secrets", "medium",
     re.compile(r"(?i)supabase.{0,60}(service[_-]?role|anon)[\"\']?\s*[:,=]\s*[\"\'][A-Za-z0-9_\-.]{30,}[\"\']"),
     "Service-role keys bypass RLS — never ship in client-side or workflow code; rotate immediately."),
    ("SS-014", "Telegram bot token", "high", "secrets", "high",
     re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}\b"),
     "Revoke via @BotFather /revoke; store in environment variable."),
    ("SS-015", "High-entropy secret in credential-named variable", "high", "secrets", "medium",
     re.compile(r"(?i)(?:token|secret|api[_-]?key|apikey|password|credential)[\"\']?\s*[=:]\s*[\"\']([A-Za-z0-9_\-]{28,})[\"\']"),
     "Unknown-format long credential-looking string — verify it is not a live secret; load from environment."),
    ("SS-016", "Google Gemini API key", "critical", "secrets", "high",
     re.compile(r"\bAQ\.Ab[0-9A-Za-z_\-]{40,}\b"),
     "Revoke the key in Google AI Studio; load it from an environment variable."),
]

# --- Webhook / endpoint safety ---------------------------------------------
WEBHOOK_RULES = [
    ("WH-001", "Unauthenticated incoming webhook", "high", "webhooks", "medium",
     re.compile(r"(?i)webhooks?[\w./-]*"),
     None),  # handled specially by engine (needs URL + no-auth context)
    ("WH-002", "Internal/localhost endpoint exposure", "medium", "webhooks", "high",
     re.compile(r"(?i)(localhost|127\.0\.0\.1|0\.0\.0\.0|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)"),
     "Internal addresses in shipped scripts leak network topology and will break in prod — externalize config."),
    ("WH-003", "HTTP (non-TLS) endpoint", "medium", "webhooks", "high",
     re.compile(r"[\"\']http://[^\s\"']+"),
     "Plain HTTP transmits credentials in cleartext — use https:// everywhere."),
    ("WH-004", "Production-looking endpoint in non-prod code", "low", "webhooks", "low",
     re.compile(r"(?i)(api|svc|prod|live|main|core)\.[a-z0-9\-]+\.(com|io|net|org|co|dev|app)(/|\b)"),
     "Hardcoded production hostnames — move to config so environments are switchable."),
]

# --- Dangerous patterns in Python ------------------------------------------
DANGEROUS_PY_RULES = [
    ("DP-001", "shell=True / os.system with variables", "high", "injection", "medium",
     re.compile(r"(os\.system|subprocess\.(run|call|Popen)\([^)]*shell\s*=\s*True)"),
     "Command injection risk — avoid shell=True; pass argument lists and validate inputs."),
    ("DP-002", "eval/exec of dynamic content", "high", "injection", "high",
     re.compile(r"\b(eval|exec)\s*\("),
     "eval/exec on webhook or LLM output is remote code execution — remove or strictly sandbox."),
    ("DP-003", "SQL built via string formatting", "high", "injection", "medium",
     re.compile(r"(?i)(execute|executemany)\s*\(\s*f?[\"\'].*%s.*[\"\']\s*%|\.format\(|\bf[\"\'].*(SELECT|INSERT|UPDATE|DELETE)"),
     "Use parameterized queries (%s placeholders passed as args), never string interpolation."),
    ("DP-004", "pickle/loads of untrusted data", "high", "injection", "medium",
     re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)"),
     "Pickle/YAML load of untrusted input = code execution. Use JSON or yaml.safe_load."),
    ("DP-005", "TLS verification disabled", "high", "config", "high",
     re.compile(r"verify\s*=\s*False|check_hostname\s*=\s*False|CERT_NONE"),
     "Disables certificate validation — enables MITM. Remove or pin certificates."),
    ("DP-006", "Debug mode / verbose logging of payloads", "medium", "data-leak", "medium",
     re.compile(r"(?i)(logging\.debug|print)\s*\(.*(payload|token|secret|password|headers|request\.body)"),
     "Logging sensitive payloads writes secrets to disk/log aggregators — redact before logging."),
    ("DP-007", "Broad PII exposure in logs", "medium", "data-leak", "low",
     re.compile(r"(?i)(print|log\w*)\s*\(.*(email|phone|ssn|dob|address|credit.?card)"),
     "PII in logs violates data-minimization — hash or mask identifiers."),
    ("DP-008", "Unsafe temp file / world-readable write", "low", "config", "medium",
     re.compile(r"(?i)open\s*\(\s*[\"\'](/tmp/|.*\.log)[\"\']?\s*,\s*[\"\']w"),
     "Files in /tmp are often world-readable — use tempfile with restrictive permissions and delete after."),
    ("DP-009", "Requests to webhook without timeout", "low", "config", "medium",
     re.compile(r"requests\.(get|post|put|delete)\((?![^)]*timeout)"),
     "No timeout = hung workers. Always set explicit timeouts on outbound calls."),
    ("DP-010", "Data sent to third-party AI endpoint", "medium", "data-leak", "low",
     re.compile(r"(?i)(api\.openai\.com|anthropic\.com|generativelanguage|openrouter|ai21|cohere\.ai|mistral\.ai|groq\.com)"),
     "Customer data crossing to external AI APIs — confirm a DPA covers it and no PII is included."),
]

ALL_RULES = SECRET_RULES + WEBHOOK_RULES + DANGEROUS_PY_RULES