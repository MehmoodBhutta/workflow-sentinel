# fixture: vulnerable webhook receiver with hardcoded creds
import os
import requests
import subprocess

SLACK_TOKEN = "xoxb-123456789011-abcdefABCDEF"
OPENAI_KEY = "sk-proj9x8y7z6w5vAbCdEfGhIjKl"
DATABASE_URL = "postgres://admin:S3cre7Pass@db.internal.corp:5432/prod"
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

def handle_lead(payload):
    print(f"DEBUG payload with email={payload['email']} and token={payload['token']}")
    # forward to n8n webhook
    requests.post("http://192.168.1.50:5678/webhook/lead-capture", json=payload)
    resp = requests.get("http://api.acme-prod.com/v1/internal/leads", headers={"X-API-Key": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"})
    subprocess.run(f"echo {payload['name']} | tee /tmp/lead.log", shell=True)
    return eval(payload.get("formula", "1"))