# clean file — should produce zero findings
import os
import requests

def handle_lead(payload):
    resp = requests.post(os.environ["CRM_WEBHOOK_URL"], json=payload, timeout=30,
                         headers={"X-API-Key": os.environ["CRM_API_KEY"]})
    return resp.json()