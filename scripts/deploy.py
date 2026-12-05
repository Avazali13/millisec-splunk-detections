#!/usr/bin/env python3
"""Deploy detection rules from rules/*.yml to Splunk via REST API (create or update)."""
import glob, os, sys
from urllib.parse import quote
import requests, urllib3, yaml

urllib3.disable_warnings()  # self-signed cert; replaced by internal CA in Task 28
BASE = os.environ.get("SPLUNK_URL", "https://127.0.0.1:8089")
AUTH = (os.environ["SPLUNK_USER"], os.environ["SPLUNK_PASS"])
NS = f"{BASE}/servicesNS/nobody/search/saved/searches"

def payload(r):
    return {
        "search": r["search"].strip(),
        "description": r["description"],
        "cron_schedule": r["cron_schedule"],
        "is_scheduled": "1",
        "dispatch.earliest_time": r.get("earliest", "-15m"),
        "dispatch.latest_time": "now",
        "alert_type": "number of events",
        "alert_comparator": "greater than",
        "alert_threshold": "0",
        "alert.severity": str(r["severity"]),
        "alert.track": "1",
    }

def deploy(path):
    with open(path) as f:
        r = yaml.safe_load(f)
    url = f"{NS}/{quote(r['name'], safe='')}"
    exists = requests.get(url, auth=AUTH, verify=False, params={"output_mode": "json"})
    if exists.status_code == 200:
        resp, action = requests.post(url, auth=AUTH, verify=False, data=payload(r)), "UPDATED"
    elif exists.status_code == 404:
        resp, action = requests.post(NS, auth=AUTH, verify=False, data={"name": r["name"], **payload(r)}), "CREATED"
    else:
        print(f"[FAIL] {path}: GET {exists.status_code}"); return False
    ok = resp.status_code in (200, 201)
    print(f"[{action if ok else 'FAIL'}] {r['name']} (HTTP {resp.status_code})")
    return ok

if __name__ == "__main__":
    results = [deploy(p) for p in sorted(glob.glob("rules/*.yml"))]
    sys.exit(0 if all(results) else 1)
