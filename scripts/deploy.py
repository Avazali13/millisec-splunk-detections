#!/usr/bin/env python3
"""Deploy detection rules from rules/*.yml to Splunk via REST API (create or update).

Secrets are read from environment variables only (never stored in this repository):
  SPLUNK_USER, SPLUNK_PASS            Splunk REST API credentials
  TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID  Needed for rules with `notify: telegram`
Optional: SPLUNK_URL (default https://127.0.0.1:8089)

Usage:
  python3 scripts/deploy.py --dry-run   # show what would be sent (secrets masked)
  python3 scripts/deploy.py
"""
import argparse, glob, os, sys
from urllib.parse import quote
import requests, urllib3, yaml

urllib3.disable_warnings()  # self-signed cert; replaced by internal CA in Task 28
BASE = os.environ.get("SPLUNK_URL", "https://127.0.0.1:8089")
NS = f"{BASE}/servicesNS/nobody/search/saved/searches"
SEVERITY = {3: "MEDIUM", 4: "HIGH", 5: "CRITICAL"}


def build_message(r):
    return "\n".join([
        "MilliSec SOC ALERT",
        "Rule: $name$",
        f"Severity: {SEVERITY.get(r['severity'], r['severity'])}",
        f"OWASP: {r['owasp']}",
        f"MITRE: {r['mitre_attack']}",
        "Attacker IP: $result.src_ip$",
        r.get("alert_detail", ""),
    ]).strip()


def payload(r, dry):
    d = {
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
        "alert.digest_mode": "0",  # trigger for each result
        "alert.suppress": "1",
        "alert.suppress.fields": r.get("suppress_field", "src_ip"),
        "alert.suppress.period": r.get("suppress_period", "15m"),
    }
    if r.get("notify") == "telegram":
        token = os.environ.get("TELEGRAM_BOT_TOKEN")
        chat = os.environ.get("TELEGRAM_CHAT_ID")
        if not (token and chat) and not dry:
            sys.exit("TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID must be set for rules with notify: telegram")
        d.update({
            "actions": "telegram_app",
            "action.telegram_app": "1",
            "action.telegram_app.param.bot_id": token or "<unset>",
            "action.telegram_app.param.chat_id": chat or "<unset>",
            "action.telegram_app.param.chat_mode": "regular",
            "action.telegram_app.param.message": build_message(r),
        })
    else:
        d["actions"] = ""  # removing `notify` in GitHub removes the action in Splunk
    return d


def deploy(path, dry):
    with open(path) as f:
        r = yaml.safe_load(f)
    data = payload(r, dry)
    if dry:
        shown = {k: ("***" if "bot_id" in k else v) for k, v in data.items() if k != "search"}
        print(f"[DRY-RUN] {r['name']}")
        for k in ("cron_schedule", "alert.suppress.fields", "alert.suppress.period", "actions", "action.telegram_app.param.bot_id"):
            if k in shown:
                print(f"    {k} = {shown[k]}")
        print("    message =", shown.get("action.telegram_app.param.message", "").replace("\n", " | "))
        return True
    auth = (os.environ["SPLUNK_USER"], os.environ["SPLUNK_PASS"])
    url = f"{NS}/{quote(r['name'], safe='')}"
    exists = requests.get(url, auth=auth, verify=False, params={"output_mode": "json"})
    if exists.status_code == 200:
        resp, action = requests.post(url, auth=auth, verify=False, data=data), "UPDATED"
    elif exists.status_code == 404:
        resp, action = requests.post(NS, auth=auth, verify=False, data={"name": r["name"], **data}), "CREATED"
    else:
        print(f"[FAIL] {path}: GET {exists.status_code}")
        return False
    ok = resp.status_code in (200, 201)
    print(f"[{action if ok else 'FAIL'}] {r['name']} (HTTP {resp.status_code})")
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true", help="print what would be deployed, send nothing")
    args = ap.parse_args()
    results = [deploy(p, args.dry_run) for p in sorted(glob.glob("rules/*.yml"))]
    sys.exit(0 if all(results) else 1)
