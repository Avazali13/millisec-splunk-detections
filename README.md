# MilliSec Splunk Detections

Detection-as-Code repository for the MilliSec SOC. Detection rules are
written and versioned here and deployed to Splunk Enterprise via the REST API.

## Structure
- `rules/`   – Splunk saved-search / alert definitions
- `scripts/` – deployment script (GitHub -> Splunk REST API)

## Workflow
1. Write or update a rule in `rules/`
2. Push to GitHub
3. Deployment script pushes the rule to Splunk via REST API (port 8089)

## Coverage
OWASP Top 10 based web attack detection, authentication abuse, reconnaissance.
