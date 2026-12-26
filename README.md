# SentinelScan

A practical, consent-first vulnerability assessment platform for public web assets. SentinelScan checks HTTP posture, TLS certificate validity, common public TCP ports, and exposed technology details. It stores scan history locally in SQLite and creates downloadable PDF reports.

> **Authorized use only.** Scan domains you own or have written permission to assess. The tool refuses localhost, private, link-local, reserved and multicast addresses, checks DNS before connecting, does not follow redirects, and limits its probe set and response size. These controls reduce risk; use a controlled network and follow your organization’s rules.

## Run locally

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

The app starts with clearly labeled demonstration history. Dependencies are limited to Streamlit and Plotly; PDF reports use the Python standard library. Live scans appear as **Live assessment** and are never mixed up with sample findings. The database defaults to `sentinel.db`; set `SENTINEL_DB_PATH` to change its location.

## Checks performed

- HTTP(S) response and selected security headers
- TLS certificate date, hostname verification, and expiry
- Small allowlist of commonly used TCP ports
- Public response technology hints (server, powered-by, generator)

The score is a weighted summary of observed findings, not a guarantee of security. No exploit payloads, authentication bypasses, crawling, or destructive checks are performed. Port checks may be blocked or rate-limited by the target network.

## Deployment

Push this repository to GitHub, then create a Streamlit Community Cloud app with `app.py` as the entry point. Community Cloud uses `requirements.txt`. SQLite data on hosted ephemeral storage may not persist across app restarts or redeploys; use a managed database for durable multi-user operation.

## Project layout

- `app.py` — Streamlit dashboard and user flow
- `sentinel/scanner.py` — bounded network assessment and validation
- `sentinel/storage.py` — SQLite history
- `sentinel/reports.py` — PDF generation
- `tests/` — scanner and persistence tests

## Safety model and scope

Target validation resolves all A/AAAA answers and rejects targets that are not exclusively globally routable. HTTP requests disable redirects and have short timeouts. Scans require checking the authorization acknowledgement. This is a lightweight assessment tool, not a substitute for a full penetration test or continuous monitoring.

## License

MIT. See `LICENSE`.
