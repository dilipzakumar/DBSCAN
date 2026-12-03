<p align="center"><img src="assets/logo.png" alt="DB Scan: Scan, Detect, Secure" width="420"></p>

# DB Scan

**Scan. Detect. Secure.** A web-based scanner that audits database security configuration against common hardening checks and produces a scored, shareable report.

Developed by **Dilip Kumar**.

## What it does

- Audits **PostgreSQL, MySQL/MariaDB, Oracle and Snowflake** (33 checks).
- Covers authentication, authorization, encryption, network exposure, auditing and data protection.
- Gives a 0 to 100 posture score, findings with evidence and fix steps, and a downloadable HTML report.
- Optionally merges findings from an **Oracle DBSAT** JSON report (DBSAT is Oracle's own tool and is not included).
- Read-only and metadata-only: it never reads table data or password hashes. Credentials are used for one scan and are not stored or logged.

## Quick start

```bash
pip install -r requirements.txt     # or just the drivers you need
python dbscan.py                    # prints a local URL with an access token
```

Open the printed URL (`http://127.0.0.1:8080/?t=...`). Choose **Demo data** to try it without a database.

Use a dedicated least-privilege account on databases you own or are authorised to assess. Missing privileges show as `error`, never as a pass.

## Product page

`docs/index.html` is a self-contained page (no build step). It can analyze pasted query results entirely in the browser, and can be served with GitHub Pages (Settings, Pages, deploy from `/docs`).

## Oracle DBSAT (optional)

Download DBSAT from My Oracle Support under Oracle's license, then:

```bash
dbsat collect <user>@<host>:<port>/<service> out
dbsat report -f json out
dbsat extract out_report
```

Load the JSON report in the DB Scan page. The importer is tolerant of the report layout; if a real report imports incompletely, please open an issue with a redacted sample.

## Limitations

- Rules are Python functions; there is no scan history, scheduling or user management yet.
- Snowflake queries use `ACCOUNT_USAGE` views, which can lag by a few hours. Column names can vary by account; verify before relying on results.
- Some checks (for example Oracle `audit_trail`) do not cover newer features such as Unified Auditing and should be reviewed manually.
- This is a configuration auditor, not a penetration-testing tool.

## Responsible use

Only scan systems you own or have written permission to assess.

## License

No license has been chosen yet; add a `LICENSE` file before sharing publicly.
