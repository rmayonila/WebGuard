# WebGuard

WebGuard is a Flask application for security analysts to submit suspicious URLs, review explainable indicators, and record human verdicts in a searchable SQLite audit history.

## Run locally

From the project directory in PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
flask --app app create-admin
flask --app app run
```

The `create-admin` command prompts for a **Senior Security Analyst / Administrator** username and password. Public sign-up is disabled. A senior analyst creates accounts and assigns either role from the Administration page, then shares the username and initial password with the user securely. SQLite data and the generated development session key are stored in the ignored `instance\` directory.

## Roles

- **Junior Analyst** (stored internally as `Security Analyst`): submit target URLs, review URL/domain signals, and record official risk verdicts with investigation notes. The heuristic risk score is an advisory weighted signal summary, not a probability; analysts can mark flagged signals as possible false positives. Analysts can see and review only their own submissions and records from the dashboard, queue, and review history.
- **Senior Security Analyst / Administrator**: monitor and approve analyst verdicts through the dashboard, reports, and audit history. Reports include a seven-day review activity chart, an executive brief, and downloadable PDF and CSV exports. If a verdict needs correction, senior feedback returns it to the submitting analyst for recheck; senior analysts do not change the analyst's decision. Senior analysts can also manage user roles and account suspension. Suspended accounts cannot sign in; their accounts and audit history are retained.

Authenticated pages include a notification bell with the latest activity. Senior analysts see team verdict and account changes; security analysts see workflow updates only for their own records and personal account changes. Opening a notification marks it read, and the feed refreshes when a page is loaded.

WebGuard monitors submitted URLs; it does not inspect live network traffic. URLhaus integration credentials are configured through the environment rather than the Administration page.

## Automatic threat-intelligence lookups

WebGuard never requests or opens the submitted URL. Each analysis automatically checks the domain with both VirusTotal and URLhaus when their credentials are configured. Only the domain is sent; the URL path and query are never shared. If a provider is not configured or unavailable, its result is reported as unknown rather than treated as clean.

Obtain an API key from [URLhaus](https://urlhaus.abuse.ch/api/) and provide it through the environment rather than adding it to source files:

```powershell
$env:URLHAUS_AUTH_KEY = "your-urlhaus-auth-key"
flask --app app run
```

The lookup uses the URLhaus Community API and may be subject to its fair-use terms.

Obtain an API key from VirusTotal and provide it through the environment rather than adding it to source files:

```powershell
$env:VIRUSTOTAL_API_KEY = "your-virustotal-api-key"
flask --app app run
```

VirusTotal's API quota, response status, and vendor detections determine whether the result is listed, not listed, or unknown.

## Analysis and review flow

1. An analyst submits an HTTP or HTTPS URL.
2. WebGuard checks the submitted domain for possible look-alike brand matches and reviews URL structure, suspicious path/query keywords, and threat-intelligence results.
3. The submission enters the submitting analyst's queue as **UNREVIEWED**.
4. An analyst chooses **SAFE** or **SUSPICIOUS** as the official verdict and records required investigation notes. Older verdict categories remain available in historical audit records and reports.
5. Senior Security Analysts / Administrators approve analyst verdicts or send feedback for a junior analyst to recheck. Feedback and junior re-submission have separate status indicators; after re-submission, the record awaits senior approval again. Senior analysts can also view reports, audit history, and manage roles.

Heuristic checks are limited indicators, not a guarantee of safety or a machine-generated verdict. Verdict categories are selected by analysts; URL checks do not inspect email content and cannot automatically confirm scams, malware, or a compromised site. The built-in look-alike check uses a small brand list and offline public-suffix data; it is not exhaustive.

## Configuration

- `WEBGUARD_SECRET_KEY`: optional Flask session key; if omitted, a random local key is created in `instance\secret.key`.
- `WEBGUARD_DATABASE_URL`: optional SQLAlchemy database URL; defaults to the local SQLite database.
- `URLHAUS_AUTH_KEY`: optional URLhaus Community API key.
- `VIRUSTOTAL_API_KEY`: optional VirusTotal API key.
- `FLASK_DEBUG`: set to `1` only for local development when launching with `python app.py`.

The app applies additive SQLite schema updates at startup to retain existing WebGuard records while adding evidence, decision-history, and senior-feedback fields. The active audit history keeps at most the 100 most recent reviewed verdicts. Older reviewed verdicts are moved to the `archived_audit_log` table and are not shown in normal history or reports; unreviewed submissions do not count toward this limit.
