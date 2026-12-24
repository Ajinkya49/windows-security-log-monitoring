# Windows Security Log Monitoring and Alert System

Watchpost is a local Streamlit dashboard for Windows 10 and 11. A separate
Python process collects Windows Security events using PowerShell, detects
repeated login failures, and writes events, alerts and poll health to SQLite.

## Phase 3 setup

Clone the project in PowerShell and open its directory.

```powershell
git clone https://github.com/Ajinkya49/windows-security-log-monitoring.git
Set-Location windows-security-log-monitoring
```

From the repository directory in PowerShell, create a Python 3.11 environment
if you don't already have one, then install the dashboard dependencies.

```powershell
py -3.11 -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### Run the dashboard

Use a normal PowerShell window in the project directory.

```powershell
.\venv\Scripts\python.exe -m streamlit run dashboard.py
```

Open [Watchpost](http://127.0.0.1:8501). The dashboard runs on loopback.
Use the address printed by Streamlit if that port is occupied. Leave the
window open. Restart the server after editing code. No SMTP setup is needed.

### Start live collection

Open a second PowerShell window in the project directory with permission to
read the Security log. Use Run as administrator if your account requires it.
Keep the dashboard in its ordinary user session.

```powershell
.\venv\Scripts\python.exe monitor.py
```

The first poll reads up to 500 recent matching events. Subsequent polls use
the saved record ID to read newer matches oldest first, in batches of 500.
Full batches trigger another poll after one second. Otherwise the collector
waits ten seconds between polls. Use --once for a single poll. Run only one
collector per database. Ctrl+C stops either process in its own terminal.

The dashboard refreshes every ten seconds by default. A successful check
less than 35 seconds old shows as active. Failed polls keep the checkpoint
and show an error. Saved data is available even if the collector stops.
If the log is cleared and record IDs reset, stop both processes and archive
the database before restarting with a fresh one. This tool assumes one host
per database. Log rollover can remove records before polling.

### Review and report

- **Overview** shows login volume, failure rate, affected accounts, source IPs
  and unresolved alerts. Time filters apply to event and alert timestamps in UTC.
- **Event log** filters by outcome, account, IP, workstation or record ID.
  Download matching rows as CSV.
- **Incidents** filters by severity and status. Select an ID to inspect the
  failed logins around the alert, resolve or reopen it, or download an HTML
  report. Open the report in a browser and print to PDF if needed. Evidence
  uses the current configured detection window and may precede the display range.

### Verification and deployment

```powershell
.\venv\Scripts\python.exe -m unittest -v test_detector test_phase3
```

Tests use temporary databases, synthetic events and simulated mail. For local
deployment, keep both terminals running or configure Windows Task Scheduler
to run the absolute venv Python executable with monitor.py as its argument
at logon. Set Start in to the project directory and prevent overlapping runs.
Keep the web server local. It has no authentication and can change alert status.
For GitHub, use a dedicated project repository and review staged paths. Exclude
credentials, databases, logs and downloaded reports, including any renamed files.
Store sensitive records outside synced folders if required by your environment.

## Offline checks

From the project root in PowerShell with the Python 3.11 venv available, run

    .\venv\Scripts\python.exe test_detector.py

The replay test feeds synthetic Windows XML through
main twice. Both runs must leave ten events and one CRITICAL alert in a temporary
database. SMTP is mocked. These tests never send mail or write to security.db.

## Phase 1 and 2 single-run alternative

Use a PowerShell session with permission to read the Windows Security log.
To run one collection with mail disabled, execute

    $env:ENABLE_EMAIL_ALERTS = "false"
    .\venv\Scripts\python.exe main.py

Each run collects up to 500 recent events (4624 successes and 4625 failures).
It saves unique event record IDs in database/security.db and evaluates stored
history. Events beyond the 500 most recent matches can be missed between runs.

## Detection

The detector groups failures by usable source IP first. If the IP is missing
or unspecified, it groups by case-insensitive target account, including the
domain when available. A usable target SID can replace a missing name.
If neither identity is available, each record gets an individual LOW
UNATTRIBUTED_FAILED_LOGIN alert. Unknown accounts never share a threshold.
Loopback, multicast and malformed addresses are excluded. Successful logins
are stored but never count toward thresholds.

The rolling five-minute window includes both endpoints. A gap longer than
the window starts another incident for that IP or account. Each incident reports its
peak count. Defaults in config/settings.py are LOW for 1-4, HIGH for 5-9
and CRITICAL for 10 or more. A suspicious source means repeated failures,
not a match against an external IP reputation service.

Alert fingerprints use type, IP/account/record ID, severity and peak timestamp. Replaying unchanged
history creates no additional rows. A growing peak can produce a new alert.
Only newly inserted HIGH and CRITICAL alerts are considered for email.

## Optional email

src/mail_alert.py accepts one dictionary from detect_threats(). The required
fields are alert_type, severity, ip_address, description, timestamp and status.
send_email_alert returns True on SMTP acceptance and False when disabled,
incompletely configured or when sending fails. Failed sends are not retried.

Email defaults to disabled. To opt in, set ENABLE_EMAIL_ALERTS to true and
provide SENDER_EMAIL, SENDER_PASSWORD and RECEIVER_EMAIL in the environment
before starting Python. The configured SMTP endpoint is smtp.gmail.com port 587.
Keep credentials and local event data out of version control.
