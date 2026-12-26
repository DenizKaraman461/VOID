# VOID — Cyber Threat Detection Engine

**GenHacks 2026 submission build | Backend API v0.5 | Java 21 | Spring Boot | MySQL**

VOID is a lightweight, rule-based and behavioral security monitoring prototype that analyzes synthetic authentication records, correlates suspicious patterns, and persists events and alerts. It is designed for defensive learning and demonstration, not production security monitoring.

## Quick demo

1. Start MySQL and the Spring Boot backend (see [Backend setup](#backend-setup)).
2. Open `http://127.0.0.1:8080/` and confirm the dashboard shows **Connected**.
3. In **Synthetic simulator**, select **Brute force (5 failures)** and run the scenario. Inspect the new MEDIUM alert.
4. Select **New source after 3 failures (high risk)**. Inspect the new HIGH unusual-login alert and its 80/100 risk breakdown.
5. Filter the alert table and review the corresponding synthetic authentication records in **Event explorer**.

The simulator sends fictional records to the loopback API. These are not real login attempts. No public deployment or third-party network is required.

## Release validation

From the project root, with MySQL and the backend running, use Windows PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-release.ps1
```

If Java is not on PATH or JAVA_HOME is not set correctly, provide the installed JDK directory with `-JdkHome "C:\path\to\jdk-21"`. The runner compiles the current Java detection core and executes both regression suites, then the Phase 5, 6 and 7 smoke tests. It stops on failure and removes its temporary compilation directory. The normal run performs 57 checks and does not intentionally persist new records (one invalid POST must be rejected). Run the tests without other concurrent ingestion.

Development results already recorded below: 13 core checks, 15 behavioral checks, 23 Phase 5 integration checks, 7 Phase 6 smoke checks and 16 Phase 7 integration checks passed in their respective runs. **Final local release validation (December 27, 2026): 57/57 checks passed** with Java 21, the running Spring Boot backend, and MySQL (13 core regression, 15 behavioral regression, 17 API smoke, 7 dashboard smoke, and 5 behavioral API/UI smoke checks). The release runner performed no intentional persisted writes. These are synthetic regression and integration results, not a measurement of real-world accuracy.

**Development disclosure:** This is a solo student project. ChatGPT was used as an AI-assisted development tool for code generation, debugging, review, tests and documentation. The implementation uses Java, Spring Boot, Spring Data JPA/Hibernate, Maven, MySQL, HTML, CSS, JavaScript, PowerShell and Git/GitHub. The runtime detection logic is deterministic and heuristic; it does not call an AI service.

## Features

- Batch authentication log analysis and real-time file monitoring (legacy CLI).
- Incremental file reading, input parsing, 180-second event buffer, and synthetic log simulator.
- Four fixed detection rules, overlapping window merging, severity classification and independent incident detection.
- Account-specific behavioral baselines with explainable, heuristic risk scores and persisted unusual-login alerts (backend API).
- REST API for synthetic event ingestion and retrieval.
- MySQL persistence with Spring Data JPA / Hibernate; separate `events` and `alerts` tables.
- Input validation, database-backed alert deduplication, and alert updates.
- Single-instance serialized ingestion and transactions for event/alert persistence.
- Bounded, newest-first API results, combined filters, and dashboard statistics.
- Loopback-only backend configuration and environment-based database password.
- Browser-based security dashboard with live API polling, event and alert filters, evidence details, and a synthetic scenario simulator.

## Detection rules

| Rule | Condition | Severity |
|---|---|---|
| BRUTE_FORCE | At least five failed events from the same IP within 60 seconds | MEDIUM |
| POSSIBLE_ACCOUNT_COMPROMISE | Five failed events against the same account from the same IP within 60 seconds, followed by a successful login event for that account/IP within 120 seconds of the last failure | HIGH |
| POSSIBLE_PASSWORD_SPRAYING | Failed events targeting at least five distinct accounts from the same IP within 60 seconds | HIGH |
| POSSIBLE_DISTRIBUTED_BRUTE_FORCE | Failed events against the same account from at least five distinct IPs within 60 seconds | HIGH |
| POSSIBLE_UNUSUAL_LOGIN | A successful event from an unfamiliar source for an account with at least three earlier successful events in its retained 30-day baseline | MEDIUM / HIGH |

All windows are inclusive at their upper time boundary. A success must occur strictly after the last failure. The rules identify potentially suspicious patterns, not confirmed compromises.

## Architecture

```text
Synthetic event JSON -> EventController -> EventService (validation + transaction)
                                              |
                                              v
                                    SecurityEventRepository -> MySQL events
                                              |
                                      DetectionService
                                              |
                              ThreatDetector + CorrelationEngine + BehavioralDetector
                                              |
                                          AlertService
                                              |
                                    SecurityAlertRepository -> MySQL alerts

Dashboard -> GET events / alerts / dashboard stats -> Services -> Repositories
```

`backend/src/main/java/com/voidsecurity/backend/detection` contains the plain Java detection core. The `entity`, `repository`, `service` and `controller` packages separate persistence, application logic and HTTP handling. The legacy CLI is retained under `src/`.

## Backend setup

Requirements: Java 21, MySQL 8.4, the project's Maven wrapper, and a terminal or IntelliJ IDEA.

Create a dedicated local schema and user once (skip if already configured). Run these statements as a MySQL administrator, replacing the password placeholder with a strong local password:

```sql
CREATE DATABASE IF NOT EXISTS void_db;
CREATE USER 'void_app'@'localhost' IDENTIFIED BY 'REPLACE_WITH_LOCAL_PASSWORD';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, REFERENCES
ON void_db.* TO 'void_app'@'localhost';
```

Configure `VOID_DB_PASSWORD` in your local IntelliJ run configuration (not stored as a project file), then run `VoidBackendApplication` with Java 21. Alternatively, set the environment variable in your current PowerShell session:

```powershell
$secret = Read-Host 'VOID MySQL password' -AsSecureString
$env:VOID_DB_PASSWORD = [System.Net.NetworkCredential]::new('', $secret).Password
cd backend
.\mvnw.cmd spring-boot:run
```

The backend is available at `http://127.0.0.1:8080`. Keep it local. Never commit passwords or real authentication logs. `ddl-auto=update` is a development setting, not a production database migration strategy.

## REST API

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Application status and version |
| POST | `/api/events` | Validate and persist a synthetic event; run detection |
| POST | `/api/events/preview` | Legacy non-persistent JSON echo for demonstrations |
| GET | `/api/events` | Recent events, optional filters |
| GET | `/api/alerts` | Recent alerts, optional filters |
| GET | `/api/dashboard/stats` | All-time counts by event type, alert severity and threat type |

The list endpoints return at most 100 records by default. `limit` is an integer from 1 to 500. Events sort by timestamp and ID descending, alerts by end time and ID descending. Filters combine with AND. Exact string equality follows the configured MySQL collation.

Examples:

```text
/api/events?limit=10&type=LOGIN_FAILED
/api/events?ipAddress=192.168.1.160&userName=incident_test
/api/alerts?severity=HIGH&limit=10
/api/alerts?threatType=BRUTE_FORCE&severity=MEDIUM
/api/alerts?targetUser=distributed_test
/api/dashboard/stats
```

Synthetic event payload:

```json
{
  "type": "LOGIN_FAILED",
  "userName": "demo_user",
  "ipAddress": "192.0.2.10"
}
```

Event timestamps are assigned by the backend at ingestion with microsecond precision. Invalid event types, blank/oversized usernames, invalid IPv4 addresses and invalid list filters or limits return HTTP 400. A browser may render a generic error page rather than JSON.

## Security dashboard (Phase 6)

With MySQL running and the backend started, open **http://127.0.0.1:8080/**.
Spring Boot serves the dashboard from `backend/src/main/resources/static`; no Node.js,
external frontend dependencies, separate frontend server or CORS configuration is required.

- Overview: total events, successful/failed logins, alert counts, threat distribution and severity breakdown (all persisted data).
- Threat alerts: filter by severity, threat type, IP and target account; open an alert to inspect its timestamps and evidence.
- Event explorer: filter by event type, source IP and username.
- Refresh manually or every five seconds while the page is visible. List views show at most the latest 50 matching records.
- Synthetic simulator: submit a handful of fictional events to the local API for each of the four fixed rules, normal traffic, or three behavioral scenarios. The simulator uses documentation-only IP addresses and stores records in the local demo database; it does not attempt any real authentication.

All counts and tables come from the existing REST API, not hardcoded demo data. The dashboard
does not modify the detection engine or the database schema. A sync error is shown explicitly
and previously loaded data may be stale. Keep the backend on loopback; it has no user accounts
or access control.

Run the read-only dashboard smoke test from the project root while the backend is running:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-phase6.ps1
```

Then open the dashboard and check the overview, filters and alert evidence. Optionally run
a synthetic scenario to observe incoming events and alerts. The Phase 5 write test is still
available for end-to-end detection and persistence checks.

## Intelligent detection (Phase 7)

The original four fixed rules are unchanged. The backend adds **behavioral anomaly
detection** for newly ingested successful logins. This is a bounded historical
profile and a transparent heuristic, **not a trained machine-learning model**.

1. Retrieve at most the latest 100 strictly earlier successful events for the
   account within the previous 30 days. Exclude events at the current timestamp,
   future timestamps, failures and other exact usernames.
2. Require at least three prior successes; otherwise the account has insufficient
   history and no unusual-login alert is produced.
3. If the newly observed source IP exists in the retained profile, the login is
   familiar and no unusual-login alert is produced.
4. Otherwise create a `POSSIBLE_UNUSUAL_LOGIN` alert. Start with 50 risk points
   for the new source; add 10 points per earlier failed event for the same
   account and source in the previous 180 seconds, capped at 50 extra points.
   Scores 50–70 are MEDIUM; 80–100 are HIGH.

The risk score is a heuristic prioritization aid, not an estimated probability
of compromise. The evidence records baseline size, known sources, new source,
prior failure count and the score breakdown. The persisted alert represents
the successful login as a point in time. The detector runs only for the newly
received successful event, and its exact-time alert deduplication avoids replay.
A subsequent success from that source learns it into the normal baseline.
Existing alerts remain in the database; this feature does not backfill them.

The dashboard includes a behavioral-alert counter, a fifth threat distribution
category, a new threat filter, expanded evidence with a risk score bar, and these
synthetic scenarios:

| Scenario | Synthetic events | Expected new behavioral alerts |
|---|---:|---|
| Familiar source | 4 | 0 |
| New source | 4 | 1 MEDIUM, score 50 |
| New source after 3 failures | 7 | 1 HIGH, score 80 |

Existing legacy CLI behavior is unchanged. No schema change, new dependency,
external authentication attempt or network service is necessary.

## Legacy CLI

The Phase 4 CLI supports batch analysis, live monitoring and a log simulator. By default its existing source files can remain a frozen Phase 4 snapshot. To eliminate duplicated detection sources, run the optional consolidation script from the project root **before committing**, with the root `src/` clean in Git:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\share-detection-core.ps1
```

This compiles the CLI against the backend detection core before updating three imports and removing the five tracked duplicate root source files. If you skip consolidation, the old CLI compile command (`javac -d out src/*.java`) continues to work independently. After consolidation, compile using both source paths:

```powershell
javac --release 21 -d out src/*.java backend/src/main/java/com/voidsecurity/backend/detection/*.java
java -cp out Main
java -cp out LogMonitor
# In a second terminal:
java -cp out LogSimulator
```

Supported file format (synthetic records in `logs/auth.log`):

```text
2026-12-06 21:00:01 LOGIN_FAILED user=admin ip=192.168.1.20
2026-12-06 21:00:02 LOGIN_SUCCESS user=root ip=192.168.1.30
```

The simulator writes records to a local file; it does not perform real authentication attempts. The file simulator and REST ingestion are separate demo paths; automatic forwarding from the file monitor to the backend is not implemented.

## Testing

Phase 4 manual tests covered all four rules, overlapping windows, independent incidents, below-threshold cases, file handling, and live deduplication. A historical synthetic batch regression produced 74 events, 20 successes, 54 failures, and 10 alerts.

Phase 5 integration tests performed during development verified database creation, valid/invalid event ingestion, event retrieval, all four rules, persistent alert creation and updates, below-threshold behavior, and independent incidents. The final source package also includes a pure Java regression test covering exact 60/120-second boundaries, fractional-second limits, overlap and independent incidents. This test was run with Java 21 and passed all 13 checks when preparing the source package.

Run the core regression from the project root:

```powershell
javac --release 21 -d out backend/src/main/java/com/voidsecurity/backend/detection/*.java scripts/DetectionBoundaryTest.java
java -cp out DetectionBoundaryTest
```

With the backend running, execute the final API smoke test:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-phase5.ps1 -WriteTest
```

Omit `-WriteTest` for read-only API checks plus a deliberately rejected POST. With it, the script inserts 23 synthetic events and expects five new alerts. No records are deleted. The local Spring Boot/MySQL run passed all 23 Phase 5 smoke checks.

### Phase 6 validation (December 21, 2026)

The read-only dashboard smoke test passed **7/7 checks** against the running local backend: HTML, stylesheet, JavaScript, backend health, dashboard statistics, alert filters and event filters. Browser review confirmed the overview, alert list and structured alert evidence. All five synthetic scenarios were run from the dashboard; the recorded totals matched the expected aggregate changes:

| Metric | Before | After | Change |
|---|---:|---:|---:|
| Authentication events | 105 | 129 | +24 |
| Successful logins | 9 | 13 | +4 |
| Failed logins | 96 | 116 | +20 |
| Threat alerts | 20 | 26 | +6 |
| High-severity alerts | 10 | 13 | +3 |

These are results from synthetic local integration testing, not a measurement of detection accuracy on real-world traffic. The dashboard implements five-second polling; its timing was not independently measured in this browser run.

### Phase 7 validation

The pure Java behavioral regression passed 15 checks in the preparation
environment, including cold start, known/new sources, score boundaries,
time windows, account isolation, capped history and learning a new source.
The original 13 core regression checks also passed unchanged. Run both on Java 21:

```powershell
javac --release 21 -d out backend/src/main/java/com/voidsecurity/backend/detection/*.java scripts/DetectionBoundaryTest.java scripts/BehavioralDetectorTest.java
java -cp out DetectionBoundaryTest
java -cp out BehavioralDetectorTest
```

With the local backend restarted and running, run:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\test-phase7.ps1 -WriteTest
```

Omit `-WriteTest` for five read-only checks. The write test uses fresh synthetic
accounts and documentation IP labels, inserts 19 events and expects two new
behavioral alerts (one MEDIUM and one HIGH). Do not run other ingestion during
the test.

**Local validation (December 26, 2026):** all 16/16 Phase 7 integration checks passed against the running Spring Boot/MySQL backend. All three behavioral scenarios were also executed through the dashboard, producing 15 events and two additional unusual-login alerts (one MEDIUM and one HIGH). The HIGH alert evidence displayed the expected 80/100 heuristic score (50 for a new source plus 30 for three recent failures).

| Metric | Before Phase 7 tests | After API test | After browser scenarios |
|---|---:|---:|---:|
| Authentication events | 129 | 148 | 163 |
| Successful logins | 13 | 29 | 41 |
| Failed logins | 116 | 119 | 122 |
| Total threat alerts | 26 | 28 | 30 |
| Unusual-login alerts | 0 | 2 | 4 |

These results validate the synthetic demo and its persistence/evidence flow; they do not establish real-world detection accuracy.

## Roadmap

- [x] Phase 1 — Log Analysis
- [x] Phase 2 — Threat Detection
- [x] Phase 3 — Event Correlation
- [x] Phase 4 — Live Monitoring
- [x] Phase 5 — Backend & Database (23/23 local integration checks passed)
- [x] Phase 6 — Security Dashboard (7/7 local smoke checks and five browser-based synthetic scenarios)
- [x] Phase 7 — Intelligent Detection (16/16 local integration checks and three browser-based behavioral scenarios passed)
- [x] Phase 8 — Release (submission build prepared; 57/57 final local checks passed)

Hackathon video upload and Devpost submission are separate from the software release.

## Limitations

- Educational, loopback-only prototype; no authentication, authorization, TLS, or production deployment hardening.
- IPv4 only for REST event input. Legacy file validation checks the field structure, not IP syntax.
- Fixed rules and 180-second recent-event scan per ingestion; high-volume performance is not benchmarked. Long-running incidents can undercount total historical attempts.
- Behavioral profiles have a cold start, use only recent retained successful logins, and may flag legitimate source changes or miss familiar-source compromises. A malicious successful login can become part of the learned baseline. Scores are uncalibrated heuristics; no production training, ground-truth evaluation, or automatic blocking. Account lookups use the database collation and the core filters exact Java usernames; case variants can reduce the available sample in the bounded query.
- Database overlap deduplication is designed for one backend instance. Multi-instance concurrency and out-of-order events are not fully supported.
- Account-compromise correlation uses the first qualifying failure window per success; distinct successes can each produce an alert. Equal timestamps are not treated as strictly later. String comparisons in Java and MySQL may differ by collation.
- Dashboard polling is not a push/WebSocket stream; the four requests per refresh can reflect slightly different database snapshots during ingestion.
- Alert details exceeding 2,000 Unicode characters are shortened. Statistics cover all persisted data, not a rolling time range. List API supports the first page only.
- Legacy monitor assumes chronological logs, reads complete appended lines, and has limited rotation/recovery support.
- Detection accuracy is not validated against real-world traffic. Use only synthetic data; VOID is not a replacement for a production-grade SIEM.
