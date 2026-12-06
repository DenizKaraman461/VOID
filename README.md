# VOID — Cyber Threat Detection Engine

**Version 0.4 | Java 21 | Under Active Development**

VOID is a lightweight, rule-based cybersecurity threat detection
engine that identifies suspicious authentication activity through
real-time log monitoring, log analysis, and event correlation.

The project aims to develop an accessible security monitoring
solution for small businesses.

## Current Features

- Authentication log parsing and validation
- Successful and failed login tracking
- IP-based and account-based event grouping
- Sliding window-based threat detection
- Security event correlation
- Severity classification
- Batch log analysis
- Real-time log monitoring
- Incremental file reading
- 180-second event buffer
- Live alert deduplication for all four detection rules
- Automatic cleanup of expired events and alert records
- Independent and overlapping attack detection
- Invalid and incomplete log handling
- Log truncation and missing file recovery
- Interactive authentication log simulator

## Detection Rules

| Threat | Detection Rule | Severity |
|---|---|---|
| Brute Force | At least 5 failed login attempts from the same IP within 60 seconds | MEDIUM |
| Possible Account Compromise | At least 5 failed attempts against the same account from the same IP within 60 seconds, followed by a successful login to that account from the same IP within 120 seconds | HIGH |
| Possible Password Spraying | Failed login attempts targeting at least 5 distinct accounts from the same IP within 60 seconds | HIGH |
| Possible Distributed Brute Force | Failed login attempts against the same account from at least 5 distinct IP addresses within 60 seconds | HIGH |

## Architecture

| Component | Responsibility |
|---|---|
| Main.java | Batch log analysis and threat reporting |
| LogMonitor.java | Real-time log monitoring, event buffering and alert deduplication |
| LogSimulator.java | Synthetic authentication traffic and controlled attack scenario generation |
| LogParser.java | Shared log parsing and input validation |
| LogEvent.java | Authentication event model |
| ThreatAlert.java | Structured security alert model |
| ThreatDetector.java | Brute-force detection and overlapping window merging |
| CorrelationEngine.java | Security event correlation and advanced detection rules |
| Severity.java | Alert severity enumeration |

### Live Monitoring Workflow

```text
Log Simulator / Authentication Logs
                |
                v
             auth.log
                |
                v
            LogMonitor
                |
                v
             LogParser
                |
                v
           Event Buffer
                |
                v
  ThreatDetector + CorrelationEngine
                |
                v
       Alert Deduplication
                |
                v
          Security Alerts
```

## Technologies

- Java 21
- Java Collections Framework
- Java Time API
- Java NIO File API
- RandomAccessFile
- Object-Oriented Programming
- HashMap and HashSet
- Sliding Window Algorithms
- Exception Handling
- Input Validation
- File Polling
- Git and GitHub

## Getting Started

### Requirements

- JDK 21 or later
- A terminal or Java-compatible IDE

Compile the project from the project root:

```bash
javac -d out src/*.java
```

### Batch Log Analysis

Analyze existing authentication logs:

```bash
java -cp out Main
```

### Real-Time Monitoring

Start the live monitoring engine:

```bash
java -cp out LogMonitor
```

The monitor checks for new log records every second and
processes newly appended, complete lines.

### Log Simulator

Open a second terminal while LogMonitor is running:

```bash
java -cp out LogSimulator
```

Select a simulation scenario:

```text
===== VOID LOG SIMULATOR =====
1. Random Traffic
2. Brute Force
3. Password Spraying
4. Distributed Brute Force
5. Account Compromise
0. Exit
```

The simulator generates synthetic authentication records
without performing real authentication attempts or network attacks.

## Supported Log Format

VOID currently processes authentication logs stored in
`logs/auth.log`.

Example:

```text
2026-12-06 21:00:01 LOGIN_FAILED user=admin ip=192.168.1.20
2026-12-06 21:00:02 LOGIN_SUCCESS user=root ip=192.168.1.30
```

Supported event types:

- LOGIN_SUCCESS
- LOGIN_FAILED

## Testing

The engine has been manually tested against the following scenarios:

| Test Scenario | Result |
|---|---|
| Brute Force Detection | PASS |
| Password Spraying Detection | PASS |
| Distributed Brute Force Detection | PASS |
| Account Compromise Correlation | PASS |
| Overlapping Attack Windows | PASS |
| Independent Attack Incidents | PASS |
| Real-Time Log Monitoring | PASS |
| Incremental Log Reading | PASS |
| Event Buffer Cleanup | PASS |
| Live Alert Deduplication | PASS |
| Alert Memory Cleanup | PASS |
| Invalid Log Handling | PASS |
| Incomplete Log Handling | PASS |
| Log File Truncation | PASS |
| Missing File Recovery During Monitoring | PASS |
| Random Traffic Simulation | PASS |
| Controlled Attack Simulations | PASS |
| 60/61-Second Brute Force Boundary | PASS |
| 120/121-Second Correlation Boundary | PASS |
| Below-Threshold Negative Testing | PASS |
| Batch Analysis Regression Testing | PASS |

### Latest Batch Regression Test

| Metric | Result |
|---|---:|
| Total Events | 74 |
| Successful Logins | 20 |
| Failed Logins | 54 |
| Brute Force Alerts | 6 |
| Possible Account Compromise Alerts | 2 |
| Possible Password Spraying Alerts | 1 |
| Possible Distributed Brute Force Alerts | 1 |
| Total Threat Alerts | 10 |

These results were obtained using synthetic test data
and do not represent real-world detection accuracy.

## Roadmap

- [x] Phase 1 — Log Analysis
- [x] Phase 2 — Threat Detection
- [x] Phase 3 — Event Correlation
- [x] Phase 4 — Live Monitoring
- [ ] Phase 5 — Backend & Database
- [ ] Phase 6 — Security Dashboard
- [ ] Phase 7 — Intelligent Detection
- [ ] Phase 8 — Release

## Current Limitations

- Supports a predefined authentication log format.
- Detection thresholds are currently fixed.
- Live monitoring uses file polling rather than event-driven ingestion.
- Live monitoring assumes chronologically ordered events.
- Existing log records are not automatically replayed when live monitoring starts.
- Buffer and alert cleanup occur when new valid events arrive.
- Advanced log rotation and concurrent file access scenarios are not fully supported.
- Missing files at startup are not currently handled by the live monitor.
- IP field validation does not verify actual IPv4 or IPv6 syntax.
- High-volume processing performance has not been benchmarked.
- Events and alerts are not yet stored in a database.
- Detection rules identify suspicious patterns rather than confirmed attacks.
- Testing is currently performed manually.

## Disclaimer

VOID is an educational and defensive cybersecurity project
under active development.

It is not intended to replace production-grade SIEM or
security monitoring solutions.