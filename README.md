# VOID — Cyber Threat Detection Engine

**Version 0.3 | Java 21 | Under Active Development**

VOID is a lightweight, rule-based cybersecurity threat detection engine that identifies suspicious authentication activity through log analysis and event correlation.

The project aims to develop an accessible security monitoring solution for small businesses.

## Current Features

- Authentication log parsing
- Successful and failed login tracking
- IP-based and account-based event grouping
- Sliding window-based threat detection
- Security event correlation
- Severity classification
- Overlapping brute-force alert deduplication
- Unified threat reporting

## Detection Rules

| Threat | Detection Rule | Severity |
|---|---|---|
| Brute Force | At least 5 failed login attempts from the same IP within 60 seconds | MEDIUM |
| Possible Account Compromise | At least 5 failed attempts against the same account from the same IP within 60 seconds, followed by a successful login from that IP to that account within 120 seconds | HIGH |
| Possible Password Spraying | Failed login attempts targeting at least 5 distinct accounts from the same IP within 60 seconds | HIGH |
| Possible Distributed Brute Force | Failed login attempts against the same account from at least 5 distinct IP addresses within 60 seconds | HIGH |

## Architecture

- `Main.java` — Application entry point, log parsing and reporting
- `LogEvent.java` — Authentication event model
- `ThreatAlert.java` — Structured security alert model
- `ThreatDetector.java` — Brute-force detection and overlapping window merging
- `CorrelationEngine.java` — Security event correlation and advanced detection rules
- `Severity.java` — Alert severity enumeration

## Technologies

- Java 21
- Java Collections Framework
- Java Time API
- Object-Oriented Programming
- HashMap and HashSet
- Sliding Window Algorithms
- Git and GitHub

## Getting Started

Requirements: JDK 21 or later.

Run the following commands from the project root:

```bash
javac -d out src/*.java
java -cp out Main
```

The application reads synthetic authentication records from `logs/auth.log`.

## Testing

The detection engine has been manually tested against scenarios covering:

- Brute-force detection
- Account compromise correlation
- Password spraying
- Distributed brute force
- Time-window boundaries
- Different usernames and IP addresses
- Overlapping attack windows
- Independent attack incidents
- Multiple threat types in a single log file
- Negative detection scenarios

## Roadmap

- [x] Phase 1 — Log Analysis
- [x] Phase 2 — Threat Detection
- [x] Phase 3 — Event Correlation
- [ ] Phase 4 — Live Monitoring
- [ ] Phase 5 — Backend & Database
- [ ] Phase 6 — Security Dashboard
- [ ] Phase 7 — Intelligent Detection
- [ ] Phase 8 — Release

## Current Limitations

- Supports a predefined authentication log format.
- Processes existing log files rather than monitoring events in real time.
- Detection thresholds are currently fixed.
- Password spraying and distributed brute-force detection generate at most one alert per respective source IP or target account per analysis.
- Detection rules identify suspicious patterns rather than confirmed attacks.
- Testing is currently performed manually.

## Disclaimer

VOID is an educational and defensive cybersecurity project under active development. It is not intended to replace production-grade security monitoring solutions.