# VOID — Cyber Threat Detection Engine

**Version 0.2 | Java 21 | Under Active Development**

VOID is a lightweight, rule-based cybersecurity threat detection engine designed to identify suspicious authentication activity through log analysis.

The project aims to provide accessible security monitoring for small businesses while exploring cybersecurity and software engineering concepts through hands-on development.

## Current Features

- Authentication log parsing
- Successful and failed login tracking
- IP-based event grouping
- Timestamp parsing and chronological sorting
- Sliding window-based brute-force detection
- Structured threat alert generation
- Command-line security reporting

## Detection Rule

VOID generates a potential brute-force alert when at least five failed login attempts originate from the same IP address within a 60-second window.

## Project Structure

```
VOID/
├── src/
│   ├── Main.java
│   ├── LogEvent.java
│   ├── ThreatAlert.java
│   └── ThreatDetector.java
├── logs/
│   └── auth.log
├── .gitignore
└── README.md
```

## Technologies

- Java 21
- Java Collections Framework
- Java Time API
- Object-Oriented Programming
- Git

## Getting Started

Requirements: JDK 21 or later.

Run the following commands from the project root:

```bash
javac -d out src/*.java
java -cp out Main
```

The application reads synthetic authentication records from `logs/auth.log`.

## Example Output

```
VOID v0.2 - Threat Detection Engine

Total Events: 6
Successful Logins: 1
Failed Logins: 5

[ALERT] BRUTE_FORCE
Source IP: 192.168.1.20
Failed Attempts: 5
Start Time: 2026-11-25T22:00:03
End Time: 2026-11-25T22:00:11
Elapsed Time: 8 seconds

Total Threat Alerts: 1
```

## Testing

Seven manual test scenarios have been successfully verified, covering:

- Brute-force detection
- Multiple source IP addresses
- Time-window boundaries
- Unsorted log records
- Multiple suspicious sources
- Failed attempts spread over longer periods

## Roadmap

- [x] Phase 1 — Log Analysis
- [x] Phase 2 — Threat Detection
- [ ] Phase 3 — Event Correlation
- [ ] Phase 4 — Live Monitoring
- [ ] Phase 5 — Backend & Database
- [ ] Phase 6 — Security Dashboard
- [ ] Phase 7 — Intelligent Detection
- [ ] Phase 8 — Release

## Current Limitations

VOID currently supports a predefined synthetic authentication log format. Detection is rule-based, and overlapping time windows may generate repeated alerts.

The current implementation operates on existing log files rather than monitoring events in real time.

## Disclaimer

VOID is an educational and defensive cybersecurity project. It is currently a prototype and is not intended to replace production-grade security monitoring solutions.