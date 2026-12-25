package com.voidsecurity.backend.detection;

import java.time.LocalDateTime;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;
import java.util.stream.Collectors;

/**
 * Explainable, account-specific baseline. No trained ML model and no external service.
 * Only a newly ingested successful event is assessed against strictly earlier events.
 */
public final class BehavioralDetector {
    public static final String THREAT_TYPE = "POSSIBLE_UNUSUAL_LOGIN";
    public static final int BASELINE_DAYS = 30;
    public static final int BASELINE_LIMIT = 100;
    public static final int MIN_BASELINE_SUCCESSES = 3;
    public static final int FAILURE_WINDOW_SECONDS = 180;

    public Optional<ThreatAlert> detectUnusualLogin(LogEvent current,
                                                   List<LogEvent> priorSuccesses,
                                                   List<LogEvent> recentEvents) {
        if (!"LOGIN_SUCCESS".equals(current.getType())) return Optional.empty();

        LocalDateTime now = current.getTimestamp();
        LocalDateTime baselineStart = now.minusDays(BASELINE_DAYS);

        // Defensive filtering keeps the current event, future events, failed logins
        // and other accounts out of the baseline, even if a caller supplies them.
        List<LogEvent> baseline = priorSuccesses.stream()
                .filter(e -> "LOGIN_SUCCESS".equals(e.getType()))
                .filter(e -> current.getUserName().equals(e.getUserName()))
                .filter(e -> !e.getTimestamp().isBefore(baselineStart)
                        && e.getTimestamp().isBefore(now))
                .sorted(Comparator.comparing(LogEvent::getTimestamp).reversed())
                .limit(BASELINE_LIMIT)
                .toList();

        if (baseline.size() < MIN_BASELINE_SUCCESSES) return Optional.empty();

        TreeSet<String> knownSources = baseline.stream()
                .map(LogEvent::getIpAddress)
                .collect(Collectors.toCollection(TreeSet::new));

        // A source is familiar if any retained successful login used it.
        if (knownSources.contains(current.getIpAddress())) return Optional.empty();

        LocalDateTime failureStart = now.minusSeconds(FAILURE_WINDOW_SECONDS);
        int failedAttempts = (int) recentEvents.stream()
                .filter(e -> "LOGIN_FAILED".equals(e.getType()))
                .filter(e -> current.getUserName().equals(e.getUserName())
                        && current.getIpAddress().equals(e.getIpAddress()))
                .filter(e -> !e.getTimestamp().isBefore(failureStart)
                        && e.getTimestamp().isBefore(now))
                .count();

        // Heuristic points, not a probability: new source = 50;
        // +10 per preceding same-source/account failure, capped at +50.
        int score = 50 + 10 * Math.min(failedAttempts, 5);
        Severity severity = score >= 80 ? Severity.HIGH : Severity.MEDIUM;

        String sample = knownSources.stream().limit(10).collect(Collectors.joining(", "));
        if (knownSources.size() > 10) sample += ", ...";

        String details = "Risk score: " + score + "/100 (heuristic; not probability)"
                + "\nReason: successful login from a source not seen in the account baseline"
                + "\nBaseline: " + baseline.size() + " earlier successes in the last "
                + BASELINE_DAYS + " days (latest " + BASELINE_LIMIT + " maximum)"
                + "\nKnown source count: " + knownSources.size()
                + "\nKnown sources (up to 10): " + sample
                + "\nNew source: " + current.getIpAddress()
                + "\nPrior failures for this account and source in " + FAILURE_WINDOW_SECONDS
                + " seconds: " + failedAttempts
                + "\nScore breakdown: 50 unseen source + "
                + (10 * Math.min(failedAttempts, 5)) + " recent failure points";

        // This is a point-in-time successful-login anomaly, not a failure interval.
        ThreatAlert alert = new ThreatAlert(THREAT_TYPE, current.getIpAddress(),
                failedAttempts, now, now, severity, details);
        alert.setTargetUser(current.getUserName());
        return Optional.of(alert);
    }
}
