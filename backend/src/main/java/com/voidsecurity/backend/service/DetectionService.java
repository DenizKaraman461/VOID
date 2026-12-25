package com.voidsecurity.backend.service;

import com.voidsecurity.backend.detection.*;
import com.voidsecurity.backend.entity.SecurityEvent;
import com.voidsecurity.backend.repository.SecurityEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

@Service
public class DetectionService {

    private final SecurityEventRepository repository;
    private final ThreatDetector detector = new ThreatDetector();
    private final CorrelationEngine correlationEngine = new CorrelationEngine();
    private final BehavioralDetector behavioralDetector = new BehavioralDetector();

    public DetectionService(SecurityEventRepository repository) {
        this.repository = repository;
    }

    public List<ThreatAlert> analyzeRecentEvents(SecurityEvent current) {
        LocalDateTime referenceTime = current.getTimestamp();
        List<SecurityEvent> storedEvents =
                repository.findByTimestampBetweenOrderByTimestampAscIdAsc(
                        referenceTime.minusSeconds(180), referenceTime);

        ArrayList<LogEvent> events = new ArrayList<>();
        HashMap<String, ArrayList<LocalDateTime>> failedTimestamps = new HashMap<>();
        HashMap<String, ArrayList<LocalDateTime>> failedAccountTimestamps = new HashMap<>();

        for (SecurityEvent event : storedEvents) {
            LocalDateTime timestamp = event.getTimestamp();
            events.add(toLogEvent(event));

            if ("LOGIN_FAILED".equals(event.getType())) {
                failedTimestamps.computeIfAbsent(event.getIpAddress(), key -> new ArrayList<>())
                        .add(timestamp);
                String accountKey = event.getIpAddress() + "|" + event.getUserName();
                failedAccountTimestamps.computeIfAbsent(accountKey, key -> new ArrayList<>())
                        .add(timestamp);
            }
        }

        ArrayList<ThreatAlert> alerts = new ArrayList<>();
        alerts.addAll(detector.detectBruteForce(failedTimestamps));
        alerts.addAll(correlationEngine.detectAccountCompromise(events, failedAccountTimestamps));
        alerts.addAll(correlationEngine.detectPasswordSpraying(events));
        alerts.addAll(correlationEngine.detectDistributedBruteForce(events));
        // Evaluate only the newly saved success, never replay historical successes.
        if ("LOGIN_SUCCESS".equals(current.getType())) {
            List<LogEvent> baseline = repository.findPriorSuccessfulLogins(
                            current.getUserName(),
                            referenceTime.minusDays(BehavioralDetector.BASELINE_DAYS),
                            referenceTime, PageRequest.of(0, BehavioralDetector.BASELINE_LIMIT))
                    .stream().map(DetectionService::toLogEvent).toList();
            behavioralDetector.detectUnusualLogin(toLogEvent(current), baseline, events)
                    .ifPresent(alerts::add);
        }
        return alerts;
    }

    private static LogEvent toLogEvent(SecurityEvent event) {
        LocalDateTime timestamp = event.getTimestamp();
        return new LogEvent(timestamp.toLocalDate().toString(),
                timestamp.toLocalTime().toString(), event.getType(),
                event.getUserName(), event.getIpAddress());
    }
}
