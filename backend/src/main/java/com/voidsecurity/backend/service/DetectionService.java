package com.voidsecurity.backend.service;

import com.voidsecurity.backend.detection.*;
import com.voidsecurity.backend.entity.SecurityEvent;
import com.voidsecurity.backend.repository.SecurityEventRepository;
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

    public DetectionService(SecurityEventRepository repository) {
        this.repository = repository;
    }

    public List<ThreatAlert> analyzeRecentEvents(LocalDateTime referenceTime) {
        List<SecurityEvent> storedEvents =
                repository.findByTimestampBetweenOrderByTimestampAscIdAsc(
                        referenceTime.minusSeconds(180), referenceTime);

        ArrayList<LogEvent> events = new ArrayList<>();
        HashMap<String, ArrayList<LocalDateTime>> failedTimestamps = new HashMap<>();
        HashMap<String, ArrayList<LocalDateTime>> failedAccountTimestamps = new HashMap<>();

        for (SecurityEvent event : storedEvents) {
            LocalDateTime timestamp = event.getTimestamp();
            events.add(new LogEvent(timestamp.toLocalDate().toString(),
                    timestamp.toLocalTime().toString(), event.getType(),
                    event.getUserName(), event.getIpAddress()));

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
        return alerts;
    }
}
