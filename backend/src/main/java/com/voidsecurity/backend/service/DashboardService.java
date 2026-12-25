package com.voidsecurity.backend.service;

import com.voidsecurity.backend.detection.BehavioralDetector;
import com.voidsecurity.backend.repository.SecurityAlertRepository;
import com.voidsecurity.backend.repository.SecurityEventRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.LinkedHashMap;
import java.util.Map;

@Service
public class DashboardService {

    private final SecurityEventRepository events;
    private final SecurityAlertRepository alerts;

    public DashboardService(SecurityEventRepository events, SecurityAlertRepository alerts) {
        this.events = events;
        this.alerts = alerts;
    }

    public record DashboardStats(long totalEvents, long successfulLogins, long failedLogins,
                                 long totalAlerts, Map<String, Long> alertsBySeverity,
                                 Map<String, Long> alertsByType) {}

    @Transactional(readOnly = true)
    public DashboardStats getStats() {
        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (String severity : new String[]{"LOW", "MEDIUM", "HIGH", "CRITICAL"}) {
            bySeverity.put(severity, alerts.countBySeverity(severity));
        }

        Map<String, Long> byType = new LinkedHashMap<>();
        for (String threatType : new String[]{"BRUTE_FORCE", "POSSIBLE_ACCOUNT_COMPROMISE",
                "POSSIBLE_PASSWORD_SPRAYING", "POSSIBLE_DISTRIBUTED_BRUTE_FORCE",
                BehavioralDetector.THREAT_TYPE}) {
            byType.put(threatType, alerts.countByThreatType(threatType));
        }

        return new DashboardStats(events.count(), events.countByType("LOGIN_SUCCESS"),
                events.countByType("LOGIN_FAILED"), alerts.count(), bySeverity, byType);
    }
}
