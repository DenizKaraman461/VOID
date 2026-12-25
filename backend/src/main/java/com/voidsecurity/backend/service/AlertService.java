package com.voidsecurity.backend.service;

import com.voidsecurity.backend.detection.ThreatAlert;
import com.voidsecurity.backend.detection.BehavioralDetector;
import com.voidsecurity.backend.entity.SecurityAlert;
import com.voidsecurity.backend.repository.SecurityAlertRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Optional;

@Service
public class AlertService {

    private final SecurityAlertRepository repository;

    public AlertService(SecurityAlertRepository repository) {
        this.repository = repository;
    }

    public SecurityAlert saveAlert(SecurityAlert alert) {
        return repository.save(alert);
    }

    public SecurityAlert saveDetectedAlert(ThreatAlert alert) {
        Optional<SecurityAlert> existingAlert;

        if ("POSSIBLE_ACCOUNT_COMPROMISE".equals(alert.getThreatType())
                || BehavioralDetector.THREAT_TYPE.equals(alert.getThreatType())) {
            existingAlert = repository.findFirstByThreatTypeAndIpAddressAndTargetUserAndEndTime(
                    alert.getThreatType(), alert.getIpAddress(), alert.getTargetUser(), alert.getEndTime());
        } else {
            existingAlert = repository
                    .findFirstByThreatTypeAndIpAddressAndTargetUserAndStartTimeLessThanEqualAndEndTimeGreaterThanEqualOrderByEndTimeDesc(
                            alert.getThreatType(), alert.getIpAddress(), alert.getTargetUser(),
                            alert.getEndTime(), alert.getStartTime());
        }

        String details = fitDetails(alert.getDetails());
        if (existingAlert.isPresent()) {
            SecurityAlert stored = existingAlert.get();
            if (alert.getEndTime().isAfter(stored.getEndTime())) {
                stored.extendAlert(alert.getEndTime(), alert.getFailedAttempts(), details);
                System.out.println("ALERT UPDATED: " + alert.getThreatType());
                return repository.save(stored);
            }
            return stored;
        }

        SecurityAlert securityAlert = new SecurityAlert(alert.getThreatType(),
                alert.getSeverity().name(), alert.getIpAddress(), alert.getTargetUser(),
                alert.getFailedAttempts(), alert.getStartTime(), alert.getEndTime(), details);
        System.out.println("NEW ALERT: " + alert.getThreatType());
        return saveAlert(securityAlert);
    }

    // The existing alerts.details column is VARCHAR(2000).
    private String fitDetails(String details) {
        if (details == null) return "";
        if (details.codePointCount(0, details.length()) <= 2000) return details;
        return details.substring(0, details.offsetByCodePoints(0, 1997)) + "...";
    }

    public List<SecurityAlert> getRecentAlerts(int limit, String threatType,
                                              String severity, String ipAddress, String targetUser) {
        ApiValidation.limit(limit);
        if (threatType != null) ApiValidation.threatType(threatType);
        if (severity != null) ApiValidation.severity(severity);
        if (ipAddress != null) ApiValidation.ipAddress(ipAddress);
        if (targetUser != null) ApiValidation.username(targetUser);

        return repository.findFilteredAlerts(threatType, severity, ipAddress, targetUser,
                PageRequest.of(0, limit, Sort.by(Sort.Direction.DESC, "endTime", "id")));
    }
}
