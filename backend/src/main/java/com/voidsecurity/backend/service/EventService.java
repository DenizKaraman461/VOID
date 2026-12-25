package com.voidsecurity.backend.service;

import com.voidsecurity.backend.detection.ThreatAlert;
import com.voidsecurity.backend.entity.SecurityEvent;
import com.voidsecurity.backend.repository.SecurityEventRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Objects;

@Service
public class EventService {

    private final SecurityEventRepository repository;
    private final DetectionService detectionService;
    private final AlertService alertService;
    private final TransactionTemplate transactionTemplate;

    public EventService(SecurityEventRepository repository,
                        DetectionService detectionService,
                        AlertService alertService,
                        PlatformTransactionManager transactionManager) {
        this.repository = repository;
        this.detectionService = detectionService;
        this.alertService = alertService;
        this.transactionTemplate = new TransactionTemplate(transactionManager);
    }

    // The transaction commits before the single-instance lock is released.
    public synchronized SecurityEvent saveEvent(String type, String userName, String ipAddress) {
        ApiValidation.eventType(type);
        ApiValidation.username(userName);
        ApiValidation.ipAddress(ipAddress);

        return Objects.requireNonNull(transactionTemplate.execute(status -> {
            // Match the precision of MySQL DATETIME(6).
            LocalDateTime now = LocalDateTime.now().truncatedTo(ChronoUnit.MICROS);
            SecurityEvent savedEvent = repository.save(new SecurityEvent(now, type, userName, ipAddress));

            List<ThreatAlert> alerts = detectionService.analyzeRecentEvents(savedEvent);
            for (ThreatAlert alert : alerts) {
                alertService.saveDetectedAlert(alert);
            }
            return savedEvent;
        }));
    }

    public List<SecurityEvent> getRecentEvents(int limit, String type,
                                               String ipAddress, String userName) {
        ApiValidation.limit(limit);
        if (type != null) ApiValidation.eventType(type);
        if (ipAddress != null) ApiValidation.ipAddress(ipAddress);
        if (userName != null) ApiValidation.username(userName);

        return repository.findFilteredEvents(type, ipAddress, userName,
                PageRequest.of(0, limit, Sort.by(Sort.Direction.DESC, "timestamp", "id")));
    }
}
