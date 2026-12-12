package com.voidsecurity.backend.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "alerts")
public class SecurityAlert {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String threatType;
    private String severity;
    private String ipAddress;
    private String targetUser;
    private int failedAttempts;
    private LocalDateTime startTime;
    private LocalDateTime endTime;
    @Column(length = 2000)
    private String details;

    public SecurityAlert() {}

    public SecurityAlert(String threatType, String severity, String ipAddress, String targetUser,
                         int failedAttempts, LocalDateTime startTime, LocalDateTime endTime, String details) {
        this.threatType = threatType;
        this.severity = severity;
        this.ipAddress = ipAddress;
        this.targetUser = targetUser;
        this.failedAttempts = failedAttempts;
        this.startTime = startTime;
        this.endTime = endTime;
        this.details = details;
    }

    public Long getId() { return id; }
    public String getThreatType() { return threatType; }
    public String getSeverity() { return severity; }
    public String getIpAddress() { return ipAddress; }
    public String getTargetUser() { return targetUser; }
    public int getFailedAttempts() { return failedAttempts; }
    public LocalDateTime getStartTime() { return startTime; }
    public LocalDateTime getEndTime() { return endTime; }
    public String getDetails() { return details; }

    public void extendAlert(LocalDateTime newEndTime, int newFailedAttempts, String newDetails) {
        if (newEndTime.isAfter(this.endTime)) {
            this.endTime = newEndTime;
            this.failedAttempts = Math.max(this.failedAttempts, newFailedAttempts);
            this.details = newDetails;
        }
    }
}
