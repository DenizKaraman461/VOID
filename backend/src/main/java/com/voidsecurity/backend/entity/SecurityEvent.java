package com.voidsecurity.backend.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "events")
public class SecurityEvent {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private LocalDateTime timestamp;
    private String type;
    private String userName;
    private String ipAddress;

    public SecurityEvent() {}

    public SecurityEvent(LocalDateTime timestamp, String type, String userName, String ipAddress) {
        this.timestamp = timestamp;
        this.type = type;
        this.userName = userName;
        this.ipAddress = ipAddress;
    }

    public Long getId() { return id; }
    public LocalDateTime getTimestamp() { return timestamp; }
    public String getType() { return type; }
    public String getUserName() { return userName; }
    public String getIpAddress() { return ipAddress; }
}
