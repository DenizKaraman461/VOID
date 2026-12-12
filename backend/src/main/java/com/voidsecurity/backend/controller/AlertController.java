package com.voidsecurity.backend.controller;

import com.voidsecurity.backend.entity.SecurityAlert;
import com.voidsecurity.backend.service.AlertService;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
public class AlertController {

    private final AlertService service;

    public AlertController(AlertService service) {
        this.service = service;
    }

    @GetMapping("/api/alerts")
    public List<SecurityAlert> getAllAlerts(
            @RequestParam(name = "limit", defaultValue = "100") int limit,
            @RequestParam(name = "threatType", required = false) String threatType,
            @RequestParam(name = "severity", required = false) String severity,
            @RequestParam(name = "ipAddress", required = false) String ipAddress,
            @RequestParam(name = "targetUser", required = false) String targetUser) {
        return service.getRecentAlerts(limit, threatType, severity, ipAddress, targetUser);
    }
}
