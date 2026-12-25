package com.voidsecurity.backend.service;

import com.voidsecurity.backend.detection.BehavioralDetector;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.util.Set;

final class ApiValidation {

    static final Set<String> EVENT_TYPES = Set.of("LOGIN_FAILED", "LOGIN_SUCCESS");
    static final Set<String> THREAT_TYPES = Set.of(
            "BRUTE_FORCE", "POSSIBLE_ACCOUNT_COMPROMISE",
            "POSSIBLE_PASSWORD_SPRAYING", "POSSIBLE_DISTRIBUTED_BRUTE_FORCE",
            BehavioralDetector.THREAT_TYPE);
    static final Set<String> SEVERITIES = Set.of("LOW", "MEDIUM", "HIGH", "CRITICAL");

    private static final String OCTET =
            "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
    private static final String IPV4 = OCTET + "(\\." + OCTET + "){3}";

    private ApiValidation() {}

    static void limit(int limit) {
        if (limit < 1 || limit > 500) {
            throw badRequest("Limit must be between 1 and 500");
        }
    }

    static void eventType(String type) {
        if (type == null || !EVENT_TYPES.contains(type)) {
            throw badRequest("Invalid event type");
        }
    }

    static void username(String username) {
        if (username == null || username.isBlank() || username.length() > 255) {
            throw badRequest("Invalid username");
        }
    }

    static void ipAddress(String ipAddress) {
        if (ipAddress == null || !ipAddress.matches(IPV4)) {
            throw badRequest("Invalid IPv4 address");
        }
    }

    static void threatType(String threatType) {
        if (threatType == null || !THREAT_TYPES.contains(threatType)) {
            throw badRequest("Invalid threat type");
        }
    }

    static void severity(String severity) {
        if (severity == null || !SEVERITIES.contains(severity)) {
            throw badRequest("Invalid severity");
        }
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }
}
