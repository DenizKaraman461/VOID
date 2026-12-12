package com.voidsecurity.backend.controller;

import com.voidsecurity.backend.entity.SecurityEvent;
import com.voidsecurity.backend.service.EventService;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
public class EventController {

    private final EventService service;

    public EventController(EventService service) {
        this.service = service;
    }

    public record EventRequest(String type, String userName, String ipAddress) {}

    @PostMapping("/api/events/preview")
    public EventRequest receiveEvent(@RequestBody EventRequest event) {
        return event;
    }

    @PostMapping("/api/events")
    public SecurityEvent saveEvent(@RequestBody EventRequest event) {
        return service.saveEvent(event.type(), event.userName(), event.ipAddress());
    }

    @GetMapping("/api/events")
    public List<SecurityEvent> getAllEvents(
            @RequestParam(name = "limit", defaultValue = "100") int limit,
            @RequestParam(name = "type", required = false) String type,
            @RequestParam(name = "ipAddress", required = false) String ipAddress,
            @RequestParam(name = "userName", required = false) String userName) {
        return service.getRecentEvents(limit, type, ipAddress, userName);
    }
}
