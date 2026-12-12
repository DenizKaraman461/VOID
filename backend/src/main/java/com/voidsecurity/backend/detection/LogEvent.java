package com.voidsecurity.backend.detection;

import java.time.LocalDateTime;

public class LogEvent {
    private String date;
    private String time;
    private String type;
    private String userName;
    private String ipAddress;

    public LogEvent(String date, String time, String type, String userName, String ipAddress) {
        this.date = date;
        this.time = time;
        this.type = type;
        this.userName = userName;
        this.ipAddress = ipAddress;
    }

    public String getDate() { return date; }
    public String getTime() { return time; }
    public String getType() { return type; }
    public String getUserName() { return userName; }
    public String getIpAddress() { return ipAddress; }
    public LocalDateTime getTimestamp() { return LocalDateTime.parse(date + "T" + time); }
}
