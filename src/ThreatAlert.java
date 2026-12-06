import java.time.LocalDateTime;
import java.time.Duration;

public class ThreatAlert {

    private final String threatType;
    private final String ipAddress;
    private final int failedAttempts;
    private final LocalDateTime startTime;
    private final LocalDateTime endTime;
    private final Severity severity;
    private final String details;
    private String targetUser;

    public ThreatAlert(String threatType, String ipAddress,
                       int failedAttempts, LocalDateTime startTime,
                       LocalDateTime endTime) {

        this(threatType, ipAddress, failedAttempts,
                startTime, endTime, Severity.MEDIUM, "");
    }

    public ThreatAlert(String threatType, String ipAddress,
                       int failedAttempts, LocalDateTime startTime,
                       LocalDateTime endTime, Severity severity,
                       String details) {

        this.threatType = threatType;
        this.ipAddress = ipAddress;
        this.failedAttempts = failedAttempts;
        this.startTime = startTime;
        this.endTime = endTime;
        this.severity = severity;
        this.details = details;
    }

    public String getThreatType() {
        return threatType;
    }

    public String getIpAddress() {
        return ipAddress;
    }

    public int getFailedAttempts() {
        return failedAttempts;
    }

    public LocalDateTime getStartTime() {
        return startTime;
    }

    public LocalDateTime getEndTime() {
        return endTime;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getDetails() {
        return details;
    }

    public String getTargetUser() {
        return targetUser;
    }

    public void setTargetUser(String targetUser) {
        this.targetUser = targetUser;
    }

    public long getElapsedSeconds() {
        long duration = Duration.between(startTime, endTime).getSeconds();
        return duration;
    }
}


