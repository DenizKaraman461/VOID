import java.time.LocalDateTime;
import java.time.Duration;

public class ThreatAlert {

    private final String threatType;
    private final String ipAddress;
    private final int failedAttempts;
    private final LocalDateTime startTime;
    private final LocalDateTime endTime;

    public ThreatAlert(String threatType, String ipAddress, int failedAttempts, LocalDateTime startTime, LocalDateTime endTime) {
        this.threatType =threatType;
        this.ipAddress =ipAddress;
        this.failedAttempts =failedAttempts;
        this.startTime =startTime;
        this.endTime =endTime;
    }

    public String getThreatType() { return threatType;}
    public String getIpAddress() { return ipAddress;}
    public int getFailedAttempts() { return failedAttempts;}
    public LocalDateTime getStartTime() { return startTime;}
    public LocalDateTime getEndTime() { return endTime;}

    public long getElapsedSeconds() {
        long duration =Duration.between( startTime, endTime).getSeconds();
        return duration;
    }
}
