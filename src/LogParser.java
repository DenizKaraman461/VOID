import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;

public class LogParser {

    public LogEvent parse(String line) {

        String[] parts = line.trim().split("\\s+");

        if (parts.length != 5) {
            throw new IllegalArgumentException("Invalid log format");
        }

        String date = parts[0];
        String time = parts[1];
        String eventType = parts[2];

        if (!eventType.equals("LOGIN_FAILED") &&
                !eventType.equals("LOGIN_SUCCESS")) {
            throw new IllegalArgumentException("Unknown event type");
        }

        if (!parts[3].startsWith("user=") ||
                parts[3].length() <= 5) {
            throw new IllegalArgumentException("Invalid username");
        }

        if (!parts[4].startsWith("ip=") ||
                parts[4].length() <= 3) {
            throw new IllegalArgumentException("Invalid IP field");
        }

        try {
            LocalDateTime.parse(date + "T" + time);
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("Invalid timestamp");
        }

        String userName = parts[3].substring(5);
        String ipAddress = parts[4].substring(3);

        return new LogEvent(
                date, time, eventType, userName, ipAddress);
    }
}