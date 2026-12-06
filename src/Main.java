import java.io.BufferedReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;

public class Main {
    public static void main(String[] args) {

        Path path = Path.of("logs/auth.log");
        ArrayList<LogEvent> events = new ArrayList<>();

        int successfulLogins = 0;
        int failedLogins = 0;

        HashMap<String, Integer> failedAttempts = new HashMap<>();
        HashMap<String, ArrayList<LocalDateTime>> failedTimestamps = new HashMap<>();
        HashMap<String, ArrayList<LocalDateTime>> failedAccountTimestamps = new HashMap<>();

        System.out.println("==================================");
        System.out.println("VOID v0.3 - Threat Detection Engine");
        System.out.println("==================================");

        // LOG READING

        try (BufferedReader reader = Files.newBufferedReader(path)) {

            String line;

            while ((line = reader.readLine()) != null) {

                String[] parts = line.split(" ");

                String date = parts[0];
                String time = parts[1];
                String eventType = parts[2];
                String userName = parts[3].substring(5);
                String ipAddress = parts[4].substring(3);

                LogEvent event = new LogEvent(
                        date, time, eventType, userName, ipAddress);

                events.add(event);
            }

        } catch (IOException e) {
            System.out.println("Error reading log file.");
            return;
        }

        // LOGIN ANALYSIS

        for (LogEvent event : events) {

            if (event.getType().equals("LOGIN_SUCCESS")) {
                successfulLogins++;
            }

            else if (event.getType().equals("LOGIN_FAILED")) {

                failedLogins++;

                String ip = event.getIpAddress();

                failedAttempts.put(ip,
                        failedAttempts.getOrDefault(ip, 0) + 1);

                if (!failedTimestamps.containsKey(ip)) {
                    failedTimestamps.put(ip, new ArrayList<>());
                }

                failedTimestamps.get(ip).add(event.getTimestamp());

                String accountKey = ip + "|" + event.getUserName();

                if (!failedAccountTimestamps.containsKey(accountKey)) {
                    failedAccountTimestamps.put(accountKey, new ArrayList<>());
                }

                failedAccountTimestamps.get(accountKey)
                        .add(event.getTimestamp());
            }
        }

        // THREAT DETECTION

        ThreatDetector detector = new ThreatDetector();

        ArrayList<ThreatAlert> alerts =
                detector.detectBruteForce(failedTimestamps);

        CorrelationEngine engine = new CorrelationEngine();

        alerts.addAll(engine.detectAccountCompromise(
                events, failedAccountTimestamps));

        alerts.addAll(engine.detectPasswordSpraying(events));

        alerts.addAll(engine.detectDistributedBruteForce(events));

        // REPORTING

        System.out.println("Total Events: " + events.size());
        System.out.println("Successful Logins: " + successfulLogins);
        System.out.println("Failed Logins: " + failedLogins);
        System.out.println();

        System.out.println("Failed Login Attempts By IP:");

        for (String ip : failedAttempts.keySet()) {
            System.out.println(ip + " : " + failedAttempts.get(ip));
        }

        System.out.println();

        for (ThreatAlert alert : alerts) {

            System.out.println("[ALERT] " + alert.getThreatType());
            System.out.println("Severity: " + alert.getSeverity());

            if (alert.getIpAddress() != null) {
                System.out.println("Source IP: " + alert.getIpAddress());
            }

            System.out.println("Failed Attempts: " + alert.getFailedAttempts());
            System.out.println("Start Time: " + alert.getStartTime());
            System.out.println("End Time: " + alert.getEndTime());
            System.out.println("Elapsed Time: " + alert.getElapsedSeconds() + " seconds");

            if (!alert.getDetails().isEmpty()) {
                System.out.println(alert.getDetails());
            }

            System.out.println("----------------------------------");
        }

        System.out.println("Total Threat Alerts: " + alerts.size());
    }
}