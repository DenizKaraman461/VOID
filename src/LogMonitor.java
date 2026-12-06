import java.nio.file.Files;
import java.nio.file.Path;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.util.ArrayList;
import java.util.HashMap;
import java.time.LocalDateTime;
import java.nio.file.NoSuchFileException;

public class LogMonitor {

    public static void main(String[] args)
            throws IOException, InterruptedException {

        Path path = Path.of("logs/auth.log");
        long previousSize = Files.size(path);

        System.out.println("VOID Live Monitor Started");

        LogParser parser = new LogParser();

        ArrayList<LogEvent> events = new ArrayList<>();

        HashMap< String, ArrayList<LocalDateTime>> failedTimestamps = new HashMap<>();
        HashMap< String, ArrayList<LocalDateTime>> failedAccountTimestamps = new HashMap<>();
        HashMap< String, LocalDateTime> lastAlertEnd =new HashMap<>();

        ThreatDetector detector = new ThreatDetector();
        CorrelationEngine engine = new CorrelationEngine();

        boolean fileMissing = false;

        while (true) {

            long newsize;

            try {
                newsize = Files.size(path);

                if (fileMissing) {
                    System.out.println("[INFO] Log file restored");
                    fileMissing = false;
                }

            } catch (NoSuchFileException e) {

                if (!fileMissing) {
                    System.out.println("[WARNING] Log file missing");
                    fileMissing = true;
                }

                previousSize = 0;

                Thread.sleep(1000);
                continue;
            }

            if (newsize < previousSize) {
                System.out.println("[WARNING] Log file truncated");
                previousSize = 0;
            }

            if (newsize > previousSize) {

                try (RandomAccessFile file = new RandomAccessFile(path.toFile(), "r")) {

                    file.seek(previousSize);
                    String line;

                    while (true) {

                        long lineStart = file.getFilePointer();

                        line = file.readLine();

                        if (line == null) {
                            break;
                        }

                        long lineEnd = file.getFilePointer();

                        file.seek(lineEnd - 1);

                        if (file.read() != '\n') {
                            file.seek(lineStart);
                            break;
                        }

                        if (line.isBlank()) {
                            continue;
                        }

                        LogEvent event;

                        try {
                            event = parser.parse(line);
                        } catch (IllegalArgumentException e) {
                            System.out.println("[WARNING] " + e.getMessage());
                            continue;
                        }
                        events.add(event);

                        LocalDateTime cutoff = event.getTimestamp().minusSeconds(180);
                        events.removeIf(e -> e.getTimestamp().isBefore(cutoff));
                        failedTimestamps.clear();
                        failedAccountTimestamps.clear();

                        lastAlertEnd.entrySet().removeIf(
                                entry -> entry.getValue().isBefore(cutoff)
                        );

                        System.out.println("Events in buffer: " + events.size());

                        for (LogEvent e : events) {

                            if (e.getType().equals("LOGIN_FAILED")) {

                                String ip = e.getIpAddress();

                                if (!failedTimestamps.containsKey(ip)) {
                                    failedTimestamps.put(ip, new ArrayList<>());
                                }

                                failedTimestamps.get(ip).add(e.getTimestamp());

                                String accountKey = ip + "|" + e.getUserName();

                                if (!failedAccountTimestamps.containsKey(accountKey)) {
                                    failedAccountTimestamps.put(accountKey, new ArrayList<>());
                                }

                                failedAccountTimestamps.get(accountKey).add(e.getTimestamp());
                            }
                        }

                        ArrayList<ThreatAlert> alerts =
                                detector.detectBruteForce(failedTimestamps);

                        alerts.addAll(engine.detectAccountCompromise(
                                events, failedAccountTimestamps));

                        alerts.addAll(engine.detectPasswordSpraying(events));
                        alerts.addAll(engine.detectDistributedBruteForce(events));

                        for (ThreatAlert alert : alerts) {

                            String type = alert.getThreatType().strip();

                            if (type.equals("BRUTE_FORCE") ||
                                    type.equals("POSSIBLE_PASSWORD_SPRAYING") ||
                                    type.equals("POSSIBLE_DISTRIBUTED_BRUTE_FORCE")) {

                                String key;

                                if (type.equals("POSSIBLE_DISTRIBUTED_BRUTE_FORCE")) {
                                    key = type + "|" + alert.getTargetUser();
                                } else {
                                    key = type + "|" + alert.getIpAddress();
                                }

                                LocalDateTime previousEnd = lastAlertEnd.get(key);

                                if (previousEnd != null &&
                                        !alert.getStartTime().isAfter(previousEnd)) {

                                    if (alert.getEndTime().isAfter(previousEnd)) {
                                        lastAlertEnd.put(key, alert.getEndTime());
                                    }

                                    continue;
                                }

                                lastAlertEnd.put(key, alert.getEndTime());

                            } else if (type.equals("POSSIBLE_ACCOUNT_COMPROMISE")) {

                                String key = type + "|"
                                        + alert.getIpAddress() + "|"
                                        + alert.getTargetUser() + "|"
                                        + alert.getEndTime();

                                if (lastAlertEnd.containsKey(key)) {
                                    continue;
                                }

                                lastAlertEnd.put(key, alert.getEndTime());
                            }

                            System.out.println("[ALERT] " + type);
                            System.out.println("Severity: " + alert.getSeverity());
                        }
                    }

                    previousSize = file.getFilePointer();
                }
            }

            Thread.sleep(1000);
        }
    }
}