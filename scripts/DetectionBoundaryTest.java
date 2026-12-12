import com.voidsecurity.backend.detection.*;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;

/** Pure Java regression checks: no network, Spring or database required. */
public class DetectionBoundaryTest {
    private static final LocalDateTime T = LocalDateTime.of(2026, 1, 1, 12, 0);
    private static int passed = 0;

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError(name);
        passed++;
        System.out.println("PASS: " + name);
    }

    private static LogEvent event(LocalDateTime t, String type, String user, String ip) {
        return new LogEvent(t.toLocalDate().toString(), t.toLocalTime().toString(), type, user, ip);
    }

    private static ArrayList<LocalDateTime> times(LocalDateTime last) {
        return new ArrayList<>(java.util.List.of(T, T.plusSeconds(1), T.plusSeconds(2), T.plusSeconds(3), last));
    }

    private static int brute(LocalDateTime last) {
        HashMap<String, ArrayList<LocalDateTime>> failures = new HashMap<>();
        failures.put("192.0.2.1", times(last));
        return new ThreatDetector().detectBruteForce(failures).size();
    }

    private static ArrayList<LogEvent> events(LocalDateTime last, boolean distributed) {
        ArrayList<LogEvent> events = new ArrayList<>();
        int i = 0;
        for (LocalDateTime t : times(last)) {
            i++;
            events.add(event(t, "LOGIN_FAILED", distributed ? "user" : "user" + i,
                    distributed ? "192.0.2." + i : "192.0.2.1"));
        }
        return events;
    }

    private static int compromise(LocalDateTime last, LocalDateTime success) {
        HashMap<String, ArrayList<LocalDateTime>> failures = new HashMap<>();
        failures.put("192.0.2.1|user", times(last));
        ArrayList<LogEvent> events = new ArrayList<>();
        events.add(event(success, "LOGIN_SUCCESS", "user", "192.0.2.1"));
        return new CorrelationEngine().detectAccountCompromise(events, failures).size();
    }

    public static void main(String[] args) {
        CorrelationEngine engine = new CorrelationEngine();
        LocalDateTime exact = T.plusSeconds(60);
        LocalDateTime over = exact.plusNanos(1000);
        check(brute(exact) == 1, "Brute force at 60 seconds");
        check(brute(over) == 0, "Brute force at 60 seconds + 1 microsecond");
        check(engine.detectPasswordSpraying(events(exact, false)).size() == 1, "Spraying at 60 seconds");
        check(engine.detectPasswordSpraying(events(over, false)).isEmpty(), "Spraying beyond 60 seconds");
        check(engine.detectDistributedBruteForce(events(exact, true)).size() == 1, "Distributed at 60 seconds");
        check(engine.detectDistributedBruteForce(events(over, true)).isEmpty(), "Distributed beyond 60 seconds");
        check(compromise(exact, exact.plusSeconds(120)) == 1, "Compromise at 120 seconds");
        check(compromise(exact, exact.plusSeconds(120).plusNanos(1000)) == 0, "Compromise beyond 120 seconds");
        check(compromise(over, over.plusSeconds(1)) == 0, "Compromise failure window beyond 60 seconds");
        check(compromise(exact, exact) == 0, "Success must occur after last failure");
        HashMap<String, ArrayList<LocalDateTime>> failures = new HashMap<>();
        ArrayList<LocalDateTime> both = new ArrayList<>();
        for (int i = 0; i < 5; i++) both.add(T.plusSeconds(i));
        for (int i = 0; i < 5; i++) both.add(T.plusSeconds(70 + i));
        failures.put("192.0.2.1", both);
        var incidents = new ThreatDetector().detectBruteForce(failures);
        check(incidents.size() == 2 && incidents.stream().allMatch(a -> a.getFailedAttempts() == 5),
                "Two independent incidents");
        both.clear();
        for (int i = 0; i < 8; i++) both.add(T.plusSeconds(i));
        incidents = new ThreatDetector().detectBruteForce(failures);
        check(incidents.size() == 1 && incidents.get(0).getFailedAttempts() == 8, "Overlapping windows merge");
        both.removeIf(t -> t.isAfter(T.plusSeconds(3)));
        check(new ThreatDetector().detectBruteForce(failures).isEmpty(), "Below threshold");
        System.out.println("PASS: " + passed + " core regression checks");
    }
}
