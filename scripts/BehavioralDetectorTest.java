import com.voidsecurity.backend.detection.BehavioralDetector;
import com.voidsecurity.backend.detection.LogEvent;
import com.voidsecurity.backend.detection.Severity;
import com.voidsecurity.backend.detection.ThreatAlert;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

public class BehavioralDetectorTest {
    private static final LocalDateTime T = LocalDateTime.of(2026, 12, 23, 12, 0);
    private static final String USER = "demo";
    private static final String KNOWN = "192.0.2.1";
    private static final String NOVEL = "192.0.2.2";
    private static final BehavioralDetector detector = new BehavioralDetector();
    private static int passed;

    private static LogEvent event(LocalDateTime t, String type, String user, String ip) {
        return new LogEvent(t.toLocalDate().toString(), t.toLocalTime().toString(), type, user, ip);
    }

    private static LogEvent success(LocalDateTime t, String ip) {
        return event(t, "LOGIN_SUCCESS", USER, ip);
    }

    private static LogEvent fail(LocalDateTime t, String ip) {
        return event(t, "LOGIN_FAILED", USER, ip);
    }

    private static List<LogEvent> baseline() {
        return List.of(success(T.minusDays(3), KNOWN), success(T.minusDays(2), KNOWN),
                success(T.minusDays(1), KNOWN));
    }

    private static void check(boolean ok, String name) {
        if (!ok) throw new AssertionError(name);
        System.out.println("PASS: " + name);
        passed++;
    }

    public static void main(String[] args) {
        LogEvent current = success(T, NOVEL);
        check(detector.detectUnusualLogin(current, List.of(), List.of()).isEmpty(), "Cold start");
        check(detector.detectUnusualLogin(current, baseline().subList(0, 2), List.of()).isEmpty(),
                "Two prior successes below threshold");
        check(detector.detectUnusualLogin(success(T, KNOWN), baseline(), List.of()).isEmpty(), "Known source");
        check(detector.detectUnusualLogin(fail(T, NOVEL), baseline(), List.of()).isEmpty(), "Failed event not assessed");

        ThreatAlert medium = detector.detectUnusualLogin(current, baseline(), List.of()).orElseThrow();
        check(medium.getThreatType().equals(BehavioralDetector.THREAT_TYPE)
                && medium.getSeverity() == Severity.MEDIUM
                && medium.getDetails().contains("Risk score: 50/100")
                && medium.getFailedAttempts() == 0, "Novel source produces medium score 50");
        check(medium.getTargetUser().equals(USER) && medium.getIpAddress().equals(NOVEL)
                && medium.getStartTime().equals(T) && medium.getEndTime().equals(T),
                "Evidence refers to exact successful event");

        List<LogEvent> failed = List.of(fail(T.minusSeconds(180), NOVEL),
                fail(T.minusSeconds(2), NOVEL), fail(T.minusSeconds(1), NOVEL),
                fail(T.minusSeconds(180).minusNanos(1000), NOVEL),
                fail(T, NOVEL), fail(T.plusSeconds(1), NOVEL),
                fail(T.minusSeconds(1), KNOWN),
                event(T.minusSeconds(1), "LOGIN_FAILED", "other", NOVEL),
                success(T.minusSeconds(1), NOVEL));
        ThreatAlert high = detector.detectUnusualLogin(current, baseline(), failed).orElseThrow();
        check(high.getFailedAttempts() == 3 && high.getSeverity() == Severity.HIGH
                && high.getDetails().contains("Risk score: 80/100"), "Exact 180-second boundary, strict order and failure scope");
        ThreatAlert two = detector.detectUnusualLogin(current, baseline(), failed.subList(1, 3)).orElseThrow();
        check(two.getSeverity() == Severity.MEDIUM && two.getDetails().contains("Risk score: 70/100"),
                "Two failures: medium risk");
        List<LogEvent> manyFails = new ArrayList<>();
        for (int i = 1; i <= 8; i++) manyFails.add(fail(T.minusSeconds(i), NOVEL));
        ThreatAlert capped = detector.detectUnusualLogin(current, baseline(), manyFails).orElseThrow();
        check(capped.getFailedAttempts() == 8 && capped.getDetails().contains("Risk score: 100/100"),
                "Risk cap preserves actual failure count");

        List<LogEvent> contaminated = new ArrayList<>(baseline().subList(0, 2));
        contaminated.add(current);
        contaminated.add(success(T.plusSeconds(1), KNOWN));
        contaminated.add(fail(T.minusSeconds(1), KNOWN));
        contaminated.add(event(T.minusSeconds(1), "LOGIN_SUCCESS", "other", KNOWN));
        contaminated.add(event(T.minusSeconds(1), "LOGIN_SUCCESS", "DEMO", KNOWN));
        check(detector.detectUnusualLogin(current, contaminated, List.of()).isEmpty(),
                "Current, future, failed and different-account records excluded");

        List<LogEvent> age = List.of(success(T.minusDays(30), KNOWN), success(T.minusDays(1), KNOWN),
                success(T.minusSeconds(1), KNOWN));
        check(detector.detectUnusualLogin(current, age, List.of()).isPresent(), "Baseline includes exact 30-day boundary");
        List<LogEvent> expired = List.of(success(T.minusDays(30).minusNanos(1000), KNOWN),
                age.get(1), age.get(2));
        check(detector.detectUnusualLogin(current, expired, List.of()).isEmpty(), "Expired baseline event excluded");

        List<LogEvent> cappedBaseline = new ArrayList<>();
        cappedBaseline.add(success(T.minusHours(1), NOVEL));
        for (int i = 1; i <= 100; i++) cappedBaseline.add(success(T.minusSeconds(i), KNOWN));
        check(detector.detectUnusualLogin(current, cappedBaseline, List.of()).orElseThrow()
                .getDetails().contains("Baseline: 100 earlier successes"), "Newest 100 successes only");

        List<LogEvent> learned = new ArrayList<>(baseline());
        learned.add(current);
        check(detector.detectUnusualLogin(success(T.plusSeconds(1), NOVEL), learned, List.of()).isEmpty(),
                "New source becomes familiar after observed success");
        check(detector.detectUnusualLogin(current, learned, List.of()).isPresent(),
                "Current success cannot make itself familiar");

        System.out.println("ALL PASS: " + passed + " behavioral regression checks");
    }
}
