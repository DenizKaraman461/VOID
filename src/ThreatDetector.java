import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;

public class ThreatDetector {

    private final int BRUTE_FORCE_THRESHOLD =5;
    private final int TIME_WINDOW_SECONDS =60;

    public ArrayList<ThreatAlert> detectBruteForce(
            HashMap<String, ArrayList<LocalDateTime>> failedTimestamps) {

        ArrayList<ThreatAlert> alerts = new ArrayList<>();

        for (String ip : failedTimestamps.keySet()) {

            ArrayList<LocalDateTime> timestamps = failedTimestamps.get(ip);

            timestamps.sort(null);

            int attackStart = -1;
            int attackEnd = -1;

            for (int i = 0; i <= timestamps.size() - BRUTE_FORCE_THRESHOLD; i++) {

                int end = i + BRUTE_FORCE_THRESHOLD - 1;

                long seconds = Duration.between(
                        timestamps.get(i),
                        timestamps.get(end)
                ).getSeconds();

                if (seconds <= TIME_WINDOW_SECONDS) {

                    if (attackStart == -1) {

                        attackStart = i;
                        attackEnd = end;

                    } else if (i <= attackEnd) {

                        attackEnd = end;

                    } else {

                        alerts.add(new ThreatAlert(
                                "BRUTE_FORCE",
                                ip,
                                attackEnd - attackStart + 1,
                                timestamps.get(attackStart),
                                timestamps.get(attackEnd)
                        ));

                        attackStart = i;
                        attackEnd = end;
                    }
                }
            }

            if (attackStart != -1) {

                alerts.add(new ThreatAlert(
                        "BRUTE_FORCE",
                        ip,
                        attackEnd - attackStart + 1,
                        timestamps.get(attackStart),
                        timestamps.get(attackEnd)
                ));
            }
        }

        return alerts;
    }
}
