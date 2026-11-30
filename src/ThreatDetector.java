import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;

public class ThreatDetector {

    private final int BRUTE_FORCE_THRESHOLD =5;
    private final int TIME_WINDOW_SECONDS =60;

    public ArrayList<ThreatAlert> detectBruteForce( HashMap<String, ArrayList<LocalDateTime>> failedTimestamps) {

        ArrayList<ThreatAlert> alerts =new ArrayList<>();

        for (String ip :failedTimestamps.keySet()) {

            ArrayList<LocalDateTime> timestamps =failedTimestamps.get(ip);
            timestamps.sort(null);

            for (int i =0; i <=timestamps.size() -BRUTE_FORCE_THRESHOLD; i++) {

                LocalDateTime first =timestamps.get(i);
                LocalDateTime last =timestamps.get(i +BRUTE_FORCE_THRESHOLD -1);

                long seconds = Duration.between( first, last).getSeconds();

                if( seconds <=TIME_WINDOW_SECONDS) {
                    ThreatAlert threatAlert =new ThreatAlert("BRUTE_FORCE", ip ,BRUTE_FORCE_THRESHOLD, first, last);
                    alerts.add(threatAlert);
                }
            }
        }

        return alerts;
    }
}
