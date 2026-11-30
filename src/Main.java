import java.io.BufferedReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.time.LocalDateTime;
import java.time.Duration;

public class Main {
    public static void main(String[] args) {
        Path path = Path.of("logs/auth.log");
        ArrayList<LogEvent> events =new ArrayList<>();
        int successfulLogins =0;
        int failedLogins =0;

        HashMap<String, Integer> failedAttempts =new HashMap<>();
        HashMap<String,ArrayList<LocalDateTime>> failedTimestamps =new HashMap<>();

        System.out.println("==================================");
        System.out.println("VOID v0.2 - Threat Detection Engine");
        System.out.println("==================================");

        try(BufferedReader reader = Files.newBufferedReader(path)) {
            String line;

            while ((line =reader.readLine()) !=null) {

                String[] parts =line.split(" ");
                String date =parts[0];
                String time =parts[1];
                String eventType =parts[2];
                String userName =parts[3].substring(5);
                String ipaddress =parts[4].substring(3);
                LogEvent event =new LogEvent(date, time, eventType, userName, ipaddress);
                events.add(event);
            }
            for (LogEvent event : events) {

                if(event.getType().equals("LOGIN_SUCCESS")) {
                    successfulLogins++;
                }else if(event.getType().equals("LOGIN_FAILED")){
                    failedLogins++;

                    String ip =event.getIpAddress();

                    failedAttempts.put( ip, failedAttempts.getOrDefault( ip, 0) +1);

                    if(!failedTimestamps.containsKey(ip)) {
                        failedTimestamps.put( ip, new ArrayList<>());
                    }

                    failedTimestamps.get(ip).add(event.getTimestamp());
                }
            }

        }catch (IOException e) {
            System.out.printf("Error reading log file.");
            return;
        }
        System.out.println("Total events: " +events.size());
        System.out.println("Succesful Logins: " +successfulLogins);
        System.out.println("Failed Logins: " +failedLogins);
        System.out.println();
        System.out.println("Failed Login Attempts By IP: ");

        ThreatDetector detector =new ThreatDetector();
        ArrayList<ThreatAlert> alerts =detector.detectBruteForce(failedTimestamps);

        for (String ip : failedAttempts.keySet()) {
            System.out.println(ip + " : " + failedAttempts.get(ip));
        }

        for (ThreatAlert alert : alerts) {
            System.out.println("[ALERT] " + alert.getThreatType());
            System.out.println("Source IP: " + alert.getIpAddress());
            System.out.println("Failed Attempts: " + alert.getFailedAttempts());
            System.out.println("Start Time: " + alert.getStartTime());
            System.out.println("End Time: " + alert.getEndTime());
            System.out.println("Elapsed Time: " + alert.getElapsedSeconds() + " seconds");
            System.out.println("----------------------------------");
        }
        System.out.println("Total threat Alerts: "+alerts.size());



    }
}