import java.io.BufferedReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;

public class Main {
    public static void main(String[] args) {
        Path path = Path.of("logs/auth.log");
        ArrayList<LogEvent> events =new ArrayList<>();
        int successfulLogins =0;
        int failedLogins =0;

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
                System.out.println(event.getDate());
                System.out.println(event.getTime());
                System.out.println(event.getType());
                System.out.println(event.getUserName());
                System.out.println(event.getIpAddress());
                if(event.getType().equals("LOGIN_SUCCESS")) {
                    successfulLogins++;
                }else if(event.getType().equals("LOGIN_FAILED")){
                    failedLogins++;
                }
            }

        }catch (IOException e) {
            System.out.printf("Error reading log file.");
            return;
        }
        System.out.println("Total events: " +events.size());
        System.out.println("Succesful Logins: " +successfulLogins);
        System.out.println("Failed Logins: " +failedLogins);
    }
}