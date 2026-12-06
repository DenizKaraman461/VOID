import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.io.IOException;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Random;
import java.util.Scanner;

public class LogSimulator {

    public static void writeLog(Path path, String type,
                                String user, String ip) throws IOException {

        DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

        String timestamp = LocalDateTime.now().format(formatter);

        String log = timestamp + " " + type
                + " user=" + user + " ip=" + ip;

        Files.writeString(
                path,
                log + System.lineSeparator(),
                StandardOpenOption.CREATE,
                StandardOpenOption.APPEND
        );

        System.out.println(log);
    }

    public static void main(String[] args)
            throws IOException, InterruptedException {

        Scanner scanner = new Scanner(System.in);

        Path path = Path.of("logs/auth.log");

        System.out.println("===== VOID LOG SIMULATOR =====");
        System.out.println("1. Random Traffic");
        System.out.println("2. Brute Force");
        System.out.println("3. Password Spraying");
        System.out.println("4. Distributed Brute Force");
        System.out.println("5. Account Compromise");
        System.out.println("0. Exit");
        System.out.print("Select scenario: ");

        int choice = scanner.nextInt();

        if (choice == 2) {

            for (int i = 0; i < 6; i++) {
                writeLog(path, "LOGIN_FAILED", "admin", "192.168.1.20");
                Thread.sleep(1000);
            }

            return;
        }

        if (choice == 3) {

            for (int i = 1; i <= 6; i++) {
                writeLog(path, "LOGIN_FAILED", "user" + i, "192.168.1.30");
                Thread.sleep(1000);
            }

            return;
        }

        if (choice == 4) {

            for (int i = 1; i <= 6; i++) {
                writeLog(path, "LOGIN_FAILED", "root", "192.168.1." + i);
                Thread.sleep(1000);
            }

            return;
        }

        if (choice == 5) {

            for (int i = 0; i < 5; i++) {
                writeLog(path, "LOGIN_FAILED", "admin", "192.168.1.40");
                Thread.sleep(1000);
            }

            writeLog(path, "LOGIN_SUCCESS", "admin", "192.168.1.40");

            return;
        }

        if (choice != 1) {
            return;
        }

        Random random = new Random();

        String[] users = {"admin", "root", "guest", "user1", "user2"};

        String[] ips = {
                "192.168.1.10",
                "192.168.1.20",
                "192.168.1.30",
                "192.168.1.40",
                "192.168.1.50"
        };

        DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

        while (true) {

            String timestamp = LocalDateTime.now().format(formatter);

            String user = users[random.nextInt(users.length)];
            String ip = ips[random.nextInt(ips.length)];

            String type;

            if (random.nextInt(100) < 70) {
                type = "LOGIN_SUCCESS";
            } else {
                type = "LOGIN_FAILED";
            }

            String log = timestamp + " " + type
                    + " user=" + user + " ip=" + ip;

            Files.writeString(
                    path,
                    log + System.lineSeparator(),
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );

            System.out.println(log);

            Thread.sleep(1000);
        }
    }
}