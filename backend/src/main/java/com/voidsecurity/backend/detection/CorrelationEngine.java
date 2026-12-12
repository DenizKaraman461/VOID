package com.voidsecurity.backend.detection;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Comparator;

public class CorrelationEngine {

    // A - ACCOUNT COMPROMISE
    public ArrayList<ThreatAlert> detectAccountCompromise(
            ArrayList<LogEvent> events,
            HashMap<String, ArrayList<LocalDateTime>> failedAccountTimestamps) {
        ArrayList<ThreatAlert> result = new ArrayList<>();
        for (LogEvent event : events) {
            if (!event.getType().equals("LOGIN_SUCCESS")) continue;
            String accountKey = event.getIpAddress() + "|" + event.getUserName();
            if (!failedAccountTimestamps.containsKey(accountKey)) continue;
            ArrayList<LocalDateTime> timestamps = failedAccountTimestamps.get(accountKey);
            timestamps.sort(null);
            for (int i = 0; i <= timestamps.size() - 5; i++) {
                LocalDateTime first = timestamps.get(i);
                LocalDateTime last = timestamps.get(i + 4);
                LocalDateTime successTime = event.getTimestamp();
                // Preserve the original rule and first matching window.
                // Full timestamp comparisons avoid rounding the 60/120-second limits.
                if (!last.isAfter(first.plusSeconds(60))
                        && successTime.isAfter(last)
                        && !successTime.isAfter(last.plusSeconds(120))) {
                    long correlationDuration = Duration.between(last, successTime).getSeconds();
                    ThreatAlert alert = new ThreatAlert("POSSIBLE_ACCOUNT_COMPROMISE",
                            event.getIpAddress(), 5, first, successTime, Severity.HIGH,
                            "Username: " + event.getUserName() + "\nTime After Brute Force: "
                                    + correlationDuration + " seconds");
                    alert.setTargetUser(event.getUserName());
                    result.add(alert);
                    break;
                }
            }
        }
        return result;
    }

    // B - PASSWORD SPRAYING
    public ArrayList<ThreatAlert> detectPasswordSpraying(ArrayList<LogEvent> events) {
        ArrayList<ThreatAlert> result = new ArrayList<>();
        HashMap<String, ArrayList<LogEvent>> failedEventsByIp = new HashMap<>();
        for (LogEvent event : events) {
            if (event.getType().equals("LOGIN_FAILED")) {
                String ip = event.getIpAddress();
                failedEventsByIp.computeIfAbsent(ip, key -> new ArrayList<>()).add(event);
            }
        }
        for (String ip : failedEventsByIp.keySet()) {
            ArrayList<LogEvent> ipEvents = failedEventsByIp.get(ip);
            ipEvents.sort(Comparator.comparing(LogEvent::getTimestamp));
            ArrayList<int[]> intervals = new ArrayList<>();
            for (int i = 0; i < ipEvents.size(); i++) {
                HashSet<String> users = new HashSet<>();
                LocalDateTime first = ipEvents.get(i).getTimestamp();
                int end = i;
                for (int j = i; j < ipEvents.size(); j++) {
                    LogEvent current = ipEvents.get(j);
                    if (current.getTimestamp().isAfter(first.plusSeconds(60))) break;
                    users.add(current.getUserName());
                    end = j;
                }
                if (users.size() >= 5) {
                    if (!intervals.isEmpty() && i <= intervals.get(intervals.size() - 1)[1]) {
                        int[] last = intervals.get(intervals.size() - 1);
                        last[1] = Math.max(last[1], end);
                    } else {
                        intervals.add(new int[]{i, end});
                    }
                }
            }
            for (int[] interval : intervals) {
                int start = interval[0];
                int end = interval[1];
                HashSet<String> users = new HashSet<>();
                for (int i = start; i <= end; i++) users.add(ipEvents.get(i).getUserName());
                result.add(new ThreatAlert("POSSIBLE_PASSWORD_SPRAYING", ip,
                        end - start + 1, ipEvents.get(start).getTimestamp(),
                        ipEvents.get(end).getTimestamp(), Severity.HIGH,
                        "Targeted Accounts: " + users.size() + "\nAccounts: " + users));
            }
        }
        return result;
    }

    // C - DISTRIBUTED BRUTE FORCE
    public ArrayList<ThreatAlert> detectDistributedBruteForce(ArrayList<LogEvent> events) {
        ArrayList<ThreatAlert> result = new ArrayList<>();
        HashMap<String, ArrayList<LogEvent>> failedEventsByUser = new HashMap<>();
        for (LogEvent event : events) {
            if (event.getType().equals("LOGIN_FAILED")) {
                failedEventsByUser.computeIfAbsent(event.getUserName(), key -> new ArrayList<>()).add(event);
            }
        }
        for (String username : failedEventsByUser.keySet()) {
            ArrayList<LogEvent> userEvents = failedEventsByUser.get(username);
            userEvents.sort(Comparator.comparing(LogEvent::getTimestamp));
            ArrayList<int[]> intervals = new ArrayList<>();
            for (int i = 0; i < userEvents.size(); i++) {
                HashSet<String> ips = new HashSet<>();
                LocalDateTime first = userEvents.get(i).getTimestamp();
                int end = i;
                for (int j = i; j < userEvents.size(); j++) {
                    LogEvent current = userEvents.get(j);
                    if (current.getTimestamp().isAfter(first.plusSeconds(60))) break;
                    ips.add(current.getIpAddress());
                    end = j;
                }
                if (ips.size() >= 5) {
                    if (!intervals.isEmpty() && i <= intervals.get(intervals.size() - 1)[1]) {
                        int[] last = intervals.get(intervals.size() - 1);
                        last[1] = Math.max(last[1], end);
                    } else {
                        intervals.add(new int[]{i, end});
                    }
                }
            }
            for (int[] interval : intervals) {
                int start = interval[0];
                int end = interval[1];
                HashSet<String> ips = new HashSet<>();
                for (int i = start; i <= end; i++) ips.add(userEvents.get(i).getIpAddress());
                ThreatAlert alert = new ThreatAlert("POSSIBLE_DISTRIBUTED_BRUTE_FORCE", null,
                        end - start + 1, userEvents.get(start).getTimestamp(),
                        userEvents.get(end).getTimestamp(), Severity.HIGH,
                        "Target Account: " + username + "\nUnique Source IPs: " + ips.size()
                                + "\nSource IPs: " + ips);
                alert.setTargetUser(username);
                result.add(alert);
            }
        }
        return result;
    }
}
