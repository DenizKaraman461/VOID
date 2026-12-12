package com.voidsecurity.backend.repository;

import com.voidsecurity.backend.entity.SecurityAlert;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

public interface SecurityAlertRepository extends JpaRepository<SecurityAlert, Long> {

    Optional<SecurityAlert>
    findFirstByThreatTypeAndIpAddressAndTargetUserAndStartTimeLessThanEqualAndEndTimeGreaterThanEqualOrderByEndTimeDesc(
            String threatType, String ipAddress, String targetUser,
            LocalDateTime endTime, LocalDateTime startTime);

    Optional<SecurityAlert> findFirstByThreatTypeAndIpAddressAndTargetUserAndEndTime(
            String threatType, String ipAddress, String targetUser, LocalDateTime endTime);

    @Query("""
            select a from SecurityAlert a
            where (:threatType is null or a.threatType = :threatType)
              and (:severity is null or a.severity = :severity)
              and (:ipAddress is null or a.ipAddress = :ipAddress)
              and (:targetUser is null or a.targetUser = :targetUser)
            """)
    List<SecurityAlert> findFilteredAlerts(
            @Param("threatType") String threatType,
            @Param("severity") String severity,
            @Param("ipAddress") String ipAddress,
            @Param("targetUser") String targetUser,
            Pageable pageable);

    long countBySeverity(String severity);
    long countByThreatType(String threatType);
}
