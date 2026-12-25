package com.voidsecurity.backend.repository;

import com.voidsecurity.backend.entity.SecurityEvent;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, Long> {

    List<SecurityEvent> findByTimestampBetweenOrderByTimestampAscIdAsc(
            LocalDateTime from, LocalDateTime to);

    @Query("""
            select e from SecurityEvent e
            where (:type is null or e.type = :type)
              and (:ipAddress is null or e.ipAddress = :ipAddress)
              and (:userName is null or e.userName = :userName)
            """)
    List<SecurityEvent> findFilteredEvents(
            @Param("type") String type,
            @Param("ipAddress") String ipAddress,
            @Param("userName") String userName,
            Pageable pageable);

    @Query("""
            select e from SecurityEvent e
            where e.type = 'LOGIN_SUCCESS'
              and e.userName = :userName
              and e.timestamp >= :baselineStart
              and e.timestamp < :referenceTime
            order by e.timestamp desc, e.id desc
            """)
    List<SecurityEvent> findPriorSuccessfulLogins(
            @Param("userName") String userName,
            @Param("baselineStart") LocalDateTime baselineStart,
            @Param("referenceTime") LocalDateTime referenceTime,
            Pageable pageable);

    long countByType(String type);
}
