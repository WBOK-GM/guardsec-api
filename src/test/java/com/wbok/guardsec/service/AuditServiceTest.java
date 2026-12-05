package com.wbok.guardsec.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.AuditEventEntity;
import com.wbok.guardsec.repository.AuditEventRepository;
import com.wbok.guardsec.web.dto.AuditVerifyResponse;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

@SpringBootTest
@ActiveProfiles("test")
class AuditServiceTest {

    @Autowired
    private AuditService auditService;

    @Autowired
    private AuditEventRepository auditEventRepository;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void setUp() {
        auditEventRepository.deleteAll();
    }

    @Test
    void shouldReturnValidEmptyChain_whenNoAuditEventsExist() {
        AuditVerifyResponse response = auditService.verifyChain();

        assertThat(response.valid()).isTrue();
        assertThat(response.checkedCount()).isZero();
        assertThat(response.brokenAtEventId()).isNull();
    }

    @Test
    void shouldBuildValidHashChain_whenMultipleEventsRecorded() {
        UUID actorId = UUID.randomUUID();
        AuditEventEntity first = auditService.record(null, AuditAction.LOGIN_FAILED, "unknown@example.com", "FAILURE", "127.0.0.1");
        AuditEventEntity second = auditService.record(actorId, AuditAction.USER_REGISTERED, actorId.toString(), "SUCCESS", "127.0.0.1");
        AuditEventEntity third = auditService.record(actorId, AuditAction.SECRET_CREATED, "db-password", "SUCCESS", "127.0.0.1");

        AuditVerifyResponse response = auditService.verifyChain();

        assertThat(first.getPrevHash()).isEqualTo(AuditService.GENESIS_HASH);
        assertThat(second.getPrevHash()).isEqualTo(first.getEventHash());
        assertThat(third.getPrevHash()).isEqualTo(second.getEventHash());
        assertThat(response.valid()).isTrue();
        assertThat(response.checkedCount()).isEqualTo(3);
        assertThat(response.brokenAtEventId()).isNull();
    }

    @Test
    void shouldDetectTamperingAndReportBrokenEventId_whenEventIsModifiedInDatabase() {
        UUID actorId = UUID.randomUUID();
        auditService.record(actorId, AuditAction.USER_REGISTERED, actorId.toString(), "SUCCESS", "10.0.0.1");
        AuditEventEntity tamperedTarget = auditService.record(actorId, AuditAction.SECRET_REVEALED, "api-key", "SUCCESS", "10.0.0.1");
        auditService.record(actorId, AuditAction.SECRET_DELETED, "api-key", "SUCCESS", "10.0.0.1");

        jdbcTemplate.update("UPDATE audit_events SET outcome = 'TAMPERED' WHERE id = ?", tamperedTarget.getId());

        AuditVerifyResponse response = auditService.verifyChain();

        assertThat(response.valid()).isFalse();
        assertThat(response.checkedCount()).isEqualTo(1);
        assertThat(response.brokenAtEventId()).isEqualTo(tamperedTarget.getId());
    }
}
