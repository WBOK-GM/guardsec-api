package com.wbok.guardsec.service;

import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.AuditEventEntity;
import com.wbok.guardsec.repository.AuditEventRepository;
import com.wbok.guardsec.web.dto.AuditEventResponse;
import com.wbok.guardsec.web.dto.AuditVerifyResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Append-only audit service maintaining a tamper-evident SHA-256 hash chain.
 */
@Service
public class AuditService {

    public static final String GENESIS_HASH = "0".repeat(64);
    private static final HexFormat HEX_FORMAT = HexFormat.of();

    private final AuditEventRepository auditEventRepository;

    public AuditService(AuditEventRepository auditEventRepository) {
        this.auditEventRepository = auditEventRepository;
    }

    /**
     * Records an audit event in an independent transaction so security failures never roll back audit logs.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public synchronized AuditEventEntity record(
            UUID actorId,
            AuditAction action,
            String resourceId,
            String outcome,
            String ipAddress
    ) {
        String prevHash = auditEventRepository.findTopByOrderByIdDesc()
                .map(AuditEventEntity::getEventHash)
                .orElse(GENESIS_HASH);

        Instant createdAt = Instant.now().truncatedTo(ChronoUnit.MILLIS);
        String payload = canonicalPayload(
                prevHash,
                createdAt.toEpochMilli(),
                actorId,
                action,
                resourceId,
                outcome,
                ipAddress
        );
        String eventHash = sha256Hex(payload);

        AuditEventEntity entity = new AuditEventEntity(
                prevHash,
                eventHash,
                actorId,
                action,
                resourceId,
                outcome,
                ipAddress,
                createdAt
        );
        return auditEventRepository.save(entity);
    }

    /**
     * Recomputes every SHA-256 link from genesis and reports the first tampered event if any.
     */
    @Transactional(readOnly = true)
    public AuditVerifyResponse verifyChain() {
        List<AuditEventEntity> events = auditEventRepository.findAllByOrderByIdAsc();
        String expectedPrev = GENESIS_HASH;
        long checked = 0;

        for (AuditEventEntity event : events) {
            String recalculated = sha256Hex(canonicalPayload(
                    expectedPrev,
                    event.getCreatedAt().toEpochMilli(),
                    event.getActorId(),
                    event.getAction(),
                    event.getResourceId(),
                    event.getOutcome(),
                    event.getIpAddress()
            ));
            if (!event.getPrevHash().equals(expectedPrev) || !event.getEventHash().equals(recalculated)) {
                return new AuditVerifyResponse(false, checked, event.getId(), Instant.now());
            }
            expectedPrev = event.getEventHash();
            checked++;
        }

        return new AuditVerifyResponse(true, checked, null, Instant.now());
    }

    /**
     * Returns paginated audit events ordered from newest to oldest.
     */
    @Transactional(readOnly = true)
    public Page<AuditEventResponse> listEvents(Pageable pageable) {
        return auditEventRepository.findAllByOrderByIdDesc(pageable)
                .map(event -> new AuditEventResponse(
                        event.getId(),
                        event.getActorId(),
                        event.getAction(),
                        event.getResourceId(),
                        event.getOutcome(),
                        event.getIpAddress(),
                        event.getPrevHash(),
                        event.getEventHash(),
                        event.getCreatedAt()
                ));
    }

    private String canonicalPayload(
            String prevHash,
            long createdAtEpochMillis,
            UUID actorId,
            AuditAction action,
            String resourceId,
            String outcome,
            String ipAddress
    ) {
        return String.join("|",
                prevHash,
                String.valueOf(createdAtEpochMillis),
                actorId != null ? actorId.toString() : "SYSTEM",
                action.name(),
                resourceId != null ? resourceId : "-",
                outcome,
                ipAddress != null ? ipAddress : "-"
        );
    }

    private String sha256Hex(String input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HEX_FORMAT.formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable", ex);
        }
    }
}
