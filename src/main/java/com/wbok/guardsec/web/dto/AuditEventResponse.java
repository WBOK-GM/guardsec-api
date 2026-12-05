package com.wbok.guardsec.web.dto;

import com.wbok.guardsec.domain.AuditAction;
import java.time.Instant;
import java.util.UUID;

/**
 * Immutable audit log event representation including hash-chain links.
 */
public record AuditEventResponse(
        Long id,
        UUID actorId,
        AuditAction action,
        String resourceId,
        String outcome,
        String ipAddress,
        String prevHash,
        String eventHash,
        Instant createdAt
) {
}
