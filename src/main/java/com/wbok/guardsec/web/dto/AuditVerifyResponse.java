package com.wbok.guardsec.web.dto;

import java.time.Instant;

/**
 * Result of verifying the SHA-256 audit hash-chain integrity.
 */
public record AuditVerifyResponse(
        boolean valid,
        long checkedCount,
        Long brokenAtEventId,
        Instant verifiedAt
) {
}
