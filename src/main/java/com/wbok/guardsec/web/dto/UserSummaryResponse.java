package com.wbok.guardsec.web.dto;

import com.wbok.guardsec.domain.Role;
import java.time.Instant;
import java.util.UUID;

/**
 * Non-sensitive summary of a registered user.
 */
public record UserSummaryResponse(
        UUID id,
        String email,
        Role role,
        Instant createdAt
) {
}
