package com.wbok.guardsec.web.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * Non-sensitive secret metadata returned on creation, update, and listing.
 */
public record SecretMetadataResponse(
        UUID id,
        UUID ownerId,
        String name,
        String description,
        int keyVersion,
        Instant createdAt,
        Instant updatedAt
) {
}
