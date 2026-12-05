package com.wbok.guardsec.web.dto;

import java.time.Instant;
import java.util.UUID;

/**
 * Decrypted secret payload returned exclusively on explicit reveal requests.
 */
public record SecretRevealResponse(
        UUID id,
        String name,
        String value,
        int keyVersion,
        Instant revealedAt
) {
}
