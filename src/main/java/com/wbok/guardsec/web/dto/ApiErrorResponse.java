package com.wbok.guardsec.web.dto;

import java.time.Instant;
import java.util.Map;

/**
 * Normalized, sanitized API error response without stack traces or internal details.
 */
public record ApiErrorResponse(
        Instant timestamp,
        int status,
        String error,
        String message,
        String path,
        Map<String, String> fieldErrors
) {
}
