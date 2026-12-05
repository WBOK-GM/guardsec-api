package com.wbok.guardsec.web.dto;

/**
 * Response containing issued access and refresh tokens.
 */
public record AuthTokenResponse(
        String accessToken,
        String refreshToken,
        String tokenType,
        long expiresInSeconds
) {
}
