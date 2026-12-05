package com.wbok.guardsec.web.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request payload for rotating a refresh token.
 */
public record RefreshRequest(@NotBlank String refreshToken) {
}
