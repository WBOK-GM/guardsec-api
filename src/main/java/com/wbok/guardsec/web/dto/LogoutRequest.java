package com.wbok.guardsec.web.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request payload for revoking a refresh token on logout.
 */
public record LogoutRequest(@NotBlank String refreshToken) {
}
