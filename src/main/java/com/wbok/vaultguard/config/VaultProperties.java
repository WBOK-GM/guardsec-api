package com.wbok.vaultguard.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Validated application configuration properties under the {@code vaultguard} prefix.
 */
@Validated
@ConfigurationProperties(prefix = "vaultguard")
public record VaultProperties(
        @Valid @NotNull JwtProperties jwt,
        @Valid @NotNull CryptoProperties crypto,
        @Valid @NotNull SecurityProperties security,
        @Valid @NotNull RateLimitProperties rateLimit
) {

    public record JwtProperties(
            @NotBlank String secretB64,
            @Min(60) long accessTokenTtlSeconds,
            @Min(300) long refreshTokenTtlSeconds
    ) {
    }

    public record CryptoProperties(
            @NotBlank String masterKeyB64
    ) {
    }

    public record SecurityProperties(
            @Min(1) int maxFailedAttempts,
            @Min(1) int lockoutMinutes,
            @NotEmpty List<String> allowedOrigins
    ) {
    }

    public record RateLimitProperties(
            @Min(1) long authCapacity,
            @Min(1) long authRefillMinutes
    ) {
    }
}
