package com.wbok.guardsec.web.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Request payload for storing a new encrypted secret.
 */
public record CreateSecretRequest(
        @NotBlank @Size(min = 2, max = 100) @Pattern(regexp = "^[a-zA-Z0-9._-]+$") String name,
        @Size(max = 255) String description,
        @NotBlank @Size(max = 4096) String value
) {
}
