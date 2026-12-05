package com.wbok.guardsec.web.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

/**
 * Request payload for updating an existing secret's description and encrypted value.
 */
public record UpdateSegRequest(
        @Size(max = 255) String description,
        @NotBlank @Size(max = 4096) String value
) {
}
