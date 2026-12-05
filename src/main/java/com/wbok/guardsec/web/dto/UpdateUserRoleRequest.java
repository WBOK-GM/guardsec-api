package com.wbok.guardsec.web.dto;

import com.wbok.guardsec.domain.Role;
import jakarta.validation.constraints.NotNull;

/**
 * Administrative request payload for updating a user's RBAC role.
 */
public record UpdateUserRoleRequest(@NotNull Role role) {
}
