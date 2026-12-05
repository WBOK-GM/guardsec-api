package com.wbok.guardsec.security;

import com.wbok.guardsec.domain.Role;
import java.util.List;
import java.util.UUID;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * Authenticated principal stored in the Spring SecurityContext for JWT-authenticated requests.
 */
public record AuthenticatedUser(
        UUID id,
        String email,
        Role role
) {

    public List<SimpleGrantedAuthority> authorities() {
        return List.of(new SimpleGrantedAuthority(role.name()));
    }
}
