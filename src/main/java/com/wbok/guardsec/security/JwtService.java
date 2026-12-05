package com.wbok.guardsec.security;

import com.wbok.guardsec.config.GuardSecProperties;
import com.wbok.guardsec.domain.Role;
import com.wbok.guardsec.domain.UserEntity;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.HexFormat;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.springframework.stereotype.Service;

/**
 * Issues and validates HS256 JWT access tokens and generates opaque refresh tokens.
 */
@Service
public class JwtService {

    private static final int MIN_SECRET_BYTES = 32;
    private static final int OPAQUE_TOKEN_BYTES = 32;
    private static final HexFormat HEX_FORMAT = HexFormat.of();

    private final SecretKey signingKey;
    private final long accessTokenTtlSeconds;
    private final SecureRandom secureRandom = new SecureRandom();

    public JwtService(GuardSecProperties properties) {
        String secretB64 = properties.jwt().secretB64();
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(secretB64);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("JWT secret is not valid Base64", ex);
        }
        if (keyBytes.length < MIN_SECRET_BYTES) {
            throw new IllegalArgumentException(
                    "JWT secret must be at least 32 bytes (256 bits), got " + keyBytes.length);
        }
        this.signingKey = Keys.hmacShaKeyFor(keyBytes);
        this.accessTokenTtlSeconds = properties.jwt().accessTokenTtlSeconds();
    }

    /**
     * Issues a signed HS256 access token containing subject, email, role, and unique jti.
     */
    public String issueAccessToken(UserEntity user) {
        Instant now = Instant.now();
        Instant expiresAt = now.plusSeconds(accessTokenTtlSeconds);

        return Jwts.builder()
                .id(UUID.randomUUID().toString())
                .subject(user.getId().toString())
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt))
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();
    }

    /**
     * Validates a JWT signature and expiration and extracts the authenticated principal.
     */
    public AuthenticatedUser parseAndValidate(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(signingKey)
                .build()
                .parseSignedClaims(token)
                .getPayload();

        UUID userId = UUID.fromString(claims.getSubject());
        String email = claims.get("email", String.class);
        Role role = Role.valueOf(claims.get("role", String.class));
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Missing email claim in JWT");
        }
        return new AuthenticatedUser(userId, email, role);
    }

    /**
     * Generates a cryptographically random URL-safe opaque refresh token.
     */
    public String generateOpaqueToken() {
        byte[] bytes = new byte[OPAQUE_TOKEN_BYTES];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Computes lowercase SHA-256 hex digest for storing or looking up refresh tokens safely.
     */
    public String sha256Hex(String rawToken) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HEX_FORMAT.formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm is unavailable", ex);
        }
    }

    public long accessTokenTtlSeconds() {
        return accessTokenTtlSeconds;
    }
}
