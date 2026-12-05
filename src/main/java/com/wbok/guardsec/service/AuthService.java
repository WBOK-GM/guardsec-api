package com.wbok.guardsec.service;

import com.wbok.guardsec.config.GuardSecProperties;
import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.RefreshTokenEntity;
import com.wbok.guardsec.domain.Role;
import com.wbok.guardsec.domain.UserEntity;
import com.wbok.guardsec.repository.RefreshTokenRepository;
import com.wbok.guardsec.repository.UserRepository;
import com.wbok.guardsec.security.JwtService;
import com.wbok.guardsec.service.exception.AccountLockedException;
import com.wbok.guardsec.service.exception.ConflictException;
import com.wbok.guardsec.service.exception.DomainException;
import com.wbok.guardsec.service.exception.UnauthorizedException;
import com.wbok.guardsec.web.dto.AuthTokenResponse;
import com.wbok.guardsec.web.dto.LoginRequest;
import com.wbok.guardsec.web.dto.LogoutRequest;
import com.wbok.guardsec.web.dto.RefreshRequest;
import com.wbok.guardsec.web.dto.RegisterRequest;
import com.wbok.guardsec.web.dto.UserSummaryResponse;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.UUID;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Handles user registration, Argon2id authentication, account lockout, and refresh-token rotation.
 */
@Service
public class AuthService {

    private static final String INVALID_CREDENTIALS = "Invalid credentials";

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final AuditService auditService;
    private final GuardSecProperties properties;

    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            AuditService auditService,
            GuardSecProperties properties
    ) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.auditService = auditService;
        this.properties = properties;
    }

    /**
     * Registers a new operator account; self-registration never grants elevated roles.
     */
    @Transactional
    public UserSummaryResponse register(RegisterRequest req, String ipAddress) {
        String normalizedEmail = normalizeEmail(req.email());
        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new ConflictException("Email is already registered");
        }

        String passwordHash = passwordEncoder.encode(req.password());
        UserEntity user = new UserEntity(UUID.randomUUID(), normalizedEmail, passwordHash, Role.ROLE_OPERATOR);
        UserEntity saved = userRepository.save(user);

        auditService.record(saved.getId(), AuditAction.USER_REGISTERED, saved.getId().toString(), "SUCCESS", ipAddress);
        return new UserSummaryResponse(saved.getId(), saved.getEmail(), saved.getRole(), saved.getCreatedAt());
    }

    /**
     * Authenticates credentials, enforces temporary lockout after consecutive failures, and issues tokens.
     */
    @Transactional(noRollbackFor = DomainException.class)
    public AuthTokenResponse login(LoginRequest req, String ipAddress) {
        String normalizedEmail = normalizeEmail(req.email());
        UserEntity user = userRepository.findByEmailIgnoreCase(normalizedEmail).orElse(null);

        if (user == null) {
            auditService.record(null, AuditAction.LOGIN_FAILED, normalizedEmail, "FAILURE", ipAddress);
            throw new UnauthorizedException(INVALID_CREDENTIALS);
        }

        Instant now = Instant.now();
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            auditService.record(user.getId(), AuditAction.ACCOUNT_LOCKED, user.getId().toString(), "DENIED", ipAddress);
            throw new AccountLockedException("Account is temporarily locked due to repeated failed login attempts");
        }

        if (!passwordEncoder.matches(req.password(), user.getPasswordHash())) {
            int attempts = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(attempts);
            if (attempts >= properties.security().maxFailedAttempts()) {
                user.setLockedUntil(now.plus(properties.security().lockoutMinutes(), ChronoUnit.MINUTES));
                userRepository.save(user);
                auditService.record(user.getId(), AuditAction.ACCOUNT_LOCKED, user.getId().toString(), "DENIED", ipAddress);
            } else {
                userRepository.save(user);
                auditService.record(user.getId(), AuditAction.LOGIN_FAILED, user.getId().toString(), "FAILURE", ipAddress);
            }
            throw new UnauthorizedException(INVALID_CREDENTIALS);
        }

        user.setFailedLoginAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        UUID familyId = UUID.randomUUID();
        AuthTokenResponse tokens = issueTokenPair(user, familyId, now);
        auditService.record(user.getId(), AuditAction.LOGIN_SUCCESS, user.getId().toString(), "SUCCESS", ipAddress);
        return tokens;
    }

    /**
     * Rotates a valid refresh token and revokes the entire session family if reuse is detected.
     */
    @Transactional(noRollbackFor = DomainException.class)
    public AuthTokenResponse refresh(RefreshRequest req, String ipAddress) {
        String tokenHash = jwtService.sha256Hex(req.refreshToken());
        RefreshTokenEntity entity = refreshTokenRepository.findByTokenHash(tokenHash).orElse(null);

        if (entity == null) {
            auditService.record(null, AuditAction.LOGIN_FAILED, "refresh-token", "DENIED", ipAddress);
            throw new UnauthorizedException("Invalid refresh token");
        }

        if (entity.isRevoked() || entity.getReplacedByTokenHash() != null) {
            refreshTokenRepository.revokeAllByFamilyId(entity.getFamilyId());
            auditService.record(
                    entity.getUserId(),
                    AuditAction.REFRESH_TOKEN_REUSE_DETECTED,
                    entity.getFamilyId().toString(),
                    "DENIED",
                    ipAddress
            );
            throw new UnauthorizedException("Refresh token reuse detected; session family revoked");
        }

        Instant now = Instant.now();
        if (entity.getExpiresAt().isBefore(now)) {
            entity.setRevoked(true);
            refreshTokenRepository.save(entity);
            throw new UnauthorizedException("Refresh token expired");
        }

        UserEntity user = userRepository.findById(entity.getUserId())
                .orElseThrow(() -> new UnauthorizedException("Invalid refresh token"));

        String newAccessToken = jwtService.issueAccessToken(user);
        String newRawRefresh = jwtService.generateOpaqueToken();
        String newHash = jwtService.sha256Hex(newRawRefresh);

        entity.setRevoked(true);
        entity.setReplacedByTokenHash(newHash);
        refreshTokenRepository.save(entity);

        Instant refreshExpiresAt = now.plusSeconds(properties.jwt().refreshTokenTtlSeconds());
        refreshTokenRepository.save(new RefreshTokenEntity(
                UUID.randomUUID(),
                user.getId(),
                entity.getFamilyId(),
                newHash,
                refreshExpiresAt
        ));

        auditService.record(user.getId(), AuditAction.TOKEN_REFRESHED, entity.getFamilyId().toString(), "SUCCESS", ipAddress);
        return new AuthTokenResponse(newAccessToken, newRawRefresh, "Bearer", jwtService.accessTokenTtlSeconds());
    }

    /**
     * Revokes the refresh token family associated with the presented refresh token.
     */
    @Transactional(noRollbackFor = DomainException.class)
    public void logout(LogoutRequest req, String ipAddress) {
        String tokenHash = jwtService.sha256Hex(req.refreshToken());
        RefreshTokenEntity entity = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new UnauthorizedException("Invalid refresh token"));
        refreshTokenRepository.revokeAllByFamilyId(entity.getFamilyId());
    }

    private AuthTokenResponse issueTokenPair(UserEntity user, UUID familyId, Instant now) {
        String accessToken = jwtService.issueAccessToken(user);
        String rawRefreshToken = jwtService.generateOpaqueToken();
        String refreshHash = jwtService.sha256Hex(rawRefreshToken);
        Instant refreshExpiresAt = now.plusSeconds(properties.jwt().refreshTokenTtlSeconds());

        refreshTokenRepository.save(new RefreshTokenEntity(
                UUID.randomUUID(),
                user.getId(),
                familyId,
                refreshHash,
                refreshExpiresAt
        ));
        return new AuthTokenResponse(accessToken, rawRefreshToken, "Bearer", jwtService.accessTokenTtlSeconds());
    }

    private String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
