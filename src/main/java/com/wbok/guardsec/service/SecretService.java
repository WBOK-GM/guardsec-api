package com.wbok.guardsec.service;

import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.Role;
import com.wbok.guardsec.domain.SecretEntity;
import com.wbok.guardsec.repository.SecretRepository;
import com.wbok.guardsec.security.AesGcmCryptoService;
import com.wbok.guardsec.security.AesGcmCryptoService.EncryptedPayload;
import com.wbok.guardsec.security.AuthenticatedUser;
import com.wbok.guardsec.service.exception.ConflictException;
import com.wbok.guardsec.service.exception.ResourceNotFoundException;
import com.wbok.guardsec.web.dto.CreateSecretRequest;
import com.wbok.guardsec.web.dto.SecretMetadataResponse;
import com.wbok.guardsec.web.dto.SecretRevealResponse;
import com.wbok.guardsec.web.dto.UpdateSecretRequest;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages encrypted vault secrets with strict owner isolation (anti-IDOR) and audit logging.
 */
@Service
public class SecretService {

    private static final int CURRENT_KEY_VERSION = 1;

    private final SecretRepository secretRepository;
    private final AesGcmCryptoService cryptoService;
    private final AuditService auditService;

    public SecretService(
            SecretRepository secretRepository,
            AesGcmCryptoService cryptoService,
            AuditService auditService
    ) {
        this.secretRepository = secretRepository;
        this.cryptoService = cryptoService;
        this.auditService = auditService;
    }

    @Transactional
    public SecretMetadataResponse create(AuthenticatedUser actor, CreateSecretRequest req, String ipAddress) {
        if (secretRepository.existsByOwnerIdAndName(actor.id(), req.name())) {
            throw new ConflictException("Secret with this name already exists");
        }

        EncryptedPayload encrypted = cryptoService.encrypt(req.value());
        SecretEntity entity = new SecretEntity(
                UUID.randomUUID(),
                actor.id(),
                req.name(),
                req.description(),
                encrypted.ciphertextB64(),
                encrypted.ivB64(),
                CURRENT_KEY_VERSION
        );
        SecretEntity saved = secretRepository.save(entity);
        auditService.record(actor.id(), AuditAction.SECRET_CREATED, saved.getId().toString(), "SUCCESS", ipAddress);
        return toMetadata(saved);
    }

    @Transactional(readOnly = true)
    public List<SecretMetadataResponse> list(AuthenticatedUser actor) {
        List<SecretEntity> entities = actor.role() == Role.ROLE_OPERATOR
                ? secretRepository.findAllByOwnerIdOrderByCreatedAtDesc(actor.id())
                : secretRepository.findAllByOrderByCreatedAtDesc();
        return entities.stream().map(this::toMetadata).toList();
    }

    @Transactional(readOnly = true)
    public SecretRevealResponse reveal(AuthenticatedUser actor, UUID secretId, String ipAddress) {
        SecretEntity entity = secretRepository.findByIdAndOwnerId(secretId, actor.id())
                .orElseThrow(() -> new ResourceNotFoundException("Secret not found"));

        String plaintext = cryptoService.decrypt(entity.getCiphertextB64(), entity.getIvB64());
        auditService.record(actor.id(), AuditAction.SECRET_REVEALED, entity.getId().toString(), "SUCCESS", ipAddress);
        return new SecretRevealResponse(
                entity.getId(),
                entity.getName(),
                plaintext,
                entity.getKeyVersion(),
                Instant.now()
        );
    }

    @Transactional
    public SecretMetadataResponse update(
            AuthenticatedUser actor,
            UUID secretId,
            UpdateSecretRequest req,
            String ipAddress
    ) {
        SecretEntity entity = secretRepository.findByIdAndOwnerId(secretId, actor.id())
                .orElseThrow(() -> new ResourceNotFoundException("Secret not found"));

        EncryptedPayload encrypted = cryptoService.encrypt(req.value());
        entity.setDescription(req.description());
        entity.setCiphertextB64(encrypted.ciphertextB64());
        entity.setIvB64(encrypted.ivB64());
        entity.setKeyVersion(CURRENT_KEY_VERSION);

        SecretEntity saved = secretRepository.save(entity);
        auditService.record(actor.id(), AuditAction.SECRET_UPDATED, saved.getId().toString(), "SUCCESS", ipAddress);
        return toMetadata(saved);
    }

    @Transactional
    public void delete(AuthenticatedUser actor, UUID secretId, String ipAddress) {
        SecretEntity entity = secretRepository.findByIdAndOwnerId(secretId, actor.id())
                .orElseThrow(() -> new ResourceNotFoundException("Secret not found"));

        secretRepository.delete(entity);
        auditService.record(actor.id(), AuditAction.SECRET_DELETED, secretId.toString(), "SUCCESS", ipAddress);
    }

    private SecretMetadataResponse toMetadata(SecretEntity entity) {
        return new SecretMetadataResponse(
                entity.getId(),
                entity.getOwnerId(),
                entity.getName(),
                entity.getDescription(),
                entity.getKeyVersion(),
                entity.getCreatedAt(),
                entity.getUpdatedAt()
        );
    }
}
