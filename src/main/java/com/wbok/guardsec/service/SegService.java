package com.wbok.guardsec.service;

import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.Role;
import com.wbok.guardsec.domain.SegEntity;
import com.wbok.guardsec.repository.SegRepository;
import com.wbok.guardsec.security.AesGcmCryptoService;
import com.wbok.guardsec.security.AesGcmCryptoService.EncryptedPayload;
import com.wbok.guardsec.security.AuthenticatedUser;
import com.wbok.guardsec.service.exception.ConflictException;
import com.wbok.guardsec.service.exception.ResourceNotFoundException;
import com.wbok.guardsec.web.dto.CreateSegRequest;
import com.wbok.guardsec.web.dto.SegMetadataResponse;
import com.wbok.guardsec.web.dto.SegRevealResponse;
import com.wbok.guardsec.web.dto.UpdateSegRequest;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages encrypted vault secrets with strict owner isolation (anti-IDOR) and audit logging.
 */
@Service
public class SegService {

    private static final int CURRENT_KEY_VERSION = 1;

    private final SegRepository segRepository;
    private final AesGcmCryptoService cryptoService;
    private final AuditService auditService;

    public SegService(
            SegRepository segRepository,
            AesGcmCryptoService cryptoService,
            AuditService auditService
    ) {
        this.segRepository = segRepository;
        this.cryptoService = cryptoService;
        this.auditService = auditService;
    }

    @Transactional
    public SegMetadataResponse create(AuthenticatedUser actor, CreateSegRequest req, String ipAddress) {
        if (segRepository.existsByOwnerIdAndName(actor.id(), req.name())) {
            throw new ConflictException("Seg with this name already exists");
        }

        EncryptedPayload encrypted = cryptoService.encrypt(req.value());
        SegEntity entity = new SegEntity(
                UUID.randomUUID(),
                actor.id(),
                req.name(),
                req.description(),
                encrypted.ciphertextB64(),
                encrypted.ivB64(),
                CURRENT_KEY_VERSION
        );
        SegEntity saved = segRepository.save(entity);
        auditService.record(actor.id(), AuditAction.SEG_CREATED, saved.getId().toString(), "SUCCESS", ipAddress);
        return toMetadata(saved);
    }

    @Transactional(readOnly = true)
    public List<SegMetadataResponse> list(AuthenticatedUser actor) {
        List<SegEntity> entities = actor.role() == Role.ROLE_OPERATOR
                ? segRepository.findAllByOwnerIdOrderByCreatedAtDesc(actor.id())
                : segRepository.findAllByOrderByCreatedAtDesc();
        return entities.stream().map(this::toMetadata).toList();
    }

    @Transactional(readOnly = true)
    public SegRevealResponse reveal(AuthenticatedUser actor, UUID segId, String ipAddress) {
        SegEntity entity = segRepository.findByIdAndOwnerId(segId, actor.id())
                .orElseThrow(() -> new ResourceNotFoundException("Seg not found"));

        String plaintext = cryptoService.decrypt(entity.getCiphertextB64(), entity.getIvB64());
        auditService.record(actor.id(), AuditAction.SEG_REVEALED, entity.getId().toString(), "SUCCESS", ipAddress);
        return new SegRevealResponse(
                entity.getId(),
                entity.getName(),
                plaintext,
                entity.getKeyVersion(),
                Instant.now()
        );
    }

    @Transactional
    public SegMetadataResponse update(
            AuthenticatedUser actor,
            UUID segId,
            UpdateSegRequest req,
            String ipAddress
    ) {
        SegEntity entity = segRepository.findByIdAndOwnerId(segId, actor.id())
                .orElseThrow(() -> new ResourceNotFoundException("Seg not found"));

        EncryptedPayload encrypted = cryptoService.encrypt(req.value());
        entity.setDescription(req.description());
        entity.setCiphertextB64(encrypted.ciphertextB64());
        entity.setIvB64(encrypted.ivB64());
        entity.setKeyVersion(CURRENT_KEY_VERSION);

        SegEntity saved = segRepository.save(entity);
        auditService.record(actor.id(), AuditAction.SEG_UPDATED, saved.getId().toString(), "SUCCESS", ipAddress);
        return toMetadata(saved);
    }

    @Transactional
    public void delete(AuthenticatedUser actor, UUID segId, String ipAddress) {
        SegEntity entity = segRepository.findByIdAndOwnerId(segId, actor.id())
                .orElseThrow(() -> new ResourceNotFoundException("Seg not found"));

        segRepository.delete(entity);
        auditService.record(actor.id(), AuditAction.SEG_DELETED, segId.toString(), "SUCCESS", ipAddress);
    }

    private SegMetadataResponse toMetadata(SegEntity entity) {
        return new SegMetadataResponse(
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
