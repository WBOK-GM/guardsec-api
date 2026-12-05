package com.wbok.guardsec.repository;

import com.wbok.guardsec.domain.SecretEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Spring Data JPA repository for {@link SecretEntity}.
 */
public interface SecretRepository extends JpaRepository<SecretEntity, UUID> {

    List<SecretEntity> findAllByOwnerIdOrderByCreatedAtDesc(UUID ownerId);

    List<SecretEntity> findAllByOrderByCreatedAtDesc();

    Optional<SecretEntity> findByIdAndOwnerId(UUID id, UUID ownerId);

    boolean existsByOwnerIdAndName(UUID ownerId, String name);
}
