package com.wbok.guardsec.repository;

import com.wbok.guardsec.domain.SegEntity;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Spring Data JPA repository for {@link SegEntity}.
 */
public interface SegRepository extends JpaRepository<SegEntity, UUID> {

    List<SegEntity> findAllByOwnerIdOrderByCreatedAtDesc(UUID ownerId);

    List<SegEntity> findAllByOrderByCreatedAtDesc();

    Optional<SegEntity> findByIdAndOwnerId(UUID id, UUID ownerId);

    boolean existsByOwnerIdAndName(UUID ownerId, String name);
}
