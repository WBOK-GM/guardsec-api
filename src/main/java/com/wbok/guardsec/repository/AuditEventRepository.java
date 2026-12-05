package com.wbok.guardsec.repository;

import com.wbok.guardsec.domain.AuditEventEntity;
import java.util.List;
import java.util.Optional;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;

/**
 * Spring Data JPA repository for {@link AuditEventEntity}.
 */
public interface AuditEventRepository extends JpaRepository<AuditEventEntity, Long> {

    Optional<AuditEventEntity> findTopByOrderByIdDesc();

    List<AuditEventEntity> findAllByOrderByIdAsc();

    Page<AuditEventEntity> findAllByOrderByIdDesc(Pageable pageable);
}
