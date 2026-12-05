package com.wbok.guardsec.service;

import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.UserEntity;
import com.wbok.guardsec.repository.UserRepository;
import com.wbok.guardsec.security.AuthenticatedUser;
import com.wbok.guardsec.service.exception.ResourceNotFoundException;
import com.wbok.guardsec.web.dto.UpdateUserRoleRequest;
import com.wbok.guardsec.web.dto.UserSummaryResponse;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Administrative service for managing user RBAC role assignments.
 */
@Service
public class AdminUserService {

    private final UserRepository userRepository;
    private final AuditService auditService;

    public AdminUserService(UserRepository userRepository, AuditService auditService) {
        this.userRepository = userRepository;
        this.auditService = auditService;
    }

    @Transactional
    public UserSummaryResponse updateUserRole(
            AuthenticatedUser actor,
            UUID targetUserId,
            UpdateUserRoleRequest req,
            String ipAddress
    ) {
        UserEntity user = userRepository.findById(targetUserId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        user.setRole(req.role());
        UserEntity saved = userRepository.save(user);

        auditService.record(actor.id(), AuditAction.ROLE_CHANGED, targetUserId.toString(), "SUCCESS", ipAddress);
        return new UserSummaryResponse(saved.getId(), saved.getEmail(), saved.getRole(), saved.getCreatedAt());
    }
}
