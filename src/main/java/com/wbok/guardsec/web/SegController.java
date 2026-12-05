package com.wbok.guardsec.web;

import com.wbok.guardsec.security.AuthenticatedUser;
import com.wbok.guardsec.service.SegService;
import com.wbok.guardsec.web.dto.CreateSegRequest;
import com.wbok.guardsec.web.dto.SegMetadataResponse;
import com.wbok.guardsec.web.dto.SegRevealResponse;
import com.wbok.guardsec.web.dto.UpdateSegRequest;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * REST endpoints for managing encrypted vault entries with strict owner isolation.
 */
@RestController
@RequestMapping("/api/v1/segs")
public class SegController {

    private final SegService segService;

    public SegController(SegService segService) {
        this.segService = segService;
    }

    @PostMapping
    @PreAuthorize("hasRole('OPERATOR')")
    public ResponseEntity<SegMetadataResponse> create(
            @AuthenticationPrincipal AuthenticatedUser actor,
            @Valid @RequestBody CreateSegRequest request,
            HttpServletRequest httpRequest
    ) {
        SegMetadataResponse created = segService.create(actor, request, httpRequest.getRemoteAddr());
        return ResponseEntity.status(HttpStatus.CREATED).body(created);
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('OPERATOR','AUDITOR','ADMIN')")
    public ResponseEntity<List<SegMetadataResponse>> list(
            @AuthenticationPrincipal AuthenticatedUser actor
    ) {
        return ResponseEntity.ok(segService.list(actor));
    }

    @GetMapping("/{id}/reveal")
    @PreAuthorize("hasRole('OPERATOR')")
    public ResponseEntity<SegRevealResponse> reveal(
            @AuthenticationPrincipal AuthenticatedUser actor,
            @PathVariable UUID id,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(segService.reveal(actor, id, httpRequest.getRemoteAddr()));
    }

    @PutMapping("/{id}")
    @PreAuthorize("hasRole('OPERATOR')")
    public ResponseEntity<SegMetadataResponse> update(
            @AuthenticationPrincipal AuthenticatedUser actor,
            @PathVariable UUID id,
            @Valid @RequestBody UpdateSegRequest request,
            HttpServletRequest httpRequest
    ) {
        return ResponseEntity.ok(segService.update(actor, id, request, httpRequest.getRemoteAddr()));
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('OPERATOR')")
    public ResponseEntity<Void> delete(
            @AuthenticationPrincipal AuthenticatedUser actor,
            @PathVariable UUID id,
            HttpServletRequest httpRequest
    ) {
        segService.delete(actor, id, httpRequest.getRemoteAddr());
        return ResponseEntity.noContent().build();
    }
}
