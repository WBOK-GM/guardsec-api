package com.wbok.guardsec.service.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when a requested resource does not exist or is not owned by the caller (404).
 */
public class ResourceNotFoundException extends DomainException {

    public ResourceNotFoundException(String message) {
        super(HttpStatus.NOT_FOUND, message);
    }
}
