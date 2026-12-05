package com.wbok.guardsec.service.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when a uniqueness constraint or state conflict occurs (409).
 */
public class ConflictException extends DomainException {

    public ConflictException(String message) {
        super(HttpStatus.CONFLICT, message);
    }
}
