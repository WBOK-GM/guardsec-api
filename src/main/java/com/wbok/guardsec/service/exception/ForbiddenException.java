package com.wbok.guardsec.service.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when an authenticated principal lacks permissions for an action (403).
 */
public class ForbiddenException extends DomainException {

    public ForbiddenException(String message) {
        super(HttpStatus.FORBIDDEN, message);
    }
}
