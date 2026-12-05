package com.wbok.guardsec.service.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when authentication fails or a token is invalid, expired, or reused (401).
 */
public class UnauthorizedException extends DomainException {

    public UnauthorizedException(String message) {
        super(HttpStatus.UNAUTHORIZED, message);
    }
}
