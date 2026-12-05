package com.wbok.guardsec.service.exception;

import org.springframework.http.HttpStatus;

/**
 * Base domain exception carrying an HTTP status code and sanitized client message.
 */
public abstract class DomainException extends RuntimeException {

    private final HttpStatus status;

    protected DomainException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus getStatus() {
        return status;
    }
}
