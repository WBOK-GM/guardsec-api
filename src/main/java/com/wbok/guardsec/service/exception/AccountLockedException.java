package com.wbok.guardsec.service.exception;

import org.springframework.http.HttpStatus;

/**
 * Thrown when an account is temporarily locked after repeated failed login attempts (423).
 */
public class AccountLockedException extends DomainException {

    public AccountLockedException(String message) {
        super(HttpStatus.LOCKED, message);
    }
}
