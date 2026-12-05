package com.wbok.guardsec.domain;

/**
 * Auditable security and vault lifecycle events recorded in the hash-chain log.
 */
public enum AuditAction {
    USER_REGISTERED,
    LOGIN_SUCCESS,
    LOGIN_FAILED,
    ACCOUNT_LOCKED,
    TOKEN_REFRESHED,
    REFRESH_TOKEN_REUSE_DETECTED,
    SECRET_CREATED,
    SECRET_REVEALED,
    SECRET_UPDATED,
    SECRET_DELETED,
    ROLE_CHANGED
}
