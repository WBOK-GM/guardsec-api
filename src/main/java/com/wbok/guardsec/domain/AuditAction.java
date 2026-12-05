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
    SEG_CREATED,
    SEG_REVEALED,
    SEG_UPDATED,
    SEG_DELETED,
    ROLE_CHANGED
}
