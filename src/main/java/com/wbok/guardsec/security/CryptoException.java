package com.wbok.guardsec.security;

/**
 * Thrown when AES-GCM encryption, decryption, or authentication tag verification fails.
 */
public class CryptoException extends RuntimeException {

    public CryptoException(String message) {
        super(message);
    }

    public CryptoException(String message, Throwable cause) {
        super(message, cause);
    }
}
