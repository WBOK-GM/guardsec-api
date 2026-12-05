package com.wbok.guardsec.security;

import com.wbok.guardsec.config.GuardSecProperties;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Provides authenticated encryption at rest using AES-256-GCM with per-record 12-byte random IVs.
 */
@Service
public class AesGcmCryptoService {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_LENGTH_BYTES = 32;
    private static final int IV_LENGTH_BYTES = 12;
    private static final int TAG_LENGTH_BITS = 128;

    private final SecretKey masterKey;
    private final SecureRandom secureRandom;

    @Autowired
    public AesGcmCryptoService(GuardSecProperties properties) {
        this(properties.crypto().masterKeyB64());
    }

    public AesGcmCryptoService(String masterKeyB64) {
        if (masterKeyB64 == null || masterKeyB64.isBlank()) {
            throw new IllegalArgumentException("Master key Base64 must not be null or blank");
        }
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(masterKeyB64);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Master key is not valid Base64", ex);
        }
        if (keyBytes.length != KEY_LENGTH_BYTES) {
            throw new IllegalArgumentException(
                    "Master key must be exactly 32 bytes (256 bits), got " + keyBytes.length);
        }
        this.masterKey = new SecretKeySpec(keyBytes, "AES");
        this.secureRandom = new SecureRandom();
    }

    /**
     * Encrypts plaintext using AES-256-GCM and a fresh 12-byte random IV.
     */
    public EncryptedPayload encrypt(String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) {
            throw new IllegalArgumentException("Plaintext must not be null or empty");
        }
        byte[] iv = new byte[IV_LENGTH_BYTES];
        secureRandom.nextBytes(iv);

        try {
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, masterKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return new EncryptedPayload(
                    Base64.getEncoder().encodeToString(ciphertext),
                    Base64.getEncoder().encodeToString(iv)
            );
        } catch (GeneralSecurityException ex) {
            throw new CryptoException("Failed to encrypt secret payload", ex);
        }
    }

    /**
     * Decrypts Base64-encoded ciphertext and verifies the 128-bit GCM authentication tag.
     */
    public String decrypt(String ciphertextB64, String ivB64) {
        if (ciphertextB64 == null || ciphertextB64.isBlank() || ivB64 == null || ivB64.isBlank()) {
            throw new CryptoException("Ciphertext and IV must not be null or blank");
        }
        try {
            byte[] ciphertext = Base64.getDecoder().decode(ciphertextB64);
            byte[] iv = Base64.getDecoder().decode(ivB64);
            if (iv.length != IV_LENGTH_BYTES) {
                throw new CryptoException("Invalid IV length: expected 12 bytes");
            }

            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, masterKey, new GCMParameterSpec(TAG_LENGTH_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | GeneralSecurityException ex) {
            throw new CryptoException("Failed to decrypt or verify secret payload", ex);
        }
    }

    /**
     * Encrypted ciphertext and initialization vector encoded in Base64.
     */
    public record EncryptedPayload(String ciphertextB64, String ivB64) {
    }
}
