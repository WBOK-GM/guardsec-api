package com.wbok.guardsec.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.wbok.guardsec.security.AesGcmCryptoService.EncryptedPayload;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class AesGcmCryptoServiceTest {

    private static final String VALID_KEY_B64 = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=";

    private final AesGcmCryptoService cryptoService = new AesGcmCryptoService(VALID_KEY_B64);

    @Test
    void shouldRoundTripEncryptAndDecrypt_whenPayloadIsValid() {
        String secret = "db-prod-password-!@#987";

        EncryptedPayload payload = cryptoService.encrypt(secret);
        String decrypted = cryptoService.decrypt(payload.ciphertextB64(), payload.ivB64());

        assertThat(payload.ciphertextB64()).isNotBlank().isNotEqualTo(secret);
        assertThat(Base64.getDecoder().decode(payload.ivB64())).hasSize(12);
        assertThat(decrypted).isEqualTo(secret);
    }

    @Test
    void shouldGenerateUniqueIvPerCall_whenEncryptingSamePlaintextTwice() {
        String secret = "same-api-token-value";

        EncryptedPayload first = cryptoService.encrypt(secret);
        EncryptedPayload second = cryptoService.encrypt(secret);

        assertThat(first.ivB64()).isNotEqualTo(second.ivB64());
        assertThat(first.ciphertextB64()).isNotEqualTo(second.ciphertextB64());
    }

    @Test
    void shouldThrowCryptoException_whenCiphertextIsTampered() {
        EncryptedPayload payload = cryptoService.encrypt("sensitive-credential");
        byte[] tamperedBytes = Base64.getDecoder().decode(payload.ciphertextB64());
        tamperedBytes[0] = (byte) (tamperedBytes[0] ^ 0xFF);
        String tamperedB64 = Base64.getEncoder().encodeToString(tamperedBytes);

        assertThatThrownBy(() -> cryptoService.decrypt(tamperedB64, payload.ivB64()))
                .isInstanceOf(CryptoException.class);
    }

    @Test
    void shouldThrowIllegalArgumentException_whenMasterKeyLengthIsNot32Bytes() {
        String shortKeyB64 = Base64.getEncoder().encodeToString("too-short-key".getBytes());

        assertThatThrownBy(() -> new AesGcmCryptoService(shortKeyB64))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("32 bytes");
    }

    @Test
    void shouldThrowIllegalArgumentException_whenPlaintextIsNullOrEmpty() {
        assertThatThrownBy(() -> cryptoService.encrypt(null))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> cryptoService.encrypt(""))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
