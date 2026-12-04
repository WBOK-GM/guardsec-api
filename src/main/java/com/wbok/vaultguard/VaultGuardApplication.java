package com.wbok.vaultguard;

import com.wbok.vaultguard.config.VaultProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point for the VaultGuard API application.
 */
@SpringBootApplication
@EnableConfigurationProperties(VaultProperties.class)
public class VaultGuardApplication {

    public static void main(String[] args) {
        SpringApplication.run(VaultGuardApplication.class, args);
    }
}
