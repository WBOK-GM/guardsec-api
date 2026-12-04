package com.wbok.guardsec;

import com.wbok.guardsec.config.GuardSecProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;

/**
 * Entry point for the GuardSec API application.
 */
@SpringBootApplication
@EnableConfigurationProperties(GuardSecProperties.class)
public class GuardSecApplication {

    public static void main(String[] args) {
        SpringApplication.run(GuardSecApplication.class, args);
    }
}
