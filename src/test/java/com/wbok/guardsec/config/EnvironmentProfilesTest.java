package com.wbok.guardsec.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.YamlPropertiesFactoryBean;
import org.springframework.core.io.ClassPathResource;

class EnvironmentProfilesTest {

    @Test
    void shouldEnforceStrictHardening_whenProdProfileIsLoaded() {
        Properties props = loadYaml("application-prod.yml");

        assertThat(props.getProperty("springdoc.api-docs.enabled")).isEqualTo("false");
        assertThat(props.getProperty("springdoc.swagger-ui.enabled")).isEqualTo("false");
        assertThat(props.getProperty("management.endpoint.health.show-details")).isEqualTo("never");
        assertThat(props.getProperty("server.error.include-message")).isEqualTo("never");
        assertThat(props.getProperty("server.error.include-stacktrace")).isEqualTo("never");
        assertThat(props.getProperty("guardsec.rate-limit.auth-capacity")).isEqualTo("10");
    }

    @Test
    void shouldConfigureStagingDefaults_whenQaProfileIsLoaded() {
        Properties props = loadYaml("application-qa.yml");

        assertThat(props.getProperty("springdoc.api-docs.enabled")).isEqualTo("true");
        assertThat(props.getProperty("springdoc.swagger-ui.enabled")).isEqualTo("true");
        assertThat(props.getProperty("management.endpoint.health.show-details")).isEqualTo("when_authorized");
        assertThat(props.getProperty("guardsec.rate-limit.auth-capacity")).isEqualTo("15");
    }

    @Test
    void shouldEnableDeveloperTooling_whenDevProfileIsLoaded() {
        Properties props = loadYaml("application-dev.yml");

        assertThat(props.getProperty("springdoc.api-docs.enabled")).isEqualTo("true");
        assertThat(props.getProperty("springdoc.swagger-ui.enabled")).isEqualTo("true");
        assertThat(props.getProperty("guardsec.rate-limit.auth-capacity")).isEqualTo("30");
    }

    private Properties loadYaml(String resourceName) {
        YamlPropertiesFactoryBean factory = new YamlPropertiesFactoryBean();
        factory.setResources(new ClassPathResource(resourceName));
        Properties properties = factory.getObject();
        assertThat(properties).isNotNull();
        return properties;
    }
}
