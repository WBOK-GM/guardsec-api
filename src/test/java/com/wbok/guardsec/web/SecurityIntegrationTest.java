package com.wbok.guardsec.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.wbok.guardsec.domain.AuditAction;
import com.wbok.guardsec.domain.Role;
import com.wbok.guardsec.domain.UserEntity;
import com.wbok.guardsec.repository.AuditEventRepository;
import com.wbok.guardsec.repository.RefreshTokenRepository;
import com.wbok.guardsec.repository.SegRepository;
import com.wbok.guardsec.repository.UserRepository;
import com.wbok.guardsec.security.RateLimitFilter;
import com.wbok.guardsec.web.dto.CreateSegRequest;
import com.wbok.guardsec.web.dto.LoginRequest;
import com.wbok.guardsec.web.dto.RefreshRequest;
import com.wbok.guardsec.web.dto.RegisterRequest;
import com.wbok.guardsec.web.dto.UpdateSegRequest;
import com.wbok.guardsec.web.dto.UpdateUserRoleRequest;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityIntegrationTest {

    private static final String STRONG_PASS = "Str0ng!Pass#2026";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private RateLimitFilter rateLimitFilter;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private SegRepository segRepository;

    @Autowired
    private AuditEventRepository auditEventRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void setUp() {
        rateLimitFilter.clearBuckets();
        refreshTokenRepository.deleteAll();
        segRepository.deleteAll();
        auditEventRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void shouldRegisterLoginCreateListAndRevealSeg_whenOperatorIsAuthenticated() throws Exception {
        register("op1@guardsec.local");
        String accessToken = login("op1@guardsec.local", STRONG_PASS).get("accessToken").asText();

        MvcResult createResult = mockMvc.perform(post("/api/v1/segs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateSegRequest("prod-db-key", "DB password", "s3cr3t-value-99"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.name").value("prod-db-key"))
                .andReturn();

        String segId = objectMapper.readTree(createResult.getResponse().getContentAsString()).get("id").asText();

        String listBody = mockMvc.perform(get("/api/v1/segs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andReturn()
                .getResponse()
                .getContentAsString();
        assertThat(listBody).doesNotContain("s3cr3t-value-99");

        mockMvc.perform(get("/api/v1/segs/{id}/reveal", segId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.value").value("s3cr3t-value-99"));
    }

    @Test
    void shouldReturn404_whenOperatorAttemptsIdorOnAnotherOwnersSeg() throws Exception {
        register("owner@guardsec.local");
        register("attacker@guardsec.local");
        String ownerToken = login("owner@guardsec.local", STRONG_PASS).get("accessToken").asText();
        String attackerToken = login("attacker@guardsec.local", STRONG_PASS).get("accessToken").asText();

        MvcResult created = mockMvc.perform(post("/api/v1/segs")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + ownerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CreateSegRequest("owner-key", "Private", "top-secret-val"))))
                .andExpect(status().isCreated())
                .andReturn();

        String segId = objectMapper.readTree(created.getResponse().getContentAsString()).get("id").asText();

        mockMvc.perform(get("/api/v1/segs/{id}/reveal", segId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + attackerToken))
                .andExpect(status().isNotFound());

        mockMvc.perform(put("/api/v1/segs/{id}", segId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + attackerToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new UpdateSegRequest("hacked", "pwned"))))
                .andExpect(status().isNotFound());

        mockMvc.perform(delete("/api/v1/segs/{id}", segId)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + attackerToken))
                .andExpect(status().isNotFound());
    }

    @Test
    void shouldReturn403_whenOperatorAccessesAuditOrAdminEndpoints() throws Exception {
        register("op-rbac@guardsec.local");
        String token = login("op-rbac@guardsec.local", STRONG_PASS).get("accessToken").asText();

        mockMvc.perform(get("/api/v1/audit/events")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden());

        mockMvc.perform(patch("/api/v1/admin/users/{id}/role", UUID.randomUUID())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new UpdateUserRoleRequest(Role.ROLE_ADMIN))))
                .andExpect(status().isForbidden());
    }

    @Test
    void shouldLockAccountWith423_whenFiveConsecutiveLoginsFail() throws Exception {
        register("lockme@guardsec.local");

        for (int i = 0; i < 5; i++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(objectMapper.writeValueAsString(new LoginRequest("lockme@guardsec.local", "WrongPass!1"))))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest("lockme@guardsec.local", STRONG_PASS))))
                .andExpect(status().isLocked());
    }

    @Test
    void shouldRevokeTokenFamilyAndAuditReuse_whenRotatedRefreshTokenIsReused() throws Exception {
        register("reuse@guardsec.local");
        JsonNode initialTokens = login("reuse@guardsec.local", STRONG_PASS);
        String tokenA = initialTokens.get("refreshToken").asText();

        MvcResult refreshRes = mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshRequest(tokenA))))
                .andExpect(status().isOk())
                .andReturn();

        String tokenB = objectMapper.readTree(refreshRes.getResponse().getContentAsString())
                .get("refreshToken").asText();

        // Reuse of rotated tokenA must trigger family revocation
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshRequest(tokenA))))
                .andExpect(status().isUnauthorized());

        // Subsequent use of tokenB from the same family must also fail
        mockMvc.perform(post("/api/v1/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RefreshRequest(tokenB))))
                .andExpect(status().isUnauthorized());

        assertThat(auditEventRepository.findAllByOrderByIdAsc())
                .anyMatch(e -> e.getAction() == AuditAction.REFRESH_TOKEN_REUSE_DETECTED);
    }

    @Test
    void shouldReturnValidAuditChain_whenAuditorCallsVerifyEndpoint() throws Exception {
        UserEntity auditor = new UserEntity(
                UUID.randomUUID(),
                "auditor@guardsec.local",
                passwordEncoder.encode(STRONG_PASS),
                Role.ROLE_AUDITOR
        );
        userRepository.save(auditor);

        String auditorToken = login("auditor@guardsec.local", STRONG_PASS).get("accessToken").asText();

        mockMvc.perform(get("/api/v1/audit/verify")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.valid").value(true))
                .andExpect(jsonPath("$.checkedCount").value(1));
    }

    @Test
    void shouldIncludeOwaspSecurityHeaders_whenHandlingRequests() throws Exception {
        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Content-Security-Policy", "default-src 'none'"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().string("Cache-Control", containsString("no-store")));
    }

    @Test
    void shouldReturn429WithRetryAfter_whenAuthRateLimitIsExceeded() throws Exception {
        String payload = objectMapper.writeValueAsString(new LoginRequest("nobody@guardsec.local", "WrongPass!1"));

        for (int i = 0; i < 20; i++) {
            mockMvc.perform(post("/api/v1/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(payload))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    private void register(String email) throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new RegisterRequest(email, STRONG_PASS))))
                .andExpect(status().isCreated());
    }

    private JsonNode login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(email, password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString());
    }
}
