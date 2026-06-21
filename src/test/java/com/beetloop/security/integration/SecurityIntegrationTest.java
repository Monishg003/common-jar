package com.beetloop.security.integration;

import com.beetloop.security.support.JwtTestTokens;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = SecurityIntegrationTest.TestApplication.class)
@AutoConfigureMockMvc
class SecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void publicEndpointIsAccessibleWithoutToken() throws Exception {
        mockMvc.perform(get("/public/ping"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ok"));
    }

    @Test
    void protectedEndpointRequiresToken() throws Exception {
        mockMvc.perform(get("/api/secure"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void protectedEndpointAcceptsValidToken() throws Exception {
        String token = JwtTestTokens.createHmacToken(java.util.Map.of());
        mockMvc.perform(get("/api/secure")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());
    }

    @Test
    void methodSecurityEnforcesPermission() throws Exception {
        String token = JwtTestTokens.createHmacToken(java.util.Map.of());
        mockMvc.perform(get("/api/admin-only")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk());

        String limitedToken = JwtTestTokens.createHmacToken(java.util.Map.of(
                "roles", java.util.List.of("USER"),
                "permissions", java.util.List.of()));
        mockMvc.perform(get("/api/admin-only")
                        .header("Authorization", "Bearer " + limitedToken))
                .andExpect(status().isForbidden());
    }

    @Test
    void authenticatedRequestExposesUserIdHeader() throws Exception {
        String token = JwtTestTokens.createHmacToken(java.util.Map.of());
        mockMvc.perform(get("/api/user-id-header")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.userId").value("user-123"));
    }

    @SpringBootApplication
    @Import({TestSecureController.class, TestPublicController.class})
    static class TestApplication {
    }

    @RestController
    static class TestPublicController {
        @GetMapping(value = "/public/ping", produces = MediaType.APPLICATION_JSON_VALUE)
        public java.util.Map<String, String> ping() {
            return java.util.Map.of("status", "ok");
        }
    }

    @RestController
    static class TestSecureController {
        @GetMapping("/api/secure")
        public String secure() {
            return "secure";
        }

        @PreAuthorize("hasRole('ADMIN')")
        @GetMapping("/api/admin-only")
        public String adminOnly() {
            return "admin";
        }

        @GetMapping(value = "/api/user-id-header", produces = MediaType.APPLICATION_JSON_VALUE)
        public java.util.Map<String, String> userIdHeader(
                @RequestHeader("X-UserId") String userId) {
            return java.util.Map.of("userId", userId);
        }
    }
}
