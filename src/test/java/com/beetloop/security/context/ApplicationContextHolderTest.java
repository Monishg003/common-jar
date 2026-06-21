package com.beetloop.security.context;

import com.beetloop.security.model.JwtClaims;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ApplicationContextHolderTest {

    @AfterEach
    void tearDown() {
        ThreadLocalRequestContext.clear();
    }

    @Test
    void readsUserFromThreadLocalContext() {
        JwtClaims claims = new JwtClaims(
                "user-1", "john", null, List.of("ADMIN"), List.of("RFP_READ"),
                "tenant-1", null, null, null, null, null, Map.of(), null, null, "john");
        ThreadLocalRequestContext.set(JwtContext.builder().claims(claims).build());

        assertThat(ApplicationContextHolder.getUserId()).isEqualTo("user-1");
        assertThat(ApplicationContextHolder.getTenantId()).isEqualTo("tenant-1");
        assertThat(ApplicationContextHolder.getRoles()).contains("ADMIN");
    }

    @Test
    void clearsThreadLocalContext() {
        ThreadLocalRequestContext.set(JwtContext.builder().build());
        ThreadLocalRequestContext.clear();
        assertThat(ThreadLocalRequestContext.get()).isNull();
    }
}
