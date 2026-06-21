package com.beetloop.security.context;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.model.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AuthContextTest {

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void resolvesRolesWithOrWithoutRolePrefix() {
        JwtClaims claims = new JwtClaims(
                "user-1",
                "user-1",
                null,
                List.of("ROLE_BUYER"),
                List.of(),
                null,
                null,
                null,
                "ACCESS",
                Instant.now(),
                Instant.now().plusSeconds(3600),
                Map.of(),
                null,
                null,
                "user-1"
        );
        UserPrincipal principal = new UserPrincipal(claims, List.of(new SimpleGrantedAuthority("ROLE_BUYER")));
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(principal, claims, "token", principal.getAuthorities())
        );

        assertThat(AuthContext.hasAnyRole("BUYER")).isTrue();
        assertThat(AuthContext.requireUserId()).isEqualTo("user-1");
    }
}
