package com.beetloop.security.util;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import com.beetloop.security.authority.PermissionGrantedAuthority;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.model.UserPrincipal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityContextUtilTest {

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void checksRoleAndPermission() {
        JwtClaims claims = new JwtClaims(
                "u1", "user", null, List.of("ADMIN"), List.of("RFP_CREATE"),
                null, null, null, null, null, null, Map.of(), null, null, "user");
        List<org.springframework.security.core.GrantedAuthority> authorities = List.of(
                new SimpleGrantedAuthority("ROLE_ADMIN"),
                new PermissionGrantedAuthority("RFP_CREATE"));
        UserPrincipal principal = new UserPrincipal(claims, authorities);
        JwtAuthenticationToken token = new JwtAuthenticationToken(principal, claims, "raw", authorities);
        SecurityContextHolder.getContext().setAuthentication(token);

        assertThat(SecurityContextUtil.hasRole("ADMIN")).isTrue();
        assertThat(SecurityContextUtil.hasPermission("RFP_CREATE")).isTrue();
    }
}
