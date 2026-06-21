package com.beetloop.security.converter;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import com.beetloop.security.authority.PermissionGrantedAuthority;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import com.beetloop.security.service.JwtDecoderService;
import com.beetloop.security.support.JwtTestTokens;
import com.beetloop.security.util.JwtUtil;
import com.beetloop.security.validator.JwtClaimExtractor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class JwtAuthenticationConverterTest {

    private JwtAuthenticationConverter converter;

    @BeforeEach
    void setUp() {
        JwtProperties properties = new JwtProperties();
        properties.setMode(JwtProperties.KeyMode.HMAC);
        properties.setSecret(JwtTestTokens.TEST_SECRET);
        JwtDecoderService decoderService = new JwtDecoderService(properties);
        decoderService.init();
        JwtUtil jwtUtil = new JwtUtil(decoderService, new JwtClaimExtractor());
        converter = new JwtAuthenticationConverter(properties, jwtUtil, decoderService);
    }

    @Test
    void mapsRolesAndPermissionsToAuthorities() {
        String token = JwtTestTokens.createHmacToken(Map.of());
        JwtClaims claims = new JwtClaims(
                "user-123", "test-user", null, List.of("ADMIN"), List.of("RFP_READ", "RFP_CREATE"),
                null, null, null, null, null, null, Map.of(), null, null, "test-user");

        JwtAuthenticationToken auth = converter.convert(claims, token);

        assertThat(auth.getAuthorities())
                .anyMatch(a -> a instanceof SimpleGrantedAuthority sga && "ROLE_ADMIN".equals(sga.getAuthority()));
        assertThat(auth.getAuthorities())
                .anyMatch(a -> a instanceof PermissionGrantedAuthority p && "RFP_READ".equals(p.getAuthority()));
    }
}
