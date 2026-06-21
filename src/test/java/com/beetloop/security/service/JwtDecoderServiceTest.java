package com.beetloop.security.service;

import com.beetloop.security.properties.JwtProperties;
import com.beetloop.security.support.JwtTestTokens;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class JwtDecoderServiceTest {

    @Test
    void decodesValidHmacToken() {
        JwtProperties properties = new JwtProperties();
        properties.setMode(JwtProperties.KeyMode.HMAC);
        properties.setSecret(JwtTestTokens.TEST_SECRET);
        JwtDecoderService decoderService = new JwtDecoderService(properties);
        decoderService.init(); // package-visible for tests via public init

        Claims claims = decoderService.decode(JwtTestTokens.createHmacToken(java.util.Map.of()));

        assertThat(claims.getSubject()).isEqualTo("test-user");
        assertThat(claims.get("userId", String.class)).isEqualTo("user-123");
    }
}
