package com.beetloop.security.validator;

import com.beetloop.security.exception.ExpiredTokenException;
import com.beetloop.security.exception.InvalidTokenException;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtTokenValidatorTest {

    private JwtTokenValidator validator;
    private JwtProperties properties;

    @BeforeEach
    void setUp() {
        properties = new JwtProperties();
        properties.setIssuer("beetloop-auth");
        properties.setAudience("beetloop-api");
        properties.setAllowedTokenTypes(List.of("ACCESS"));
        validator = new JwtTokenValidator(properties);
    }

    @Test
    void validatesMatchingIssuerAudienceAndTokenType() {
        JwtClaims claims = new JwtClaims(
                "u1", "user", null, List.of(), List.of(), null, null, null, "ACCESS",
                Instant.now(), Instant.now().plusSeconds(60), Map.of(), "beetloop-auth", "beetloop-api", "user");

        assertThatCode(() -> validator.validate(claims)).doesNotThrowAnyException();
    }

    @Test
    void rejectsExpiredToken() {
        JwtClaims claims = new JwtClaims(
                "u1", "user", null, List.of(), List.of(), null, null, null, "ACCESS",
                Instant.now(), Instant.now().minusSeconds(5), Map.of(), "beetloop-auth", "beetloop-api", "user");

        assertThatThrownBy(() -> validator.validate(claims)).isInstanceOf(ExpiredTokenException.class);
    }

    @Test
    void rejectsInvalidIssuer() {
        JwtClaims claims = new JwtClaims(
                "u1", "user", null, List.of(), List.of(), null, null, null, "ACCESS",
                Instant.now(), Instant.now().plusSeconds(60), Map.of(), "wrong", "beetloop-api", "user");

        assertThatThrownBy(() -> validator.validate(claims)).isInstanceOf(InvalidTokenException.class);
    }
}
