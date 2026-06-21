package com.beetloop.security.support;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

public final class JwtTestTokens {

    public static final String TEST_SECRET = "01234567890123456789012345678901";

    private JwtTestTokens() {
    }

    public static String createHmacToken(Map<String, Object> extraClaims) {
        SecretKey key = Keys.hmacShaKeyFor(TEST_SECRET.getBytes(StandardCharsets.UTF_8));
        Instant now = Instant.now();
        var builder = Jwts.builder()
                .subject("test-user")
                .claim("userId", "user-123")
                .claim("roles", List.of("ADMIN"))
                .claim("permissions", List.of("RFP_READ", "RFP_CREATE"))
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(3600)));
        extraClaims.forEach(builder::claim);
        return builder.signWith(key).compact();
    }

    public static String createExpiredToken() {
        SecretKey key = Keys.hmacShaKeyFor(TEST_SECRET.getBytes(StandardCharsets.UTF_8));
        Instant past = Instant.now().minusSeconds(3600);
        return Jwts.builder()
                .subject("test-user")
                .claim("userId", "user-123")
                .issuedAt(Date.from(past.minusSeconds(60)))
                .expiration(Date.from(past))
                .signWith(key)
                .compact();
    }
}
