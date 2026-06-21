package com.beetloop.security.validator;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.model.JwtClaims;
import io.jsonwebtoken.Claims;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class JwtClaimExtractor {

    public JwtClaims extract(Claims claims) {
        String userId = readString(claims, SecurityConstants.CLAIM_USER_ID);
        if (userId == null) {
            userId = claims.getSubject();
        }
        String username = readString(claims, SecurityConstants.CLAIM_USERNAME);
        if (username == null) {
            username = claims.getSubject();
        }

        return new JwtClaims(
                userId,
                username,
                readString(claims, SecurityConstants.CLAIM_EMAIL),
                readStringList(claims, SecurityConstants.CLAIM_ROLES),
                readStringList(claims, SecurityConstants.CLAIM_PERMISSIONS),
                readString(claims, SecurityConstants.CLAIM_TENANT_ID),
                readString(claims, SecurityConstants.CLAIM_ORGANIZATION_ID),
                readString(claims, SecurityConstants.CLAIM_SESSION_ID),
                resolveTokenType(claims),
                toInstant(claims.getIssuedAt()),
                toInstant(claims.getExpiration()),
                readMetadata(claims),
                claims.getIssuer(),
                readAudience(claims),
                claims.getSubject()
        );
    }

    private String resolveTokenType(Claims claims) {
        String tokenType = readString(claims, SecurityConstants.CLAIM_TOKEN_TYPE);
        if (tokenType != null) {
            return tokenType;
        }
        return readString(claims, "typ");
    }

    private String readAudience(Claims claims) {
        Object aud = claims.getAudience();
        if (aud instanceof List<?> list && !list.isEmpty()) {
            return String.valueOf(list.get(0));
        }
        return null;
    }

    private Map<String, Object> readMetadata(Claims claims) {
        Object metadata = claims.get(SecurityConstants.CLAIM_METADATA);
        if (metadata instanceof Map<?, ?> map) {
            Map<String, Object> result = new HashMap<>();
            map.forEach((k, v) -> result.put(String.valueOf(k), v));
            return Collections.unmodifiableMap(result);
        }
        return Map.of();
    }

    private List<String> readStringList(Claims claims, String key) {
        Object value = claims.get(key);
        if (!(value instanceof List<?> list)) {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (Object item : list) {
            if (item != null) {
                String s = String.valueOf(item).trim();
                if (!s.isEmpty()) {
                    result.add(s);
                }
            }
        }
        return List.copyOf(result);
    }

    private String readString(Claims claims, String key) {
        Object value = claims.get(key);
        if (value == null) {
            return null;
        }
        String s = String.valueOf(value).trim();
        return s.isEmpty() ? null : s;
    }

    private Instant toInstant(java.util.Date date) {
        return date == null ? null : date.toInstant();
    }
}
