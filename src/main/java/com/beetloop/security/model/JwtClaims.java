package com.beetloop.security.model;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record JwtClaims(
        String userId,
        String username,
        String email,
        List<String> roles,
        List<String> permissions,
        String tenantId,
        String organizationId,
        String sessionId,
        String tokenType,
        Instant issuedAt,
        Instant expiration,
        Map<String, Object> metadata,
        String issuer,
        String audience,
        String subject
) {
    public JwtClaims withPermissions(List<String> permissions) {
        return new JwtClaims(
                userId,
                username,
                email,
                roles,
                permissions == null ? List.of() : List.copyOf(permissions),
                tenantId,
                organizationId,
                sessionId,
                tokenType,
                issuedAt,
                expiration,
                metadata,
                issuer,
                audience,
                subject
        );
    }
}
