package com.beetloop.security.dto;

import com.beetloop.security.model.JwtClaims;

import java.time.Instant;
import java.util.List;
import java.util.Map;

public record JwtClaimsDto(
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
        Map<String, Object> metadata
) {

    public static JwtClaimsDto from(JwtClaims claims) {
        return new JwtClaimsDto(
                claims.userId(),
                claims.username(),
                claims.email(),
                claims.roles(),
                claims.permissions(),
                claims.tenantId(),
                claims.organizationId(),
                claims.sessionId(),
                claims.tokenType(),
                claims.issuedAt(),
                claims.expiration(),
                claims.metadata()
        );
    }
}
