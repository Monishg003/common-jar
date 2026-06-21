package com.beetloop.security.context;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.exception.UnauthorizedException;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Convenience accessors for JWT-backed identity and claim roles.
 */
public final class AuthContext {

    private AuthContext() {
    }

    public static String requireUserId() {
        String userId = ApplicationContextHolder.getUserId();
        if (userId == null || userId.isBlank()) {
            throw new UnauthorizedException("Authenticated user id is required");
        }
        return userId;
    }

    public static List<String> roles() {
        return ApplicationContextHolder.getRoles();
    }

    public static boolean hasAnyRole(String... roles) {
        if (roles == null || roles.length == 0) {
            return false;
        }
        Set<String> normalizedExpected = Arrays.stream(roles)
                .map(AuthContext::normalizeRoleName)
                .collect(Collectors.toSet());
        return roles().stream()
                .map(AuthContext::normalizeRoleName)
                .anyMatch(normalizedExpected::contains);
    }

    private static String normalizeRoleName(String role) {
        if (role == null) {
            return "";
        }
        String normalized = role.trim().toUpperCase(Locale.ROOT);
        if (normalized.startsWith(SecurityConstants.ROLE_PREFIX)) {
            normalized = normalized.substring(SecurityConstants.ROLE_PREFIX.length());
        }
        return normalized;
    }
}
