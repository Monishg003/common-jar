package com.beetloop.security.util;

import com.beetloop.security.authority.PermissionGrantedAuthority;
import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.context.ApplicationContextHolder;
import com.beetloop.security.exception.ForbiddenException;
import com.beetloop.security.model.UserPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

public final class SecurityContextUtil {

    private SecurityContextUtil() {
    }

    public static boolean hasRole(String role) {
        return hasAnyRole(role);
    }

    public static boolean hasAnyRole(String... roles) {
        Set<String> normalized = Arrays.stream(roles)
                .map(SecurityContextUtil::normalizeRole)
                .collect(Collectors.toSet());
        return getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(normalized::contains);
    }

    public static boolean hasPermission(String permission) {
        return hasAnyPermission(permission);
    }

    public static boolean hasAnyPermission(String... permissions) {
        Set<String> expected = Arrays.stream(permissions)
                .map(String::trim)
                .collect(Collectors.toSet());
        return getAuthorities().stream()
                .filter(a -> a instanceof PermissionGrantedAuthority)
                .map(GrantedAuthority::getAuthority)
                .anyMatch(expected::contains);
    }

    public static String currentTenantId() {
        return ApplicationContextHolder.getTenantId();
    }

    public static void requireTenantMatch(String tenantId) {
        String current = currentTenantId();
        if (!StringUtils.hasText(current) || !current.equals(tenantId)) {
            throw new ForbiddenException("Tenant access denied");
        }
    }

    private static Set<? extends GrantedAuthority> getAuthorities() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null) {
            return Set.of();
        }
        return Set.copyOf(authentication.getAuthorities());
    }

    private static String normalizeRole(String role) {
        String normalized = role.trim().toUpperCase(Locale.ROOT);
        if (!normalized.startsWith(SecurityConstants.ROLE_PREFIX)) {
            normalized = SecurityConstants.ROLE_PREFIX + normalized;
        }
        return normalized;
    }

    public static UserPrincipal getCurrentPrincipal() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof UserPrincipal principal) {
            return principal;
        }
        return null;
    }
}
