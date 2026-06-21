package com.beetloop.security.context;

import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.model.UserPrincipal;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

public final class ApplicationContextHolder {

    private ApplicationContextHolder() {
    }

    public static Optional<SecurityContextUser> getCurrentUser() {
        JwtContext jwtContext = ThreadLocalRequestContext.get();
        if (jwtContext != null && jwtContext.getClaims() != null) {
            return Optional.of(new UserSnapshot(jwtContext.getClaims()));
        }
        return getPrincipalFromSecurityContext();
    }

    public static String getUserId() {
        return getCurrentUser().map(SecurityContextUser::getUserId).orElse(null);
    }

    public static String getTenantId() {
        return getCurrentUser().map(SecurityContextUser::getTenantId).orElse(null);
    }

    public static List<String> getRoles() {
        return getCurrentUser().map(SecurityContextUser::getRoles).orElse(Collections.emptyList());
    }

    public static List<String> getPermissions() {
        return getCurrentUser().map(SecurityContextUser::getPermissions).orElse(Collections.emptyList());
    }

    public static String getCorrelationId() {
        JwtContext ctx = ThreadLocalRequestContext.get();
        if (ctx != null && ctx.getCorrelationId() != null) {
            return ctx.getCorrelationId();
        }
        RequestAttributes attrs = RequestContextHolder.getRequestAttributes();
        if (attrs instanceof ServletRequestAttributes servletAttrs) {
            Object value = servletAttrs.getRequest().getAttribute(
                    com.beetloop.security.constants.SecurityConstants.REQUEST_ATTR_CORRELATION_ID);
            if (value != null) {
                return String.valueOf(value);
            }
        }
        return null;
    }

    private static Optional<SecurityContextUser> getPrincipalFromSecurityContext() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof UserPrincipal principal) {
            return Optional.of(principal);
        }
        return Optional.empty();
    }

    private static final class UserSnapshot implements SecurityContextUser {

        private final String userId;
        private final String username;
        private final String email;
        private final String tenantId;
        private final String organizationId;
        private final String sessionId;
        private final String tokenType;
        private final List<String> roles;
        private final List<String> permissions;

        private UserSnapshot(JwtClaims claims) {
            this.userId = claims.userId();
            this.username = claims.username();
            this.email = claims.email();
            this.tenantId = claims.tenantId();
            this.organizationId = claims.organizationId();
            this.sessionId = claims.sessionId();
            this.tokenType = claims.tokenType();
            this.roles = claims.roles();
            this.permissions = claims.permissions();
        }

        @Override
        public String getUserId() {
            return userId;
        }

        @Override
        public String getUsername() {
            return username;
        }

        @Override
        public String getEmail() {
            return email;
        }

        @Override
        public String getTenantId() {
            return tenantId;
        }

        @Override
        public String getOrganizationId() {
            return organizationId;
        }

        @Override
        public String getSessionId() {
            return sessionId;
        }

        @Override
        public String getTokenType() {
            return tokenType;
        }

        @Override
        public List<String> getRoles() {
            return roles;
        }

        @Override
        public List<String> getPermissions() {
            return permissions;
        }
    }
}
