package com.beetloop.security.authorization;

import com.beetloop.security.util.SecurityContextUtil;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.core.Authentication;

import java.io.Serializable;

public class TenantAuthorizationEvaluator implements PermissionEvaluator {

    private static final String TENANT_TARGET_TYPE = "TENANT";

    @Override
    public boolean hasPermission(Authentication authentication, Object targetDomainObject, Object permission) {
        if (!(targetDomainObject instanceof String tenantId)) {
            return false;
        }
        if (!TENANT_TARGET_TYPE.equals(String.valueOf(permission))) {
            return tenantId.equals(SecurityContextUtil.currentTenantId());
        }
        return tenantId.equals(SecurityContextUtil.currentTenantId());
    }

    @Override
    public boolean hasPermission(Authentication authentication, Serializable targetId, String targetType,
            Object permission) {
        if (!TENANT_TARGET_TYPE.equals(targetType) || targetId == null) {
            return false;
        }
        String action = String.valueOf(permission);
        if (!"ACCESS".equalsIgnoreCase(action)) {
            return false;
        }
        return targetId.toString().equals(SecurityContextUtil.currentTenantId());
    }
}
