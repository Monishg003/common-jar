package com.beetloop.security.rolepermission.enricher;

import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.rolepermission.service.RolePermissionService;

import java.util.List;

public class RolePermissionJwtClaimsEnricher implements JwtClaimsPermissionEnricher {

    private final RolePermissionService rolePermissionService;

    public RolePermissionJwtClaimsEnricher(RolePermissionService rolePermissionService) {
        this.rolePermissionService = rolePermissionService;
    }

    @Override
    public JwtClaims enrich(JwtClaims claims, String bearerToken) {
        List<String> permissions = rolePermissionService.getPermissionAuthoritiesForRoles(
                claims.roles(),
                bearerToken
        );
        return claims.withPermissions(permissions);
    }
}
