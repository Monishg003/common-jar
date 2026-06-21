package com.beetloop.security.rolepermission;

import com.beetloop.security.rolepermission.dto.CategoryPermissionDto;
import com.beetloop.security.rolepermission.dto.ModulePermissionDto;
import com.beetloop.security.rolepermission.dto.PermissionItemDto;
import com.beetloop.security.rolepermission.dto.RolePermissionsLookupResponse;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public final class RolePermissionAuthorityMapper {

    private RolePermissionAuthorityMapper() {
    }

    public static Set<String> toPermissionAuthorities(RolePermissionsLookupResponse role) {
        if (role == null || role.permissions() == null) {
            return Set.of();
        }
        Set<String> authorities = new LinkedHashSet<>();
        for (ModulePermissionDto module : role.permissions()) {
            if (module == null || module.module() == null || module.categories() == null) {
                continue;
            }
            String moduleCode = module.module().toUpperCase();
            for (CategoryPermissionDto category : module.categories()) {
                if (category == null || category.permissions() == null) {
                    continue;
                }
                for (PermissionItemDto item : category.permissions()) {
                    if (item == null || item.name() == null) {
                        continue;
                    }
                    String base = "PERMISSION_" + moduleCode + "_"
                            + item.name().toUpperCase().replace(" ", "_");
                    addIfEnabled(authorities, item.canView(), base + "_VIEW");
                    addIfEnabled(authorities, item.canCreate(), base + "_CREATE");
                    addIfEnabled(authorities, item.canEdit(), base + "_EDIT");
                    addIfEnabled(authorities, item.canDelete(), base + "_DELETE");
                    addIfEnabled(authorities, item.canApprove(), base + "_APPROVE");
                    addIfEnabled(authorities, item.canVault(), base + "_VAULT");
                }
            }
        }
        return authorities;
    }

    public static Set<String> toPermissionAuthorities(List<RolePermissionsLookupResponse> roles) {
        Set<String> authorities = new LinkedHashSet<>();
        if (roles == null) {
            return authorities;
        }
        for (RolePermissionsLookupResponse role : roles) {
            authorities.addAll(toPermissionAuthorities(role));
        }
        return authorities;
    }

    private static void addIfEnabled(Set<String> authorities, Boolean enabled, String authority) {
        if (Boolean.TRUE.equals(enabled)) {
            authorities.add(authority);
        }
    }
}
