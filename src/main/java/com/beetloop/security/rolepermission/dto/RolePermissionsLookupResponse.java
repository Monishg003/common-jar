package com.beetloop.security.rolepermission.dto;

import java.util.List;

public record RolePermissionsLookupResponse(
        String id,
        String code,
        String name,
        List<ModulePermissionDto> permissions
) {}
