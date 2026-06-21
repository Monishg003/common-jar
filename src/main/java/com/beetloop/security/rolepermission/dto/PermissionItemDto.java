package com.beetloop.security.rolepermission.dto;

public record PermissionItemDto(
        String name,
        Boolean canView,
        Boolean canCreate,
        Boolean canEdit,
        Boolean canDelete,
        Boolean canApprove,
        Boolean canVault
) {}
