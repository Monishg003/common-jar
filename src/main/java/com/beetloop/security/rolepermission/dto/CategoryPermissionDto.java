package com.beetloop.security.rolepermission.dto;

import java.util.List;

public record CategoryPermissionDto(
        String name,
        List<PermissionItemDto> permissions
) {}
