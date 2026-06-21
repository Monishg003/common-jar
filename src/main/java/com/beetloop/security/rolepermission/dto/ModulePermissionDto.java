package com.beetloop.security.rolepermission.dto;

import java.util.List;

public record ModulePermissionDto(
        String module,
        List<CategoryPermissionDto> categories
) {}
