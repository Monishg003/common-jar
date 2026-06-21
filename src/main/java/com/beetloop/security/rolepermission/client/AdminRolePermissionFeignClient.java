package com.beetloop.security.rolepermission.client;

import com.beetloop.security.rolepermission.dto.RolePermissionsLookupResponse;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.List;

@FeignClient(
        name = "adminRolePermissionClient",
        url = "${security.role-permissions.base-url}",
        path = "${security.role-permissions.lookup-path}",
        configuration = RolePermissionFeignConfiguration.class
)
public interface AdminRolePermissionFeignClient {

    @GetMapping("/permissions/lookup")
    List<RolePermissionsLookupResponse> lookupPermissions(@RequestParam("roleCodes") List<String> roleCodes);
}
