package com.beetloop.security.rolepermission;

import com.beetloop.security.rolepermission.dto.CategoryPermissionDto;
import com.beetloop.security.rolepermission.dto.ModulePermissionDto;
import com.beetloop.security.rolepermission.dto.PermissionItemDto;
import com.beetloop.security.rolepermission.dto.RolePermissionsLookupResponse;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class RolePermissionAuthorityMapperTest {

    @Test
    void mapsEnabledPermissionFlagsToAuthorities() {
        RolePermissionsLookupResponse role = new RolePermissionsLookupResponse(
                "id-1",
                "ROLE_CONSULT_MEMBER",
                "Member",
                List.of(new ModulePermissionDto(
                        "WORKSPACE",
                        List.of(new CategoryPermissionDto(
                                "RFQ Management",
                                List.of(new PermissionItemDto(
                                        "View RFQs",
                                        true,
                                        true,
                                        false,
                                        false,
                                        false,
                                        false
                                ))
                        ))
                ))
        );

        Set<String> authorities = RolePermissionAuthorityMapper.toPermissionAuthorities(role);

        assertThat(authorities).containsExactlyInAnyOrder(
                "PERMISSION_WORKSPACE_VIEW_RFQS_VIEW",
                "PERMISSION_WORKSPACE_VIEW_RFQS_CREATE"
        );
    }
}
