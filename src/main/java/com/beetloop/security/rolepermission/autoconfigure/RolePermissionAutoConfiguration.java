package com.beetloop.security.rolepermission.autoconfigure;

import com.beetloop.security.rolepermission.client.AdminRolePermissionFeignClient;
import com.beetloop.security.rolepermission.enricher.JwtClaimsPermissionEnricher;
import com.beetloop.security.rolepermission.enricher.RolePermissionJwtClaimsEnricher;
import com.beetloop.security.rolepermission.properties.RolePermissionProperties;
import com.beetloop.security.rolepermission.service.RolePermissionService;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.cloud.openfeign.EnableFeignClients;
import org.springframework.context.annotation.Bean;

@AutoConfiguration
@ConditionalOnProperty(prefix = "security.role-permissions", name = "enabled", havingValue = "true")
@ConditionalOnClass(name = "org.springframework.cloud.openfeign.FeignClient")
@EnableConfigurationProperties(RolePermissionProperties.class)
@EnableFeignClients(clients = AdminRolePermissionFeignClient.class)
public class RolePermissionAutoConfiguration {

    @Bean
    public RolePermissionService rolePermissionService(
            AdminRolePermissionFeignClient feignClient,
            RolePermissionProperties properties
    ) {
        return new RolePermissionService(feignClient, properties);
    }

    @Bean
    public JwtClaimsPermissionEnricher jwtClaimsPermissionEnricher(RolePermissionService rolePermissionService) {
        return new RolePermissionJwtClaimsEnricher(rolePermissionService);
    }
}
