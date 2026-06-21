package com.beetloop.security.rolepermission.service;

import com.beetloop.security.rolepermission.RolePermissionAuthorityMapper;
import com.beetloop.security.rolepermission.client.AdminRolePermissionFeignClient;
import com.beetloop.security.rolepermission.dto.RolePermissionsLookupResponse;
import com.beetloop.security.rolepermission.exception.RolePermissionLookupException;
import com.beetloop.security.rolepermission.properties.RolePermissionProperties;
import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public class RolePermissionService {

    private static final Logger log = LoggerFactory.getLogger(RolePermissionService.class);

    private final AdminRolePermissionFeignClient feignClient;
    private final RolePermissionProperties properties;
    private final Cache<String, Set<String>> rolePermissionCache;

    public RolePermissionService(
            AdminRolePermissionFeignClient feignClient,
            RolePermissionProperties properties
    ) {
        this.feignClient = feignClient;
        this.properties = properties;
        this.rolePermissionCache = Caffeine.newBuilder()
                .maximumSize(properties.getCache().getMaximumSize())
                .expireAfterWrite(properties.getCache().getExpireAfterWrite())
                .build();
    }

    public List<String> getPermissionAuthoritiesForRoles(List<String> roleCodes, String bearerToken) {
        if (roleCodes == null || roleCodes.isEmpty()) {
            return List.of();
        }
        Set<String> authorities = new LinkedHashSet<>();
        List<String> uncachedRoles = new ArrayList<>();

        for (String roleCode : roleCodes) {
            if (roleCode == null || roleCode.isBlank()) {
                continue;
            }
            String normalized = roleCode.trim();
            Set<String> cached = rolePermissionCache.getIfPresent(normalized);
            if (cached != null) {
                authorities.addAll(cached);
            } else {
                uncachedRoles.add(normalized);
            }
        }

        if (!uncachedRoles.isEmpty()) {
            authorities.addAll(lookupAndCacheRoles(uncachedRoles));
        }
        return List.copyOf(authorities);
    }

    private Set<String> lookupAndCacheRoles(List<String> roleCodes) {
        try {
            List<RolePermissionsLookupResponse> responses = feignClient.lookupPermissions(roleCodes);
            if (responses == null) {
                responses = List.of();
            }
            for (RolePermissionsLookupResponse response : responses) {
                if (response != null && response.code() != null) {
                    String code = response.code().trim();
                    rolePermissionCache.put(
                            code,
                            RolePermissionAuthorityMapper.toPermissionAuthorities(response));
                }
            }
            Set<String> combined = new LinkedHashSet<>();
            for (String roleCode : roleCodes) {
                Set<String> roleAuthorities = rolePermissionCache.getIfPresent(roleCode);
                if (roleAuthorities == null) {
                    roleAuthorities = Set.of();
                    rolePermissionCache.put(roleCode, roleAuthorities);
                }
                combined.addAll(roleAuthorities);
            }
            return combined;
        } catch (Exception ex) {
            log.warn("Failed to resolve permissions for roles {}: {}", roleCodes, ex.getMessage());
            if (properties.isFailClosed()) {
                throw new RolePermissionLookupException(
                        "Unable to resolve permissions for roles: " + roleCodes, ex);
            }
            return Collections.emptySet();
        }
    }
}
