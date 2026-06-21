package com.beetloop.security.rolepermission.properties;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@Getter
@Setter
@ConfigurationProperties(prefix = "security.role-permissions")
public class RolePermissionProperties {

    private boolean enabled = false;
    private String baseUrl = "http://localhost:8080";
    private String lookupPath = "/admin/api/v1/roles";
    private boolean failClosed = true;
    private Cache cache = new Cache();

    @Getter
    @Setter
    public static class Cache {
        private long maximumSize = 500;
        private Duration expireAfterWrite = Duration.ofMinutes(10);
    }
}
