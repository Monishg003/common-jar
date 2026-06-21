package com.beetloop.security.authority;

import org.springframework.security.core.GrantedAuthority;

public class PermissionGrantedAuthority implements GrantedAuthority {

    private final String authority;

    public PermissionGrantedAuthority(String permission) {
        this.authority = permission;
    }

    @Override
    public String getAuthority() {
        return authority;
    }

    public boolean isPermission() {
        return true;
    }
}
