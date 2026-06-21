package com.beetloop.security.model;

import com.beetloop.security.context.SecurityContextUser;
import lombok.Getter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

import java.util.Collection;
import java.util.List;

@Getter
public class UserPrincipal implements UserDetails, SecurityContextUser {

    private final String userId;
    private final String username;
    private final String email;
    private final String tenantId;
    private final String organizationId;
    private final String sessionId;
    private final String tokenType;
    private final List<String> roles;
    private final List<String> permissions;
    private final JwtClaims claims;
    private final Collection<? extends GrantedAuthority> authorities;

    public UserPrincipal(JwtClaims claims, Collection<? extends GrantedAuthority> authorities) {
        this.claims = claims;
        this.userId = claims.userId();
        this.username = claims.username();
        this.email = claims.email();
        this.tenantId = claims.tenantId();
        this.organizationId = claims.organizationId();
        this.sessionId = claims.sessionId();
        this.tokenType = claims.tokenType();
        this.roles = claims.roles();
        this.permissions = claims.permissions();
        this.authorities = authorities;
    }

    @Override
    public String getPassword() {
        return null;
    }

    @Override
    public boolean isAccountNonExpired() {
        return true;
    }

    @Override
    public boolean isAccountNonLocked() {
        return true;
    }

    @Override
    public boolean isCredentialsNonExpired() {
        return true;
    }

    @Override
    public boolean isEnabled() {
        return true;
    }
}
