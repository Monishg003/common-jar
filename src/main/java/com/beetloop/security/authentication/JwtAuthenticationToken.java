package com.beetloop.security.authentication;

import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.model.UserPrincipal;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;

import java.util.Collection;

public class JwtAuthenticationToken extends AbstractAuthenticationToken {

    private final UserPrincipal principal;
    private final JwtClaims claims;
    private final String rawToken;

    public JwtAuthenticationToken(
            UserPrincipal principal,
            JwtClaims claims,
            String rawToken,
            Collection<? extends GrantedAuthority> authorities) {
        super(authorities);
        this.principal = principal;
        this.claims = claims;
        this.rawToken = rawToken;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return rawToken;
    }

    @Override
    public UserPrincipal getPrincipal() {
        return principal;
    }

    public JwtClaims getClaims() {
        return claims;
    }
}
