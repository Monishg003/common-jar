package com.beetloop.security.provider;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import com.beetloop.security.exception.ExpiredTokenException;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

import java.time.Instant;

public class JwtAuthenticationProvider implements AuthenticationProvider {

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        if (!(authentication instanceof JwtAuthenticationToken jwtAuth)) {
            return null;
        }
        var claims = jwtAuth.getClaims();
        if (claims.expiration() != null && claims.expiration().isBefore(Instant.now())) {
            throw new ExpiredTokenException("JWT token has expired");
        }
        return jwtAuth;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return JwtAuthenticationToken.class.isAssignableFrom(authentication);
    }
}
