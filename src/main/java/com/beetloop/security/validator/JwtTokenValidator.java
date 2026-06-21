package com.beetloop.security.validator;

import com.beetloop.security.exception.ExpiredTokenException;
import com.beetloop.security.exception.InvalidTokenException;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.List;

public class JwtTokenValidator {

    private final JwtProperties properties;

    public JwtTokenValidator(JwtProperties properties) {
        this.properties = properties;
    }

    public void validate(JwtClaims claims) {
        Instant now = Instant.now();
        if (claims.expiration() != null && claims.expiration().isBefore(now)) {
            throw new ExpiredTokenException("JWT token has expired");
        }

        if (StringUtils.hasText(properties.getIssuer())) {
            if (!properties.getIssuer().equals(claims.issuer())) {
                throw new InvalidTokenException("Invalid JWT issuer");
            }
        }

        if (StringUtils.hasText(properties.getAudience())) {
            if (!properties.getAudience().equals(claims.audience())) {
                throw new InvalidTokenException("Invalid JWT audience");
            }
        }

        List<String> allowedTypes = properties.getAllowedTokenTypes();
        if (allowedTypes != null && !allowedTypes.isEmpty() && StringUtils.hasText(claims.tokenType())) {
            if (!allowedTypes.contains(claims.tokenType())) {
                throw new InvalidTokenException("Invalid JWT token type");
            }
        }
    }
}
