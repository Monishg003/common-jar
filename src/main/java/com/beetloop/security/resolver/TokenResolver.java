package com.beetloop.security.resolver;

import com.beetloop.security.exception.MissingTokenException;
import com.beetloop.security.properties.JwtProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.util.StringUtils;

import java.util.Locale;
import java.util.Optional;

public class TokenResolver {

    private final JwtProperties properties;

    public TokenResolver(JwtProperties properties) {
        this.properties = properties;
    }

    public Optional<String> resolveOptional(HttpServletRequest request) {
        String headerValue = request.getHeader(properties.getHeader());
        if (!StringUtils.hasText(headerValue)) {
            return Optional.empty();
        }
        String prefix = properties.getPrefix();
        String token = headerValue.trim();
        if (StringUtils.hasText(prefix) && token.toLowerCase(Locale.ROOT).startsWith(prefix.toLowerCase(Locale.ROOT))) {
            token = token.substring(prefix.length()).trim();
        }
        return StringUtils.hasText(token) ? Optional.of(token) : Optional.empty();
    }

    public String resolve(HttpServletRequest request) {
        return resolveOptional(request)
                .orElseThrow(() -> new MissingTokenException("Authorization token is missing"));
    }
}
