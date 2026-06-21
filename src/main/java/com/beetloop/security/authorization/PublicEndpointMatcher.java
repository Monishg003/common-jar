package com.beetloop.security.authorization;

import com.beetloop.security.properties.JwtProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.AntPathMatcher;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

public class PublicEndpointMatcher {

    private final List<RequestMatcher> matchers = new ArrayList<>();
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    public PublicEndpointMatcher(JwtProperties properties) {
        matchers.add(request -> HttpMethod.OPTIONS.matches(request.getMethod()));
        for (String pattern : properties.getPublicEndpoints()) {
            matchers.add(request -> matchesPattern(pattern, request));
        }
    }

    public boolean matches(HttpServletRequest request) {
        for (RequestMatcher matcher : matchers) {
            if (matcher.matches(request)) {
                return true;
            }
        }
        return false;
    }

    public List<RequestMatcher> getMatchers() {
        return List.copyOf(matchers);
    }

    private boolean matchesPattern(String pattern, HttpServletRequest request) {
        String path = request.getServletPath();
        if (!StringUtils.hasText(path)) {
            path = request.getRequestURI();
        }
        return pathMatcher.match(pattern, path);
    }
}
