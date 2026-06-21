package com.beetloop.security.filter;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * Injects a validated JWT userId as an HTTP request header so controllers can use
 * {@code @RequestHeader("X-UserId")}. The JWT-derived value always overrides any
 * client-supplied header with the same name.
 */
public class UserIdHeaderRequestWrapper extends HttpServletRequestWrapper {

    private final String userIdHeader;
    private final String userId;

    public UserIdHeaderRequestWrapper(HttpServletRequest request, String userIdHeader, String userId) {
        super(request);
        this.userIdHeader = userIdHeader;
        this.userId = userId;
    }

    @Override
    public String getHeader(String name) {
        if (matchesUserIdHeader(name)) {
            return userId;
        }
        return super.getHeader(name);
    }

    @Override
    public Enumeration<String> getHeaders(String name) {
        if (matchesUserIdHeader(name)) {
            return Collections.enumeration(List.of(userId));
        }
        return super.getHeaders(name);
    }

    private boolean matchesUserIdHeader(String name) {
        return StringUtils.hasText(userIdHeader)
                && userIdHeader.equalsIgnoreCase(name)
                && StringUtils.hasText(userId);
    }
}
