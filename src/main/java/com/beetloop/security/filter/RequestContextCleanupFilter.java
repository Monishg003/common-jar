package com.beetloop.security.filter;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.context.ThreadLocalRequestContext;
import com.beetloop.security.rolepermission.context.AuthorizationContextHolder;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

public class RequestContextCleanupFilter extends OncePerRequestFilter {

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        try {
            filterChain.doFilter(request, response);
        } finally {
            AuthorizationContextHolder.clear();
            ThreadLocalRequestContext.clear();
            SecurityContextHolder.clearContext();
            MDC.remove(SecurityConstants.MDC_USER_ID);
            MDC.remove(SecurityConstants.MDC_TENANT_ID);
        }
    }
}
