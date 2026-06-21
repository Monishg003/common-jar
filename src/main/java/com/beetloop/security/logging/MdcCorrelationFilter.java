package com.beetloop.security.logging;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.properties.JwtProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.UUID;

public class MdcCorrelationFilter extends OncePerRequestFilter {

    private final JwtProperties properties;

    public MdcCorrelationFilter(JwtProperties properties) {
        this.properties = properties;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        String correlationId = resolveHeader(request, properties.getCorrelationHeader());
        String traceId = resolveHeader(request, properties.getTraceHeader());

        request.setAttribute(SecurityConstants.REQUEST_ATTR_CORRELATION_ID, correlationId);
        request.setAttribute(SecurityConstants.REQUEST_ATTR_TRACE_ID, traceId);

        MDC.put(SecurityConstants.MDC_CORRELATION_ID, correlationId);
        MDC.put(SecurityConstants.MDC_TRACE_ID, traceId);
        try {
            filterChain.doFilter(request, response);
        } finally {
            MDC.remove(SecurityConstants.MDC_CORRELATION_ID);
            MDC.remove(SecurityConstants.MDC_TRACE_ID);
            MDC.remove(SecurityConstants.MDC_USER_ID);
            MDC.remove(SecurityConstants.MDC_TENANT_ID);
        }
    }

    private String resolveHeader(HttpServletRequest request, String headerName) {
        String value = request.getHeader(headerName);
        if (!StringUtils.hasText(value)) {
            value = UUID.randomUUID().toString();
        }
        return value;
    }
}
