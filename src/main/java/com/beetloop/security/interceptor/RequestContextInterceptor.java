package com.beetloop.security.interceptor;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.properties.JwtProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.HandlerInterceptor;

import java.util.UUID;

public class RequestContextInterceptor implements HandlerInterceptor {

    private final JwtProperties properties;

    public RequestContextInterceptor(JwtProperties properties) {
        this.properties = properties;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
        if (request.getAttribute(SecurityConstants.REQUEST_ATTR_CORRELATION_ID) == null) {
            String correlationId = request.getHeader(properties.getCorrelationHeader());
            if (!StringUtils.hasText(correlationId)) {
                correlationId = UUID.randomUUID().toString();
            }
            request.setAttribute(SecurityConstants.REQUEST_ATTR_CORRELATION_ID, correlationId);
        }
        if (request.getAttribute(SecurityConstants.REQUEST_ATTR_TRACE_ID) == null) {
            String traceId = request.getHeader(properties.getTraceHeader());
            if (!StringUtils.hasText(traceId)) {
                traceId = UUID.randomUUID().toString();
            }
            request.setAttribute(SecurityConstants.REQUEST_ATTR_TRACE_ID, traceId);
        }
        return true;
    }
}
