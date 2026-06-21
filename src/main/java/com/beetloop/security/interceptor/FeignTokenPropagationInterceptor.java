package com.beetloop.security.interceptor;

import com.beetloop.security.context.JwtContext;
import com.beetloop.security.context.ThreadLocalRequestContext;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import feign.RequestInterceptor;
import feign.RequestTemplate;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.util.StringUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

public class FeignTokenPropagationInterceptor implements RequestInterceptor {

    private final JwtProperties properties;

    public FeignTokenPropagationInterceptor(JwtProperties properties) {
        this.properties = properties;
    }

    @Override
    public void apply(RequestTemplate template) {
        HttpServletRequest request = null;
        ServletRequestAttributes attributes =
                (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        if (attributes != null) {
            request = attributes.getRequest();
            propagateHeader(template, properties.getHeader(), request.getHeader(properties.getHeader()));
            propagateHeader(template, properties.getCorrelationHeader(),
                    request.getHeader(properties.getCorrelationHeader()));
            propagateHeader(template, properties.getTraceHeader(),
                    request.getHeader(properties.getTraceHeader()));
            propagateHeader(template, properties.getUserIdHeader(), resolveUserId(request));
        }

        var jwtContext = ThreadLocalRequestContext.get();
        if (jwtContext != null && StringUtils.hasText(jwtContext.getRawToken())) {
            template.header(properties.getHeader(), properties.getPrefix() + jwtContext.getRawToken());
        }

        if (!template.headers().containsKey(properties.getUserIdHeader())) {
            propagateHeader(template, properties.getUserIdHeader(), resolveUserId(request));
        }
    }

    private String resolveUserId(HttpServletRequest request) {
        if (request != null) {
            String fromRequest = request.getHeader(properties.getUserIdHeader());
            if (StringUtils.hasText(fromRequest)) {
                return fromRequest;
            }
        }
        JwtContext jwtContext = ThreadLocalRequestContext.get();
        if (jwtContext != null && jwtContext.getClaims() != null) {
            JwtClaims claims = jwtContext.getClaims();
            if (StringUtils.hasText(claims.userId())) {
                return claims.userId();
            }
        }
        return null;
    }

    private void propagateHeader(RequestTemplate template, String header, String value) {
        if (StringUtils.hasText(value) && !template.headers().containsKey(header)) {
            template.header(header, value);
        }
    }
}
