package com.beetloop.security.interceptor;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.context.JwtContext;
import com.beetloop.security.context.ThreadLocalRequestContext;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import feign.RequestTemplate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class FeignTokenPropagationInterceptorTest {

    private final JwtProperties properties = new JwtProperties();
    private final FeignTokenPropagationInterceptor interceptor = new FeignTokenPropagationInterceptor(properties);

    @AfterEach
    void cleanup() {
        RequestContextHolder.resetRequestAttributes();
        ThreadLocalRequestContext.clear();
    }

    @Test
    void propagatesUserIdFromThreadLocalWhenNoServletRequest() {
        JwtClaims claims = new JwtClaims(
                "user-from-context", null, null, null, null, null, null, null, null,
                null, null, null, null, null, null);
        ThreadLocalRequestContext.set(JwtContext.builder()
                .claims(claims)
                .rawToken("jwt-token")
                .build());

        RequestTemplate template = new RequestTemplate();
        interceptor.apply(template);

        assertThat(template.headers().get(properties.getUserIdHeader()))
                .containsExactly("user-from-context");
        assertThat(template.headers().get(properties.getHeader()))
                .containsExactly(properties.getPrefix() + "jwt-token");
    }

    @Test
    void propagatesUserIdFromIncomingRequestHeader() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(SecurityConstants.DEFAULT_USER_ID_HEADER, "user-from-request");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        RequestTemplate template = new RequestTemplate();
        interceptor.apply(template);

        assertThat(template.headers().get(properties.getUserIdHeader()))
                .containsExactly("user-from-request");
    }

    @Test
    void doesNotAddUserIdHeaderWhenUserIdIsBlank() {
        JwtClaims claims = new JwtClaims(
                null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, null);
        ThreadLocalRequestContext.set(JwtContext.builder()
                .claims(claims)
                .rawToken("jwt-token")
                .build());

        RequestTemplate template = new RequestTemplate();
        interceptor.apply(template);

        assertThat(template.headers().get(properties.getUserIdHeader())).isNull();
    }

    @Test
    void prefersIncomingRequestHeaderOverThreadLocalContext() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(SecurityConstants.DEFAULT_USER_ID_HEADER, "user-from-request");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        JwtClaims claims = new JwtClaims(
                "user-from-context", null, null, null, null, null, null, null, null,
                null, null, null, null, null, null);
        ThreadLocalRequestContext.set(JwtContext.builder()
                .claims(claims)
                .rawToken("jwt-token")
                .build());

        RequestTemplate template = new RequestTemplate();
        interceptor.apply(template);

        assertThat(template.headers().get(properties.getUserIdHeader()))
                .containsExactly("user-from-request");
    }
}
