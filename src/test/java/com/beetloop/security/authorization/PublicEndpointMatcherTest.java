package com.beetloop.security.authorization;

import com.beetloop.security.properties.JwtProperties;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

class PublicEndpointMatcherTest {

    @Test
    void matchesConfiguredPublicEndpoint() {
        JwtProperties properties = new JwtProperties();
        properties.setPublicEndpoints(java.util.List.of("/public/**"));
        PublicEndpointMatcher matcher = new PublicEndpointMatcher(properties);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/public/health");
        request.setServletPath("/public/health");
        request.setRequestURI("/public/health");
        assertThat(matcher.matches(request)).isTrue();
    }

    @Test
    void doesNotMatchProtectedEndpoint() {
        JwtProperties properties = new JwtProperties();
        properties.setPublicEndpoints(java.util.List.of("/public/**"));
        PublicEndpointMatcher matcher = new PublicEndpointMatcher(properties);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/secure");
        assertThat(matcher.matches(request)).isFalse();
    }
}
