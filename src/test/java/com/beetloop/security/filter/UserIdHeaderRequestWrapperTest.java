package com.beetloop.security.filter;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class UserIdHeaderRequestWrapperTest {

    @Test
    void getHeader_returnsJwtUserIdForConfiguredHeader() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-UserId", "untrusted-client-id");
        request.addHeader("Authorization", "Bearer token");

        UserIdHeaderRequestWrapper wrapper =
                new UserIdHeaderRequestWrapper(request, "X-UserId", "validated-user-123");

        assertThat(wrapper.getHeader("X-UserId")).isEqualTo("validated-user-123");
    }

    @Test
    void getHeader_delegatesOtherHeadersToOriginalRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer token");

        UserIdHeaderRequestWrapper wrapper =
                new UserIdHeaderRequestWrapper(request, "X-UserId", "validated-user-123");

        assertThat(wrapper.getHeader("Authorization")).isEqualTo("Bearer token");
    }

    @Test
    void getHeaders_returnsJwtUserIdForConfiguredHeader() {
        MockHttpServletRequest request = new MockHttpServletRequest();

        UserIdHeaderRequestWrapper wrapper =
                new UserIdHeaderRequestWrapper(request, "X-UserId", "validated-user-123");

        List<String> headers = Collections.list(wrapper.getHeaders("X-UserId"));
        assertThat(headers).containsExactly("validated-user-123");
    }
}
