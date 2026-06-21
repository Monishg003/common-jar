package com.beetloop.security.handler;

import com.beetloop.security.exception.SecurityLibraryException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.io.IOException;

public class JwtAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final SecurityErrorWriter errorWriter;

    public JwtAuthenticationEntryPoint(SecurityErrorWriter errorWriter) {
        this.errorWriter = errorWriter;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException authException) throws IOException {
        String message = authException.getMessage();
        if (request.getAttribute(SecurityLibraryException.class.getName()) instanceof SecurityLibraryException ex) {
            message = ex.getMessage();
        }
        errorWriter.write(response, HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized",
                message != null ? message : "Authentication required", request.getRequestURI());
    }
}
