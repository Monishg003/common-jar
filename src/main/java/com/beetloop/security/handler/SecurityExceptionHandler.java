package com.beetloop.security.handler;

import com.beetloop.security.dto.SecurityErrorResponse;
import com.beetloop.security.exception.ExpiredTokenException;
import com.beetloop.security.exception.ForbiddenException;
import com.beetloop.security.exception.InvalidTokenException;
import com.beetloop.security.exception.MissingTokenException;
import com.beetloop.security.exception.SecurityLibraryException;
import com.beetloop.security.exception.UnauthorizedException;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Order(Ordered.HIGHEST_PRECEDENCE)
public class SecurityExceptionHandler {

    @ExceptionHandler({
            MissingTokenException.class,
            InvalidTokenException.class,
            ExpiredTokenException.class,
            UnauthorizedException.class
    })
    public ResponseEntity<SecurityErrorResponse> handleUnauthorized(SecurityLibraryException ex,
            HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(SecurityErrorResponse.of(401, "Unauthorized", ex.getMessage(), request.getRequestURI()));
    }

    @ExceptionHandler({ForbiddenException.class, AccessDeniedException.class})
    public ResponseEntity<SecurityErrorResponse> handleForbidden(Exception ex, HttpServletRequest request) {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(SecurityErrorResponse.of(403, "Forbidden", ex.getMessage(), request.getRequestURI()));
    }
}
