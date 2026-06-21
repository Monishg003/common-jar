package com.beetloop.security.propagation;

import com.beetloop.security.context.JwtContext;
import com.beetloop.security.context.ThreadLocalRequestContext;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.function.Supplier;

public class SecurityContextPropagator {

    public <T> T executeWithContext(SecurityContext securityContext, JwtContext jwtContext, Supplier<T> action) {
        SecurityContext previousSecurity = SecurityContextHolder.getContext();
        JwtContext previousJwt = ThreadLocalRequestContext.get();
        try {
            SecurityContextHolder.setContext(securityContext);
            ThreadLocalRequestContext.set(jwtContext);
            return action.get();
        } finally {
            SecurityContextHolder.setContext(previousSecurity);
            if (previousJwt != null) {
                ThreadLocalRequestContext.set(previousJwt);
            } else {
                ThreadLocalRequestContext.clear();
            }
        }
    }
}
