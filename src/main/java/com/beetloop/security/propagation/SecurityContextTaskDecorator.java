package com.beetloop.security.propagation;

import com.beetloop.security.context.JwtContext;
import com.beetloop.security.context.ThreadLocalRequestContext;
import org.springframework.core.task.TaskDecorator;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;

public class SecurityContextTaskDecorator implements TaskDecorator {

    @Override
    public Runnable decorate(Runnable runnable) {
        SecurityContext context = SecurityContextHolder.getContext();
        JwtContext jwtContext = ThreadLocalRequestContext.get();
        return () -> {
            SecurityContext previous = SecurityContextHolder.getContext();
            JwtContext previousJwt = ThreadLocalRequestContext.get();
            try {
                SecurityContextHolder.setContext(context);
                ThreadLocalRequestContext.set(jwtContext);
                runnable.run();
            } finally {
                SecurityContextHolder.setContext(previous);
                if (previousJwt != null) {
                    ThreadLocalRequestContext.set(previousJwt);
                } else {
                    ThreadLocalRequestContext.clear();
                }
            }
        };
    }
}
