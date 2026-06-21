package com.beetloop.security.context;

public final class ThreadLocalRequestContext {

    private static final ThreadLocal<JwtContext> CONTEXT = new ThreadLocal<>();

    private ThreadLocalRequestContext() {
    }

    public static void set(JwtContext context) {
        CONTEXT.set(context);
    }

    public static JwtContext get() {
        return CONTEXT.get();
    }

    public static void clear() {
        CONTEXT.remove();
    }
}
