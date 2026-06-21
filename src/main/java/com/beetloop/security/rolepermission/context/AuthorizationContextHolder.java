package com.beetloop.security.rolepermission.context;

public final class AuthorizationContextHolder {

    private static final ThreadLocal<String> BEARER_TOKEN = new ThreadLocal<>();

    private AuthorizationContextHolder() {
    }

    public static void setBearerToken(String bearerToken) {
        BEARER_TOKEN.set(bearerToken);
    }

    public static String getBearerToken() {
        return BEARER_TOKEN.get();
    }

    public static void clear() {
        BEARER_TOKEN.remove();
    }
}
