package com.beetloop.security.constants;

public final class SecurityConstants {

    public static final String ROLE_PREFIX = "ROLE_";
    public static final String PERMISSION_PREFIX = "PERMISSION_";

    public static final String CLAIM_USER_ID = "userId";
    public static final String CLAIM_USERNAME = "username";
    public static final String CLAIM_EMAIL = "email";
    public static final String CLAIM_ROLES = "roles";
    public static final String CLAIM_PERMISSIONS = "permissions";
    public static final String CLAIM_AUTHORITIES = "authorities";
    public static final String CLAIM_TENANT_ID = "tenantId";
    public static final String CLAIM_ORGANIZATION_ID = "organizationId";
    public static final String CLAIM_SESSION_ID = "sessionId";
    public static final String CLAIM_TOKEN_TYPE = "tokenType";
    public static final String CLAIM_METADATA = "metadata";

    public static final String MDC_CORRELATION_ID = "correlationId";
    public static final String MDC_TRACE_ID = "traceId";
    public static final String MDC_USER_ID = "userId";
    public static final String MDC_TENANT_ID = "tenantId";

    public static final String DEFAULT_USER_ID_HEADER = "X-UserId";

    public static final String REQUEST_ATTR_JWT_CONTEXT = "beetloop.jwt.context";
    public static final String REQUEST_ATTR_CORRELATION_ID = "beetloop.correlationId";
    public static final String REQUEST_ATTR_TRACE_ID = "beetloop.traceId";

    public static final String TOKEN_TYPE_ACCESS = "ACCESS";
    public static final String TOKEN_TYPE_SERVICE = "SERVICE";

    private SecurityConstants() {
    }
}
