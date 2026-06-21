package com.beetloop.security.logging;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class SecurityAuditLogger {

    private static final Logger log = LoggerFactory.getLogger(SecurityAuditLogger.class);

    public void authenticationSuccess(String userId, String tenantId, String path, String correlationId) {
        log.info("event=AUTH_SUCCESS userId={} tenantId={} path={} correlationId={}",
                userId, tenantId, path, correlationId);
    }

    public void authenticationFailure(String path, String reason, String correlationId) {
        log.warn("event=AUTH_FAILURE path={} reason={} correlationId={}", path, reason, correlationId);
    }
}
