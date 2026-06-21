package com.beetloop.security.context;

import java.util.List;

public interface SecurityContextUser {

    String getUserId();

    String getUsername();

    String getEmail();

    String getTenantId();

    String getOrganizationId();

    String getSessionId();

    String getTokenType();

    List<String> getRoles();

    List<String> getPermissions();
}
