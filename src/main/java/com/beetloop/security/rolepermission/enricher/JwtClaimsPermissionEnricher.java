package com.beetloop.security.rolepermission.enricher;

import com.beetloop.security.model.JwtClaims;

public interface JwtClaimsPermissionEnricher {

    JwtClaims enrich(JwtClaims claims, String bearerToken);
}
