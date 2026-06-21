package com.beetloop.security.context;

import com.beetloop.security.model.JwtClaims;
import lombok.Builder;
import lombok.Value;

@Value
@Builder
public class JwtContext {

    JwtClaims claims;
    String rawToken;
    String correlationId;
    String traceId;
}
