package com.beetloop.security.properties;

import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;

import com.beetloop.security.constants.SecurityConstants;

import java.util.ArrayList;
import java.util.List;

@Getter
@Setter
@ConfigurationProperties(prefix = "security.jwt")
public class JwtProperties {

    private boolean enabled = true;
    private KeyMode mode = KeyMode.HMAC;
    private String secret = "5367566B59703373367639792F423F4528482B4D6251655468576D5A71347437";
    private String publicKey = "";
    private String jwksUri = "";
    private long jwksCacheTtlSeconds = 300;
    private String issuer = "";
    private String audience = "";
    private List<String> allowedTokenTypes = new ArrayList<>(List.of("ACCESS", "SERVICE"));
    private String header = "Authorization";
    private String prefix = "Bearer ";
    private List<String> publicEndpoints = new ArrayList<>(List.of(
            "/actuator/health",
            "/v3/api-docs/**",
            "/swagger-ui/**",
            "/swagger-ui.html"
    ));
    private String correlationHeader = "X-Correlation-Id";
    private String traceHeader = "X-Trace-Id";
    private String userIdHeader = SecurityConstants.DEFAULT_USER_ID_HEADER;
    private String permissionPrefix = "PERMISSION_";
    private boolean stripPermissionPrefix = true;

    public enum KeyMode {
        HMAC, RSA, JWKS
    }
}
