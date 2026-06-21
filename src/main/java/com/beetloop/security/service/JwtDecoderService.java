package com.beetloop.security.service;

import com.beetloop.security.exception.InvalidTokenException;
import com.beetloop.security.properties.JwtProperties;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKMatcher;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.JWKSelector;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.RemoteJWKSet;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.proc.SimpleSecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import jakarta.annotation.PostConstruct;
import org.springframework.util.StringUtils;

import javax.crypto.SecretKey;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

public class JwtDecoderService {

    private final JwtProperties properties;
    private SecretKey hmacKey;
    private PublicKey rsaPublicKey;
    private final AtomicReference<JWKSource<SecurityContext>> jwkSourceRef = new AtomicReference<>();

    public JwtDecoderService(JwtProperties properties) {
        this.properties = properties;
    }

    @PostConstruct
    public void init() {
        switch (properties.getMode()) {
            case HMAC -> initHmac();
            case RSA -> initRsa();
            case JWKS -> initJwks();
        }
    }

    public Claims decode(String token) {
        try {
            if (properties.getMode() == JwtProperties.KeyMode.JWKS) {
                return decodeWithJwks(token);
            }
            if (properties.getMode() == JwtProperties.KeyMode.RSA) {
                return Jwts.parser()
                        .verifyWith(rsaPublicKey)
                        .build()
                        .parseSignedClaims(token)
                        .getPayload();
            }
            return Jwts.parser()
                    .verifyWith(hmacKey)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();
        } catch (JwtException ex) {
            if (ex instanceof io.jsonwebtoken.security.SignatureException) {
                throw new InvalidTokenException(
                        "JWT signature verification failed; ensure security.jwt.secret matches the auth-service JWT_SECRET",
                        ex);
            }
            throw new InvalidTokenException("Failed to parse JWT token", ex);
        } catch (Exception ex) {
            throw new InvalidTokenException("Failed to decode JWT token", ex);
        }
    }

    private Claims decodeWithJwks(String token) throws Exception {
        DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();
        JWKSource<SecurityContext> source = jwkSourceRef.get();
        JWSKeySelector<SecurityContext> keySelector = (jwsHeader, context) -> {
            JWKMatcher matcher = JWKMatcher.forJWSHeader(jwsHeader);
            List<JWK> jwks = source.get(new JWKSelector(matcher), context);
            return jwks.stream()
                    .map(jwk -> {
                        try {
                            if (jwk instanceof RSAKey rsaKey) {
                                return rsaKey.toPublicKey();
                            }
                            if (jwk instanceof ECKey ecKey) {
                                return ecKey.toPublicKey();
                            }
                            throw new InvalidTokenException("Unsupported JWK key type: " + jwk.getKeyType());
                        } catch (InvalidTokenException ex) {
                            throw ex;
                        } catch (Exception e) {
                            throw new InvalidTokenException("Unable to resolve JWKS public key", e);
                        }
                    })
                    .toList();
        };
        processor.setJWSKeySelector(keySelector);
        JWTClaimsSet claimSet = processor.process(token, new SimpleSecurityContext());
        return Jwts.claims().add(claimSet.getClaims()).build();
    }

    private void initHmac() {
        if (!StringUtils.hasText(properties.getSecret())) {
            throw new IllegalStateException("security.jwt.secret is required for HMAC mode");
        }
        byte[] keyBytes = properties.getSecret().getBytes(StandardCharsets.UTF_8);
        if (keyBytes.length < 32) {
            throw new IllegalStateException("security.jwt.secret must be at least 256 bits (32 bytes)");
        }
        this.hmacKey = Keys.hmacShaKeyFor(keyBytes);
    }

    private void initRsa() {
        if (!StringUtils.hasText(properties.getPublicKey())) {
            throw new IllegalStateException("security.jwt.public-key is required for RSA mode");
        }
        try {
            String pem = properties.getPublicKey()
                    .replace("-----BEGIN PUBLIC KEY-----", "")
                    .replace("-----END PUBLIC KEY-----", "")
                    .replaceAll("\\s", "");
            byte[] decoded = Base64.getDecoder().decode(pem);
            RSAPublicKey publicKey = (RSAPublicKey) KeyFactory.getInstance("RSA")
                    .generatePublic(new X509EncodedKeySpec(decoded));
            this.rsaPublicKey = publicKey;
        } catch (Exception ex) {
            throw new IllegalStateException("Invalid RSA public key configuration", ex);
        }
    }

    private void initJwks() {
        if (!StringUtils.hasText(properties.getJwksUri())) {
            throw new IllegalStateException("security.jwt.jwks-uri is required for JWKS mode");
        }
        try {
            DefaultResourceRetriever retriever = new DefaultResourceRetriever(2000, 2000);
            JWKSource<SecurityContext> source = new RemoteJWKSet<>(new URL(properties.getJwksUri()), retriever);
            jwkSourceRef.set(source);
        } catch (Exception ex) {
            throw new IllegalStateException("Failed to initialize JWKS source", ex);
        }
    }
}
