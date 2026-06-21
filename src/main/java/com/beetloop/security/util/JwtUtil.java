package com.beetloop.security.util;

import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.service.JwtDecoderService;
import com.beetloop.security.validator.JwtClaimExtractor;
import io.jsonwebtoken.Claims;

import java.util.ArrayList;
import java.util.List;

public class JwtUtil {

    private final JwtDecoderService decoderService;
    private final JwtClaimExtractor claimExtractor;

    public JwtUtil(JwtDecoderService decoderService, JwtClaimExtractor claimExtractor) {
        this.decoderService = decoderService;
        this.claimExtractor = claimExtractor;
    }

    public JwtClaims parseClaims(String token) {
        Claims claims = decoderService.decode(token);
        return claimExtractor.extract(claims);
    }

    @SuppressWarnings("unchecked")
    public List<String> extractLegacyAuthorities(Claims claims) {
        Object raw = claims.get(SecurityConstants.CLAIM_AUTHORITIES);
        if (!(raw instanceof List<?> list)) {
            return List.of();
        }
        List<String> authorities = new ArrayList<>();
        for (Object item : list) {
            if (item != null) {
                String value = String.valueOf(item).trim();
                if (!value.isEmpty()) {
                    authorities.add(value);
                }
            }
        }
        return List.copyOf(authorities);
    }
}
