package com.beetloop.security.converter;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import com.beetloop.security.authority.PermissionGrantedAuthority;
import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.model.UserPrincipal;
import com.beetloop.security.properties.JwtProperties;
import com.beetloop.security.service.JwtDecoderService;
import com.beetloop.security.util.JwtUtil;
import io.jsonwebtoken.Claims;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.util.StringUtils;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public class JwtAuthenticationConverter {

    private final JwtProperties properties;
    private final JwtUtil jwtUtil;
    private final JwtDecoderService decoderService;

    public JwtAuthenticationConverter(
            JwtProperties properties,
            JwtUtil jwtUtil,
            JwtDecoderService decoderService) {
        this.properties = properties;
        this.jwtUtil = jwtUtil;
        this.decoderService = decoderService;
    }

    public JwtAuthenticationToken convert(JwtClaims jwtClaims, String rawToken) {
        Claims rawClaims = decoderService.decode(rawToken);
        Set<GrantedAuthority> authorities = new LinkedHashSet<>();
        mapRoles(jwtClaims.roles(), authorities);
        mapPermissions(jwtClaims.permissions(), authorities);
        mapLegacyAuthorities(jwtUtil.extractLegacyAuthorities(rawClaims), authorities);

        UserPrincipal principal = new UserPrincipal(jwtClaims, List.copyOf(authorities));
        return new JwtAuthenticationToken(principal, jwtClaims, rawToken, List.copyOf(authorities));
    }

    private void mapRoles(List<String> roles, Set<GrantedAuthority> authorities) {
        for (String role : roles) {
            String normalized = role.trim();
            if (!StringUtils.hasText(normalized)) {
                continue;
            }
            if (!normalized.toUpperCase(Locale.ROOT).startsWith(SecurityConstants.ROLE_PREFIX)) {
                normalized = SecurityConstants.ROLE_PREFIX + normalized;
            }
            authorities.add(new SimpleGrantedAuthority(normalized.toUpperCase(Locale.ROOT)));
        }
    }

    private void mapPermissions(List<String> permissions, Set<GrantedAuthority> authorities) {
        for (String permission : permissions) {
            if (!StringUtils.hasText(permission)) {
                continue;
            }
            String normalized = permission.trim();
            if (properties.isStripPermissionPrefix()
                    && normalized.toUpperCase(Locale.ROOT).startsWith(properties.getPermissionPrefix())) {
                normalized = normalized.substring(properties.getPermissionPrefix().length());
            }
            authorities.add(new PermissionGrantedAuthority(normalized));
        }
    }

    private void mapLegacyAuthorities(List<String> legacyAuthorities, Set<GrantedAuthority> authorities) {
        for (String authority : legacyAuthorities) {
            if (!StringUtils.hasText(authority)) {
                continue;
            }
            String normalized = authority.trim();
            if (normalized.toUpperCase(Locale.ROOT).startsWith(SecurityConstants.ROLE_PREFIX)) {
                authorities.add(new SimpleGrantedAuthority(normalized.toUpperCase(Locale.ROOT)));
            } else if (normalized.toUpperCase(Locale.ROOT).startsWith(properties.getPermissionPrefix())) {
                String permission = properties.isStripPermissionPrefix()
                        ? normalized.substring(properties.getPermissionPrefix().length())
                        : normalized;
                authorities.add(new PermissionGrantedAuthority(permission));
            } else {
                authorities.add(new PermissionGrantedAuthority(normalized));
            }
        }
    }
}
