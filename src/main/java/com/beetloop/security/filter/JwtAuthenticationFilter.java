package com.beetloop.security.filter;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import com.beetloop.security.authorization.PublicEndpointMatcher;
import com.beetloop.security.constants.SecurityConstants;
import com.beetloop.security.context.JwtContext;
import com.beetloop.security.context.ThreadLocalRequestContext;
import com.beetloop.security.converter.JwtAuthenticationConverter;
import com.beetloop.security.exception.SecurityLibraryException;
import com.beetloop.security.handler.JwtAuthenticationEntryPoint;
import com.beetloop.security.logging.SecurityAuditLogger;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import com.beetloop.security.resolver.TokenResolver;
import com.beetloop.security.rolepermission.context.AuthorizationContextHolder;
import com.beetloop.security.rolepermission.enricher.JwtClaimsPermissionEnricher;
import com.beetloop.security.util.JwtUtil;
import com.beetloop.security.validator.JwtTokenValidator;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final TokenResolver tokenResolver;
    private final JwtUtil jwtUtil;
    private final JwtTokenValidator tokenValidator;
    private final JwtAuthenticationConverter authenticationConverter;
    private final PublicEndpointMatcher publicEndpointMatcher;
    private final JwtAuthenticationEntryPoint authenticationEntryPoint;
    private final SecurityAuditLogger auditLogger;
    private final AuthenticationManager authenticationManager;
    private final JwtProperties jwtProperties;
    private final JwtClaimsPermissionEnricher permissionEnricher;

    public JwtAuthenticationFilter(
            TokenResolver tokenResolver,
            JwtUtil jwtUtil,
            JwtTokenValidator tokenValidator,
            JwtAuthenticationConverter authenticationConverter,
            PublicEndpointMatcher publicEndpointMatcher,
            JwtAuthenticationEntryPoint authenticationEntryPoint,
            SecurityAuditLogger auditLogger,
            AuthenticationManager authenticationManager,
            JwtProperties jwtProperties,
            JwtClaimsPermissionEnricher permissionEnricher) {
        this.tokenResolver = tokenResolver;
        this.jwtUtil = jwtUtil;
        this.tokenValidator = tokenValidator;
        this.authenticationConverter = authenticationConverter;
        this.publicEndpointMatcher = publicEndpointMatcher;
        this.authenticationEntryPoint = authenticationEntryPoint;
        this.auditLogger = auditLogger;
        this.authenticationManager = authenticationManager;
        this.jwtProperties = jwtProperties;
        this.permissionEnricher = permissionEnricher;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {

        if (publicEndpointMatcher.matches(request)) {
            filterChain.doFilter(request, response);
            return;
        }

        String correlationId = String.valueOf(
                request.getAttribute(SecurityConstants.REQUEST_ATTR_CORRELATION_ID));
        String traceId = String.valueOf(request.getAttribute(SecurityConstants.REQUEST_ATTR_TRACE_ID));

        try {
            String token = tokenResolver.resolve(request);
            AuthorizationContextHolder.setBearerToken(jwtProperties.getPrefix() + token);

            JwtClaims claims = jwtUtil.parseClaims(token);
            tokenValidator.validate(claims);
            if (permissionEnricher != null) {
                claims = permissionEnricher.enrich(claims, token);
            }

            JwtAuthenticationToken authentication = authenticationConverter.convert(claims, token);
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
            authentication = (JwtAuthenticationToken) authenticationManager.authenticate(authentication);

            SecurityContextHolder.getContext().setAuthentication(authentication);
            ThreadLocalRequestContext.set(JwtContext.builder()
                    .claims(claims)
                    .rawToken(token)
                    .correlationId(correlationId)
                    .traceId(traceId)
                    .build());

            if (claims.userId() != null) {
                MDC.put(SecurityConstants.MDC_USER_ID, claims.userId());
            }
            if (claims.tenantId() != null) {
                MDC.put(SecurityConstants.MDC_TENANT_ID, claims.tenantId());
            }

            auditLogger.authenticationSuccess(claims.userId(), claims.tenantId(),
                    request.getRequestURI(), correlationId);
            HttpServletRequest requestToUse = request;
            if (StringUtils.hasText(claims.userId())) {
                requestToUse = new UserIdHeaderRequestWrapper(
                        request, jwtProperties.getUserIdHeader(), claims.userId());
            }
            filterChain.doFilter(requestToUse, response);
        } catch (SecurityLibraryException ex) {
            auditLogger.authenticationFailure(request.getRequestURI(), ex.getMessage(), correlationId);
            request.setAttribute(SecurityLibraryException.class.getName(), ex);
            SecurityContextHolder.clearContext();
            authenticationEntryPoint.commence(request, response,
                    new org.springframework.security.authentication.InsufficientAuthenticationException(ex.getMessage(), ex));
        } catch (Exception ex) {
            auditLogger.authenticationFailure(request.getRequestURI(), ex.getMessage(), correlationId);
            SecurityContextHolder.clearContext();
            authenticationEntryPoint.commence(request, response,
                    new org.springframework.security.authentication.InsufficientAuthenticationException("Authentication failed", ex));
        } finally {
            AuthorizationContextHolder.clear();
            ThreadLocalRequestContext.clear();
            SecurityContextHolder.clearContext();
        }
    }
}
