package com.beetloop.security.autoconfigure;

import com.beetloop.security.authorization.JwtAuthorizationManager;
import com.beetloop.security.authorization.PublicEndpointMatcher;
import com.beetloop.security.authorization.TenantAuthorizationEvaluator;
import com.beetloop.security.config.JwtSecurityConfiguration;
import com.beetloop.security.config.SecurityWebMvcConfiguration;
import com.beetloop.security.converter.JwtAuthenticationConverter;
import com.beetloop.security.filter.JwtAuthenticationFilter;
import com.beetloop.security.filter.RequestContextCleanupFilter;
import com.beetloop.security.handler.JwtAccessDeniedHandler;
import com.beetloop.security.handler.JwtAuthenticationEntryPoint;
import com.beetloop.security.handler.SecurityErrorWriter;
import com.beetloop.security.handler.SecurityExceptionHandler;
import com.beetloop.security.interceptor.FeignTokenPropagationInterceptor;
import com.beetloop.security.interceptor.RequestContextInterceptor;
import com.beetloop.security.logging.MdcCorrelationFilter;
import com.beetloop.security.logging.SecurityAuditLogger;
import com.beetloop.security.propagation.KafkaSecurityContextHelper;
import com.beetloop.security.propagation.SecurityContextPropagator;
import com.beetloop.security.propagation.SecurityContextTaskDecorator;
import com.beetloop.security.properties.JwtProperties;
import com.beetloop.security.provider.JwtAuthenticationProvider;
import com.beetloop.security.resolver.TokenResolver;
import com.beetloop.security.rolepermission.enricher.JwtClaimsPermissionEnricher;
import com.beetloop.security.service.JwtDecoderService;
import com.beetloop.security.util.JwtUtil;
import com.beetloop.security.validator.JwtClaimExtractor;
import com.beetloop.security.validator.JwtTokenValidator;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import feign.RequestInterceptor;

@AutoConfiguration
@ConditionalOnProperty(prefix = "security.jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(JwtProperties.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@Import({JwtSecurityConfiguration.class, SecurityWebMvcConfiguration.class})
public class SecurityAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public JwtDecoderService jwtDecoderService(JwtProperties properties) {
        return new JwtDecoderService(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtClaimExtractor jwtClaimExtractor() {
        return new JwtClaimExtractor();
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtTokenValidator jwtTokenValidator(JwtProperties properties) {
        return new JwtTokenValidator(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public TokenResolver tokenResolver(JwtProperties properties) {
        return new TokenResolver(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtUtil jwtUtil(JwtDecoderService decoderService, JwtClaimExtractor claimExtractor) {
        return new JwtUtil(decoderService, claimExtractor);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtAuthenticationConverter jwtAuthenticationConverter(
            JwtProperties properties,
            JwtUtil jwtUtil,
            JwtDecoderService decoderService) {
        return new JwtAuthenticationConverter(properties, jwtUtil, decoderService);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtAuthenticationProvider jwtAuthenticationProvider() {
        return new JwtAuthenticationProvider();
    }

    @Bean
    @ConditionalOnMissingBean
    public PublicEndpointMatcher publicEndpointMatcher(JwtProperties properties) {
        return new PublicEndpointMatcher(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtAuthorizationManager jwtAuthorizationManager() {
        return new JwtAuthorizationManager();
    }

    @Bean
    @ConditionalOnMissingBean
    public TenantAuthorizationEvaluator tenantAuthorizationEvaluator() {
        return new TenantAuthorizationEvaluator();
    }

    @Bean
    @ConditionalOnMissingBean(ObjectMapper.class)
    public ObjectMapper securityObjectMapper() {
        ObjectMapper objectMapper = new ObjectMapper();
        objectMapper.registerModule(new JavaTimeModule());
        return objectMapper;
    }

    @Bean
    @ConditionalOnMissingBean
    public SecurityErrorWriter securityErrorWriter(ObjectMapper objectMapper) {
        return new SecurityErrorWriter(objectMapper);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtAuthenticationEntryPoint jwtAuthenticationEntryPoint(SecurityErrorWriter errorWriter) {
        return new JwtAuthenticationEntryPoint(errorWriter);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtAccessDeniedHandler jwtAccessDeniedHandler(SecurityErrorWriter errorWriter) {
        return new JwtAccessDeniedHandler(errorWriter);
    }

    @Bean
    @ConditionalOnMissingBean
    public SecurityAuditLogger securityAuditLogger() {
        return new SecurityAuditLogger();
    }

    @Bean
    @ConditionalOnMissingBean
    public MdcCorrelationFilter mdcCorrelationFilter(JwtProperties properties) {
        return new MdcCorrelationFilter(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtAuthenticationFilter jwtAuthenticationFilter(
            TokenResolver tokenResolver,
            JwtUtil jwtUtil,
            JwtTokenValidator tokenValidator,
            JwtAuthenticationConverter authenticationConverter,
            PublicEndpointMatcher publicEndpointMatcher,
            JwtAuthenticationEntryPoint authenticationEntryPoint,
            SecurityAuditLogger auditLogger,
            org.springframework.security.authentication.AuthenticationManager authenticationManager,
            JwtProperties jwtProperties,
            ObjectProvider<JwtClaimsPermissionEnricher> permissionEnricher) {
        return new JwtAuthenticationFilter(
                tokenResolver,
                jwtUtil,
                tokenValidator,
                authenticationConverter,
                publicEndpointMatcher,
                authenticationEntryPoint,
                auditLogger,
                authenticationManager,
                jwtProperties,
                permissionEnricher.getIfAvailable());
    }

    @Bean
    @ConditionalOnMissingBean
    public RequestContextCleanupFilter requestContextCleanupFilter() {
        return new RequestContextCleanupFilter();
    }

    @Bean
    @ConditionalOnMissingBean
    public RequestContextInterceptor requestContextInterceptor(JwtProperties properties) {
        return new RequestContextInterceptor(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    public SecurityContextPropagator securityContextPropagator() {
        return new SecurityContextPropagator();
    }

    @Bean
    @ConditionalOnMissingBean
    public SecurityContextTaskDecorator securityContextTaskDecorator() {
        return new SecurityContextTaskDecorator();
    }

    @Bean
    @ConditionalOnClass(name = "org.apache.kafka.clients.consumer.ConsumerRecord")
    @ConditionalOnMissingBean
    public KafkaSecurityContextHelper kafkaSecurityContextHelper(JwtProperties properties, JwtUtil jwtUtil) {
        return new KafkaSecurityContextHelper(properties, jwtUtil);
    }

    @Bean
    @ConditionalOnMissingBean
    public SecurityExceptionHandler securityExceptionHandler() {
        return new SecurityExceptionHandler();
    }

    @Bean
    @ConditionalOnClass(RequestInterceptor.class)
    @ConditionalOnMissingBean
    public FeignTokenPropagationInterceptor feignTokenPropagationInterceptor(JwtProperties properties) {
        return new FeignTokenPropagationInterceptor(properties);
    }
}
