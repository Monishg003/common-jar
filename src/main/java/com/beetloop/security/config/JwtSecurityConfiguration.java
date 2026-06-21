package com.beetloop.security.config;

import com.beetloop.security.authorization.PublicEndpointMatcher;
import com.beetloop.security.authorization.TenantAuthorizationEvaluator;
import com.beetloop.security.filter.JwtAuthenticationFilter;
import com.beetloop.security.filter.RequestContextCleanupFilter;
import com.beetloop.security.handler.JwtAccessDeniedHandler;
import com.beetloop.security.handler.JwtAuthenticationEntryPoint;
import com.beetloop.security.logging.MdcCorrelationFilter;
import com.beetloop.security.provider.JwtAuthenticationProvider;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import org.springframework.security.access.expression.method.MethodSecurityExpressionHandler;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.util.List;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity(prePostEnabled = true)
public class JwtSecurityConfiguration {

    @Bean
    public AuthenticationManager authenticationManager(JwtAuthenticationProvider jwtAuthenticationProvider) {
        return new ProviderManager(List.of(jwtAuthenticationProvider));
    }

    @Bean
    public MethodSecurityExpressionHandler methodSecurityExpressionHandler(
            TenantAuthorizationEvaluator tenantAuthorizationEvaluator) {
        DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
        handler.setPermissionEvaluator(tenantAuthorizationEvaluator);
        return handler;
    }

    @Bean
    public SecurityFilterChain jwtSecurityFilterChain(
            HttpSecurity http,
            PublicEndpointMatcher publicEndpointMatcher,
            JwtAuthenticationEntryPoint authenticationEntryPoint,
            JwtAccessDeniedHandler accessDeniedHandler,
            MdcCorrelationFilter mdcCorrelationFilter,
            JwtAuthenticationFilter jwtAuthenticationFilter,
            RequestContextCleanupFilter requestContextCleanupFilter,
            JwtAuthenticationProvider jwtAuthenticationProvider) throws Exception {

        http
                .csrf(csrf -> csrf.disable())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .exceptionHandling(ex -> ex
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .authorizeHttpRequests(auth -> {
                    for (RequestMatcher matcher : publicEndpointMatcher.getMatchers()) {
                        auth.requestMatchers(matcher).permitAll();
                    }
                    auth.anyRequest().authenticated();
                })
                .authenticationProvider(jwtAuthenticationProvider);

        http.addFilterBefore(mdcCorrelationFilter, UsernamePasswordAuthenticationFilter.class);
        http.addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);
        http.addFilterBefore(requestContextCleanupFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }
}
