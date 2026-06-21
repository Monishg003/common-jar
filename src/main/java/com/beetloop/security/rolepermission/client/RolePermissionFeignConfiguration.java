package com.beetloop.security.rolepermission.client;

import com.beetloop.security.rolepermission.context.AuthorizationContextHolder;
import feign.RequestInterceptor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class RolePermissionFeignConfiguration {

    @Bean
    public RequestInterceptor rolePermissionAuthorizationInterceptor() {
        return template -> {
            String bearerToken = AuthorizationContextHolder.getBearerToken();
            if (bearerToken != null && !bearerToken.isBlank()) {
                template.header("Authorization", bearerToken);
            }
        };
    }
}
