# Microservice Integration Guide

## 1. Add dependency

```xml
<dependency>
  <groupId>com.beetloop</groupId>
  <artifactId>commons-security-library</artifactId>
  <version>1.0.0-SNAPSHOT</version>
</dependency>
```

## 2. Configure JWT

```yaml
security:
  jwt:
    enabled: true
    mode: hmac
    secret: ${JWT_SECRET}
    issuer: beetloop-auth
    audience: beetloop-api
    public-endpoints:
      - /actuator/health
      - /api/public/**
    user-id-header: X-UserId
```

## 3. Use method security

```java
@RestController
@RequestMapping("/api/v1/rfps")
public class RfpController {

    @PreAuthorize("hasRole('ADMIN')")
    @PostMapping
    public ResponseEntity<Void> createRfp() {
        return ResponseEntity.ok().build();
    }

    @PreAuthorize("hasAuthority('RFP_READ')")
    @GetMapping("/{id}")
    public ResponseEntity<RfpResponse> getRfp(@PathVariable String id) {
        String userId = ApplicationContextHolder.getUserId();
        return ResponseEntity.ok(new RfpResponse(id, userId));
    }
}
```

## 4. Access user context

```java
String userId = ApplicationContextHolder.getUserId();
String tenantId = ApplicationContextHolder.getTenantId();
List<String> roles = ApplicationContextHolder.getRoles();

// Or use AuthContext for required user id and claim-role checks:
String requiredUserId = AuthContext.requireUserId();
boolean isBuyer = AuthContext.hasAnyRole("BUYER");
```

Or read the validated user id from the request header (injected after JWT validation):

```java
@GetMapping("/example")
public ResponseEntity<?> example(@RequestHeader("X-UserId") String userId) {
    return ResponseEntity.ok(userId);
}
```

## 5. Feign token propagation

Register the auto-configured `FeignTokenPropagationInterceptor` as a Feign bean. It propagates `Authorization`, correlation/trace headers, and `X-UserId` to downstream services:

```java
@Configuration
public class FeignConfig {
    @Bean
    public RequestInterceptor feignTokenPropagationInterceptor(
            FeignTokenPropagationInterceptor interceptor) {
        return interceptor;
    }
}
```

## 6. Coexistence with legacy starter

Do **not** use `beetloop-authorization-spring-boot-starter` together with this library.
Remove the legacy starter dependency to avoid duplicate JWT filters.
