# commons-security-library

Production-grade JWT security starter for Beetloop Spring Boot 3.x microservices.

## Features

- Stateless JWT authentication (HMAC, RSA, JWKS)
- Signature, expiration, issuer, audience, and token-type validation
- Role and permission mapping to Spring Security authorities
- `@PreAuthorize` method security (`hasRole`, `hasAuthority`, `hasAnyRole`, `hasAnyAuthority`)
- Request-scoped user context via `ApplicationContextHolder`
- Public endpoint bypass configuration
- Feign token propagation (optional)
- `X-UserId` header injection and downstream propagation
- Kafka context helper (optional)
- Correlation/trace MDC support
- Standardized 401/403 JSON error responses

## Quick start

### Maven

```xml
<dependency>
  <groupId>com.beetloop</groupId>
  <artifactId>commons-security-library</artifactId>
  <version>1.0.0-SNAPSHOT</version>
</dependency>
```

### GitHub Packages (CI publish)

Pushes to `main` run [`.github/workflows/ci.yml`](.github/workflows/ci.yml), which publishes:

`com.beetloop:commons-security-library:1.0.0-SNAPSHOT` →  
`https://maven.pkg.github.com/Beetloop-Global-Solutions-Pvt-Ltd/commons-security-library`

Consumers (e.g. `adminbebeetloop`) add the repository and authenticate:

```xml
<repositories>
  <repository>
    <id>github</id>
    <url>https://maven.pkg.github.com/Beetloop-Global-Solutions-Pvt-Ltd/commons-security-library</url>
    <snapshots><enabled>true</enabled></snapshots>
  </repository>
</repositories>
```

Local `~/.m2/settings.xml` server `id` must be `github` with your GitHub username and a PAT (`read:packages`).

#### CI publish fails with 401 Unauthorized

1. **Repository settings** (required):  
   `Settings` → `Actions` → `General` → **Workflow permissions** → select **Read and write permissions**, then Save.

2. **Organization** (if applicable): allow Actions to publish packages for this repository.

3. Re-run the workflow on `main` after saving settings.

4. Optional fallback: add a repo secret `MAVEN_PACKAGES_TOKEN` (classic PAT with `write:packages`) and replace the publish step password with that secret if `GITHUB_TOKEN` is restricted by org policy.

### Configuration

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

After JWT validation, the library injects `X-UserId` on the incoming request so controllers can use `@RequestHeader("X-UserId")`. The same header is propagated on outgoing Feign calls when `FeignTokenPropagationInterceptor` is registered.

See [application-security-example.yml](src/main/resources/application-security-example.yml) for the full reference.

## Authority mapping

JWT:

```json
{
  "roles": ["ADMIN"],
  "permissions": ["RFP_CREATE", "RFP_READ"]
}
```

Spring authorities:

- `ROLE_ADMIN`
- `RFP_CREATE`
- `RFP_READ`

Legacy auth-service `authorities` claim is also supported.

## Controller example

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
        return ResponseEntity.ok(service.find(id, userId));
    }
}
```

## Application context API

```java
ApplicationContextHolder.getCurrentUser();
ApplicationContextHolder.getUserId();
ApplicationContextHolder.getTenantId();
ApplicationContextHolder.getRoles();
ApplicationContextHolder.getPermissions();
ApplicationContextHolder.getCorrelationId();

SecurityContextUtil.hasRole("ADMIN");
SecurityContextUtil.hasPermission("RFP_CREATE");
SecurityContextUtil.requireTenantMatch(tenantId);
```

## Tenant authorization (SpEL)

```java
@PreAuthorize("hasPermission(#tenantId, 'TENANT', 'ACCESS')")
@GetMapping("/tenants/{tenantId}/data")
public ResponseEntity<?> getTenantData(@PathVariable String tenantId) { ... }
```

## Request lifecycle

```mermaid
sequenceDiagram
    participant Client
    participant MdcFilter as MdcCorrelationFilter
    participant JwtFilter as JwtAuthenticationFilter
    participant Decoder as JwtDecoderService
    participant Validator as JwtTokenValidator
    participant Converter as JwtAuthenticationConverter
    participant Security as SecurityContextHolder
    participant Controller

    Client->>MdcFilter: HTTP request + Bearer token
    MdcFilter->>JwtFilter: correlationId in MDC
    JwtFilter->>Decoder: verify signature
    JwtFilter->>Validator: iss/aud/exp/tokenType
    JwtFilter->>Converter: map roles and permissions
    Converter->>Security: set Authentication
    JwtFilter->>Controller: @PreAuthorize checks
    Controller-->>Client: response
```

## Coexistence note

This library **coexists** as a separate artifact from `beetloop-authorization-spring-boot-starter`.
Do not add both to the same service — use only one JWT filter stack.

| Library | Verification | Use when |
|---------|--------------|----------|
| `commons-security-library` | Full JWT validation | New/production services |
| `beetloop-authorization-spring-boot-starter` | Payload-only parsing | Legacy/trusted-gateway paths |

## Feign propagation

Register the auto-configured `FeignTokenPropagationInterceptor` as a Feign bean. It forwards `Authorization`, correlation/trace headers, and `X-UserId`:

```java
@Bean
RequestInterceptor feignTokenPropagation(FeignTokenPropagationInterceptor interceptor) {
    return interceptor;
}
```

Downstream controllers can read the caller's user id:

```java
@GetMapping("/example")
public ResponseEntity<?> example(@RequestHeader("X-UserId") String userId) { ... }
```

## Build

```bash
mvn clean test
mvn clean install
```

## Documentation

- [Microservice integration guide](docs/integration-microservice.md)
- [Postman collection](docs/postman/commons-security.postman_collection.json)
