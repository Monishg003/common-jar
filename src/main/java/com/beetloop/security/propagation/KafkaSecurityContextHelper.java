package com.beetloop.security.propagation;

import com.beetloop.security.context.JwtContext;
import com.beetloop.security.context.ThreadLocalRequestContext;
import com.beetloop.security.model.JwtClaims;
import com.beetloop.security.properties.JwtProperties;
import com.beetloop.security.util.JwtUtil;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.util.StringUtils;

public class KafkaSecurityContextHelper {

    private final JwtProperties properties;
    private final JwtUtil jwtUtil;

    public KafkaSecurityContextHelper(JwtProperties properties, JwtUtil jwtUtil) {
        this.properties = properties;
        this.jwtUtil = jwtUtil;
    }

    public JwtContext buildContextFromRecord(ConsumerRecord<?, ?> record) {
        String token = extractToken(record);
        String correlationId = header(record, properties.getCorrelationHeader());
        String traceId = header(record, properties.getTraceHeader());

        JwtClaims claims = null;
        if (StringUtils.hasText(token)) {
            claims = jwtUtil.parseClaims(token);
        } else {
            String userId = header(record, properties.getUserIdHeader());
            if (StringUtils.hasText(userId)) {
                claims = new JwtClaims(userId, userId, null, null, null, null, null, null, null,
                        null, null, null, null, null, null);
            }
        }

        return JwtContext.builder()
                .claims(claims)
                .rawToken(token)
                .correlationId(correlationId)
                .traceId(traceId)
                .build();
    }

    public void applyContext(JwtContext context) {
        ThreadLocalRequestContext.set(context);
    }

    public void clearContext() {
        ThreadLocalRequestContext.clear();
    }

    private String extractToken(ConsumerRecord<?, ?> record) {
        String authHeader = header(record, properties.getHeader());
        if (!StringUtils.hasText(authHeader)) {
            return null;
        }
        String prefix = properties.getPrefix();
        String token = authHeader.trim();
        if (StringUtils.hasText(prefix) && token.regionMatches(true, 0, prefix, 0, prefix.length())) {
            return token.substring(prefix.length()).trim();
        }
        return token;
    }

    private String header(ConsumerRecord<?, ?> record, String name) {
        var kafkaHeader = record.headers().lastHeader(name);
        if (kafkaHeader == null || kafkaHeader.value() == null) {
            return null;
        }
        return new String(kafkaHeader.value());
    }
}
