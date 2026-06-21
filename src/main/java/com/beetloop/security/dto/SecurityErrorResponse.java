package com.beetloop.security.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record SecurityErrorResponse(
        Instant timestamp,
        int status,
        String error,
        String message,
        String path
) {

    public static SecurityErrorResponse of(int status, String error, String message, String path) {
        return new SecurityErrorResponse(Instant.now(), status, error, message, path);
    }
}
