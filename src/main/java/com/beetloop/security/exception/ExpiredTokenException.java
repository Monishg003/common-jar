package com.beetloop.security.exception;

public class ExpiredTokenException extends SecurityLibraryException {

    public ExpiredTokenException(String message) {
        super(message);
    }
}
