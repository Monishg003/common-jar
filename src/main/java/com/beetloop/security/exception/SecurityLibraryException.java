package com.beetloop.security.exception;

public abstract class SecurityLibraryException extends RuntimeException {

    protected SecurityLibraryException(String message) {
        super(message);
    }

    protected SecurityLibraryException(String message, Throwable cause) {
        super(message, cause);
    }
}
