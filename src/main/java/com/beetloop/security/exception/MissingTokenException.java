package com.beetloop.security.exception;

public class MissingTokenException extends SecurityLibraryException {

    public MissingTokenException(String message) {
        super(message);
    }
}
