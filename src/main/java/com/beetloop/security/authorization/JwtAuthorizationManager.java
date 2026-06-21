package com.beetloop.security.authorization;

import com.beetloop.security.authentication.JwtAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;

import java.util.function.Supplier;

public class JwtAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

  @Override
  public AuthorizationDecision authorize(Supplier<? extends Authentication> authentication,
      RequestAuthorizationContext context) {
    Authentication auth = authentication.get();
    if (auth == null || !auth.isAuthenticated()) {
      return new AuthorizationDecision(false);
    }
    if (auth instanceof JwtAuthenticationToken) {
      return new AuthorizationDecision(true);
    }
    return new AuthorizationDecision(auth.isAuthenticated());
  }
}
