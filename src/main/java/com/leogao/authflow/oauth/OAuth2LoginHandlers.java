package com.leogao.authflow.oauth;

import com.leogao.authflow.config.AuthFlowProperties;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;

/**
 * End of the provider redirect dance. Spring Security has already exchanged the provider's code,
 * checked {@code state} (CSRF) and loaded the user profile; we map it to our user and send the
 * browser back to the single configured front-end URL with a one-time code.
 */
@Component
public class OAuth2LoginHandlers implements AuthenticationSuccessHandler, AuthenticationFailureHandler {

    private static final Logger log = LoggerFactory.getLogger(OAuth2LoginHandlers.class);

    private final SocialLoginService socialLogin;
    private final String redirectUri;

    public OAuth2LoginHandlers(SocialLoginService socialLogin, AuthFlowProperties props) {
        this.socialLogin = socialLogin;
        this.redirectUri = props.oauth2().redirectUri();
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException {
        var token = (OAuth2AuthenticationToken) authentication;
        String target;
        try {
            OAuth2Identity identity = OAuth2Identity.from(token.getAuthorizedClientRegistrationId(),
                    token.getPrincipal().getAttributes());
            String code = socialLogin.loginAndIssueCode(identity);
            target = UriComponentsBuilder.fromUriString(redirectUri).queryParam("code", code).build().toUriString();
        } catch (DisabledException e) {
            target = errorTarget("account_disabled");
        }
        endSession(request); // the session only existed for the provider round-trip
        response.sendRedirect(target);
    }

    @Override
    public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                        AuthenticationException exception) throws IOException {
        log.info("Social login failed: {}", exception.getMessage());
        endSession(request);
        response.sendRedirect(errorTarget("oauth2_failed"));
    }

    private String errorTarget(String error) {
        return UriComponentsBuilder.fromUriString(redirectUri).queryParam("error", error).build().toUriString();
    }

    private static void endSession(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
    }
}
