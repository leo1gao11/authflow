package com.leogao.authflow.auth;

import com.leogao.authflow.oauth.SocialLoginService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
public class AuthController {

    private final AuthService auth;
    private final SocialLoginService socialLogin;

    public AuthController(AuthService auth, SocialLoginService socialLogin) {
        this.auth = auth;
        this.socialLogin = socialLogin;
    }

    @PostMapping("/api/auth/register")
    @ResponseStatus(HttpStatus.CREATED)
    public AuthDtos.UserResponse register(@Valid @RequestBody AuthDtos.RegisterRequest request) {
        return auth.describe(auth.register(request).getId());
    }

    @PostMapping("/api/auth/login")
    public AuthDtos.TokenResponse login(@Valid @RequestBody AuthDtos.LoginRequest request) {
        return auth.login(request);
    }

    @PostMapping("/api/auth/refresh")
    public AuthDtos.TokenResponse refresh(@Valid @RequestBody AuthDtos.RefreshRequest request) {
        return auth.refresh(request.refreshToken());
    }

    @PostMapping("/api/auth/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@Valid @RequestBody AuthDtos.RefreshRequest request) {
        auth.logout(request.refreshToken());
    }

    /** Second half of social login: the front end trades the one-time code for tokens. */
    @PostMapping("/api/auth/oauth2/exchange")
    public AuthDtos.TokenResponse exchange(@Valid @RequestBody AuthDtos.CodeExchangeRequest request) {
        return auth.issueTokens(socialLogin.redeem(request.code()));
    }

    @GetMapping("/api/me")
    public AuthDtos.UserResponse me(@AuthenticationPrincipal Jwt jwt) {
        return auth.describe(UUID.fromString(jwt.getSubject()));
    }

    @PutMapping("/api/me/password")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void changePassword(@AuthenticationPrincipal Jwt jwt,
                               @Valid @RequestBody AuthDtos.ChangePasswordRequest request) {
        auth.changePassword(UUID.fromString(jwt.getSubject()), request);
    }
}
