package com.leogao.authflow.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;

@ConfigurationProperties(prefix = "authflow")
public record AuthFlowProperties(Jwt jwt, Login login, OAuth2 oauth2, BootstrapAdmin bootstrapAdmin) {

    public record Jwt(String issuer, Duration accessTokenTtl, Duration refreshTokenTtl, String privateKeyPem) {
    }

    public record Login(int maxFailedAttempts, Duration lockDuration) {
    }

    public record OAuth2(String redirectUri, Duration codeTtl) {
    }

    public record BootstrapAdmin(String email, String password) {
    }
}
