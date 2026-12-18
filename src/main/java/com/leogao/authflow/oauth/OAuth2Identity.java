package com.leogao.authflow.oauth;

import java.util.Map;
import java.util.Objects;

/**
 * Provider-neutral view of a social login. {@code emailVerified} matters: only an email the
 * provider vouches for may be used to attach the login to an existing account.
 */
public record OAuth2Identity(String provider, String providerUserId, String email, boolean emailVerified,
                             String displayName) {

    public static OAuth2Identity from(String provider, Map<String, Object> a) {
        return switch (provider) {
            case "github" -> new OAuth2Identity("github",
                    String.valueOf(Objects.requireNonNull(a.get("id"), "GitHub user without id")),
                    (String) a.get("email"),
                    // GitHub's profile email carries no verified flag; treat it as unverified.
                    false,
                    firstNonBlank((String) a.get("name"), (String) a.get("login"), "GitHub user"));
            case "google" -> new OAuth2Identity("google",
                    (String) Objects.requireNonNull(a.get("sub"), "Google user without sub"),
                    (String) a.get("email"),
                    Boolean.TRUE.equals(a.get("email_verified")),
                    firstNonBlank((String) a.get("name"), (String) a.get("email"), "Google user"));
            default -> throw new IllegalArgumentException("Unsupported provider: " + provider);
        };
    }

    private static String firstNonBlank(String... values) {
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v.length() > 100 ? v.substring(0, 100) : v;
            }
        }
        throw new IllegalStateException("unreachable");
    }
}
