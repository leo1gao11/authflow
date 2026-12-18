package com.leogao.authflow;

import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class AuthFlowIntegrationTest extends IntegrationTestBase {

    @Test
    void registerLoginAndCallAProtectedEndpoint() throws Exception {
        String email = newEmail();
        UUID id = register(email);

        JsonNode tokens = login(email, PASSWORD);
        assertThat(tokens.get("tokenType").asText()).isEqualTo("Bearer");
        assertThat(tokens.get("expiresIn").asLong()).isEqualTo(900);

        mvc.perform(get("/api/me").header(HttpHeaders.AUTHORIZATION, bearer(tokens)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(id.toString()))
                .andExpect(jsonPath("$.roles[0]").value("USER"));
    }

    @Test
    void protectedEndpointsRejectMissingOrForgedTokens() throws Exception {
        mvc.perform(get("/api/me")).andExpect(status().isUnauthorized());
        mvc.perform(get("/api/me").header(HttpHeaders.AUTHORIZATION, "Bearer not.a.jwt"))
                .andExpect(status().isUnauthorized());

        // A real token with one character of the payload changed: the signature no longer matches.
        String token = login(ADMIN_EMAIL, ADMIN_PASSWORD).get("accessToken").asText();
        String[] parts = token.split("\\.");
        String tampered = parts[0] + "." + parts[1].substring(0, parts[1].length() - 2) + "AA." + parts[2];
        mvc.perform(get("/api/me").header(HttpHeaders.AUTHORIZATION, "Bearer " + tampered))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void duplicateEmailIsRejected() throws Exception {
        String email = newEmail();
        register(email);

        postJson("/api/auth/register", Map.of("email", email.toUpperCase(), "password", PASSWORD, "displayName", "X"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EMAIL_TAKEN"));
    }

    @Test
    void wrongPasswordAndUnknownEmailLookTheSame() throws Exception {
        String email = newEmail();
        register(email);

        postJson("/api/auth/login", Map.of("email", email, "password", "wrong-password"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
        postJson("/api/auth/login", Map.of("email", newEmail(), "password", "wrong-password"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }

    @Test
    void accountIsLockedAfterRepeatedFailures() throws Exception {
        String email = newEmail();
        register(email);

        for (int i = 0; i < 5; i++) {
            postJson("/api/auth/login", Map.of("email", email, "password", "wrong-" + i))
                    .andExpect(status().isUnauthorized());
        }

        // Even the right password is refused while the lock lasts.
        postJson("/api/auth/login", Map.of("email", email, "password", PASSWORD))
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.code").value("ACCOUNT_LOCKED"));
    }

    @Test
    void userCannotReachAdminEndpointsButAdminCan() throws Exception {
        String email = newEmail();
        register(email);
        JsonNode user = login(email, PASSWORD);
        JsonNode admin = login(ADMIN_EMAIL, ADMIN_PASSWORD);

        mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(user)))
                .andExpect(status().isForbidden());
        mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(admin)))
                .andExpect(status().isOk());
    }

    @Test
    void refreshRotatesTheToken() throws Exception {
        String email = newEmail();
        register(email);
        JsonNode first = login(email, PASSWORD);

        JsonNode second = refresh(first.get("refreshToken").asText());

        assertThat(second.get("refreshToken").asText()).isNotEqualTo(first.get("refreshToken").asText());
        assertThat(second.get("accessToken").asText()).isNotEqualTo(first.get("accessToken").asText());
        mvc.perform(get("/api/me").header(HttpHeaders.AUTHORIZATION, bearer(second))).andExpect(status().isOk());
        // and the new one can be rotated again
        refresh(second.get("refreshToken").asText());
    }

    @Test
    void reusingAnOldRefreshTokenRevokesTheWholeFamily() throws Exception {
        String email = newEmail();
        register(email);
        JsonNode first = login(email, PASSWORD);
        JsonNode second = refresh(first.get("refreshToken").asText());

        // Someone replays the first (already rotated) token, e.g. after stealing it.
        postJson("/api/auth/refresh", Map.of("refreshToken", first.get("refreshToken").asText()))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("REFRESH_TOKEN_REUSED"));

        // The legitimate latest token was revoked too: everyone in this session must log in again.
        postJson("/api/auth/refresh", Map.of("refreshToken", second.get("refreshToken").asText()))
                .andExpect(status().isUnauthorized());

        // Other sessions of the same user are unaffected.
        refresh(login(email, PASSWORD).get("refreshToken").asText());
    }

    @Test
    void logoutRevokesTheSession() throws Exception {
        String email = newEmail();
        register(email);
        JsonNode tokens = login(email, PASSWORD);

        postJson("/api/auth/logout", Map.of("refreshToken", tokens.get("refreshToken").asText()))
                .andExpect(status().isNoContent());

        postJson("/api/auth/refresh", Map.of("refreshToken", tokens.get("refreshToken").asText()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void garbageRefreshTokenIsRejected() throws Exception {
        postJson("/api/auth/refresh", Map.of("refreshToken", "made-up"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_REFRESH_TOKEN"));
    }

    @Test
    void roleChangeTakesEffectAtTheNextRefresh() throws Exception {
        String email = newEmail();
        UUID id = register(email);
        JsonNode user = login(email, PASSWORD);
        JsonNode admin = login(ADMIN_EMAIL, ADMIN_PASSWORD);

        mvc.perform(put("/api/admin/users/{id}/roles", id).header(HttpHeaders.AUTHORIZATION, bearer(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("roles", List.of("USER", "ADMIN")))))
                .andExpect(status().isOk());

        // The old access token still carries the old roles...
        mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(user)))
                .andExpect(status().isForbidden());
        // ...the refreshed one has the new ones.
        JsonNode refreshed = refresh(user.get("refreshToken").asText());
        mvc.perform(get("/api/admin/users").header(HttpHeaders.AUTHORIZATION, bearer(refreshed)))
                .andExpect(status().isOk());
    }

    @Test
    void adminCannotDemoteThemselves() throws Exception {
        JsonNode admin = login(ADMIN_EMAIL, ADMIN_PASSWORD);
        String adminId = json(mvc.perform(get("/api/me").header(HttpHeaders.AUTHORIZATION, bearer(admin))))
                .get("id").asText();

        mvc.perform(put("/api/admin/users/{id}/roles", adminId).header(HttpHeaders.AUTHORIZATION, bearer(admin))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("roles", List.of("USER")))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("CANNOT_DEMOTE_SELF"));
    }

    @Test
    void disabledUserCanNeitherLogInNorRefresh() throws Exception {
        String email = newEmail();
        UUID id = register(email);
        JsonNode user = login(email, PASSWORD);
        JsonNode admin = login(ADMIN_EMAIL, ADMIN_PASSWORD);

        mvc.perform(post("/api/admin/users/{id}/disable", id).header(HttpHeaders.AUTHORIZATION, bearer(admin)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));

        postJson("/api/auth/refresh", Map.of("refreshToken", user.get("refreshToken").asText()))
                .andExpect(status().isUnauthorized());
        postJson("/api/auth/login", Map.of("email", email, "password", PASSWORD))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("ACCOUNT_DISABLED"));
    }

    @Test
    void changingThePasswordSignsOutOtherSessions() throws Exception {
        String email = newEmail();
        register(email);
        JsonNode laptop = login(email, PASSWORD);
        JsonNode phone = login(email, PASSWORD);

        mvc.perform(put("/api/me/password").header(HttpHeaders.AUTHORIZATION, bearer(laptop))
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of(
                                "currentPassword", PASSWORD, "newPassword", "a-brand-new-password"))))
                .andExpect(status().isNoContent());

        postJson("/api/auth/refresh", Map.of("refreshToken", phone.get("refreshToken").asText()))
                .andExpect(status().isUnauthorized());
        login(email, "a-brand-new-password");
    }

    @Test
    void accessTokensCanBeVerifiedWithThePublishedJwks() throws Exception {
        String jwks = mvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].d").doesNotExist()) // private part never exposed
                .andReturn().getResponse().getContentAsString();

        RSAKey key = (RSAKey) JWKSet.parse(jwks).getKeys().get(0);
        String token = login(ADMIN_EMAIL, ADMIN_PASSWORD).get("accessToken").asText();
        Jwt jwt = NimbusJwtDecoder.withPublicKey(key.toRSAPublicKey()).build().decode(token);

        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("ADMIN", "USER");
        assertThat(jwt.getHeaders().get("kid")).isEqualTo(key.getKeyID());
        assertThat(jwt.getId()).isNotBlank();
    }
}
