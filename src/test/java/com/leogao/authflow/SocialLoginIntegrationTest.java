package com.leogao.authflow;

import com.fasterxml.jackson.databind.JsonNode;
import com.leogao.authflow.oauth.OAuth2LoginHandlers;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The provider round-trip itself (redirect to GitHub/Google, code exchange, user-info call) is
 * Spring Security's job. These tests cover the start of the flow and everything after the
 * provider has authenticated the user.
 */
class SocialLoginIntegrationTest extends IntegrationTestBase {

    @Autowired OAuth2LoginHandlers handlers;

    private static long githubIds = System.nanoTime();

    /** Simulates Spring Security finishing the provider login, and returns where the browser is sent. */
    private String completeProviderLogin(String provider, Map<String, Object> attributes) throws Exception {
        String nameKey = provider.equals("github") ? "id" : "sub";
        var user = new DefaultOAuth2User(AuthorityUtils.createAuthorityList("OAUTH2_USER"), attributes, nameKey);
        var authentication = new OAuth2AuthenticationToken(user, user.getAuthorities(), provider);
        var response = new MockHttpServletResponse();
        handlers.onAuthenticationSuccess(new MockHttpServletRequest(), response, authentication);
        return response.getRedirectedUrl();
    }

    private static String param(String url, String name) {
        return UriComponentsBuilder.fromUriString(url).build().getQueryParams().getFirst(name);
    }

    private JsonNode exchange(String code) throws Exception {
        return json(postJson("/api/auth/oauth2/exchange", Map.of("code", code)).andExpect(status().isOk()));
    }

    private JsonNode me(JsonNode tokens) throws Exception {
        return json(mvc.perform(get("/api/me").header(HttpHeaders.AUTHORIZATION, bearer(tokens)))
                .andExpect(status().isOk()));
    }

    private static Map<String, Object> github(long id, String email) {
        Map<String, Object> a = new HashMap<>();
        a.put("id", id);
        a.put("login", "octo" + id);
        a.put("name", "Octo Cat");
        a.put("email", email);
        return a;
    }

    @Test
    void loginStartsWithARedirectToTheProvider() throws Exception {
        String location = mvc.perform(get("/oauth2/authorization/github"))
                .andExpect(status().is3xxRedirection())
                .andReturn().getResponse().getRedirectedUrl();

        assertThat(location).startsWith("https://github.com/login/oauth/authorize");
        assertThat(param(location, "client_id")).isEqualTo("dev-github-client-id");
        assertThat(param(location, "state")).isNotBlank(); // CSRF protection for the callback
    }

    @Test
    void newGithubUserGetsAnAccountAndTokensViaAOneTimeCode() throws Exception {
        long id = ++githubIds;
        String redirect = completeProviderLogin("github", github(id, null));

        assertThat(redirect).startsWith("https://app.example.com/oauth/callback?code=");
        assertThat(redirect).doesNotContain("accessToken"); // tokens never travel in the URL
        String code = param(redirect, "code");

        JsonNode me = me(exchange(code));
        assertThat(me.get("linkedProviders").get(0).asText()).isEqualTo("github");
        assertThat(me.get("hasPassword").asBoolean()).isFalse();
        assertThat(me.get("roles").get(0).asText()).isEqualTo("USER");

        // The code works only once.
        postJson("/api/auth/oauth2/exchange", Map.of("code", code))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CODE"));
    }

    @Test
    void sameExternalIdentityAlwaysMapsToTheSameUser() throws Exception {
        long id = ++githubIds;
        JsonNode first = me(exchange(param(completeProviderLogin("github", github(id, null)), "code")));
        JsonNode second = me(exchange(param(completeProviderLogin("github", github(id, null)), "code")));

        assertThat(second.get("id").asText()).isEqualTo(first.get("id").asText());
    }

    @Test
    void verifiedGoogleEmailIsLinkedToTheExistingAccount() throws Exception {
        String email = newEmail();
        String existingId = register(email).toString();

        String redirect = completeProviderLogin("google", Map.of(
                "sub", "google-" + email, "email", email, "email_verified", true, "name", "Ada"));
        JsonNode me = me(exchange(param(redirect, "code")));

        assertThat(me.get("id").asText()).isEqualTo(existingId);
        assertThat(me.get("linkedProviders").get(0).asText()).isEqualTo("google");
        assertThat(me.get("hasPassword").asBoolean()).isTrue();
    }

    @Test
    void unverifiedEmailNeverTakesOverAnExistingAccount() throws Exception {
        String victim = newEmail();
        String victimId = register(victim).toString();

        // Anyone can put someone else's address on a GitHub profile.
        JsonNode me = me(exchange(param(completeProviderLogin("github", github(++githubIds, victim)), "code")));

        assertThat(me.get("id").asText()).isNotEqualTo(victimId);
        assertThat(me.get("email").isNull()).isTrue();
    }

    @Test
    void unknownCodeIsRejected() throws Exception {
        postJson("/api/auth/oauth2/exchange", Map.of("code", "guess"))
                .andExpect(status().isUnauthorized());
    }
}
