package com.leogao.authflow;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.util.Map;
import java.util.UUID;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "authflow.bootstrap-admin.email=" + IntegrationTestBase.ADMIN_EMAIL,
        "authflow.bootstrap-admin.password=" + IntegrationTestBase.ADMIN_PASSWORD,
        "authflow.oauth2.redirect-uri=https://app.example.com/oauth/callback"
})
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
abstract class IntegrationTestBase {

    static final String ADMIN_EMAIL = "admin@authflow.test";
    static final String ADMIN_PASSWORD = "admin-password-123";
    static final String PASSWORD = "correct-horse-battery";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper mapper;

    static String newEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    ResultActions postJson(String url, Object body) throws Exception {
        return mvc.perform(post(url).contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body)));
    }

    JsonNode json(ResultActions result) throws Exception {
        return mapper.readTree(result.andReturn().getResponse().getContentAsString());
    }

    UUID register(String email) throws Exception {
        return UUID.fromString(json(postJson("/api/auth/register",
                Map.of("email", email, "password", PASSWORD, "displayName", "Test User"))
                .andExpect(status().isCreated())).get("id").asText());
    }

    /** @return {accessToken, refreshToken, ...} */
    JsonNode login(String email, String password) throws Exception {
        return json(postJson("/api/auth/login", Map.of("email", email, "password", password))
                .andExpect(status().isOk()));
    }

    JsonNode refresh(String refreshToken) throws Exception {
        return json(postJson("/api/auth/refresh", Map.of("refreshToken", refreshToken)).andExpect(status().isOk()));
    }

    static String bearer(JsonNode tokens) {
        return "Bearer " + tokens.get("accessToken").asText();
    }
}
