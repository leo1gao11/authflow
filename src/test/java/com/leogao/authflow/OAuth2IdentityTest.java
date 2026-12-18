package com.leogao.authflow;

import com.leogao.authflow.oauth.OAuth2Identity;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OAuth2IdentityTest {

    @Test
    void githubEmailIsNeverTreatedAsVerified() {
        var id = OAuth2Identity.from("github", Map.of("id", 42, "login", "octo", "email", "o@example.com"));

        assertThat(id.providerUserId()).isEqualTo("42");
        assertThat(id.emailVerified()).isFalse();
        assertThat(id.displayName()).isEqualTo("octo");
    }

    @Test
    void googleUsesSubAndEmailVerified() {
        var id = OAuth2Identity.from("google",
                Map.of("sub", "1234", "email", "a@example.com", "email_verified", true, "name", "Ada"));

        assertThat(id.providerUserId()).isEqualTo("1234");
        assertThat(id.emailVerified()).isTrue();
        assertThat(id.displayName()).isEqualTo("Ada");
    }

    @Test
    void unknownProviderIsRejected() {
        assertThatThrownBy(() -> OAuth2Identity.from("myspace", Map.of()))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
