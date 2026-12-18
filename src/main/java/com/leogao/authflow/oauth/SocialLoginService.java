package com.leogao.authflow.oauth;

import com.leogao.authflow.config.AuthFlowProperties;
import com.leogao.authflow.token.Secrets;
import com.leogao.authflow.user.AppUser;
import com.leogao.authflow.user.OAuthAccount;
import com.leogao.authflow.user.OAuthAccountRepository;
import com.leogao.authflow.user.UserRepository;
import com.leogao.authflow.web.ApiException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.Locale;

/**
 * Turns a successful social login into one of our users, then into a short-lived one-time code.
 * <p>
 * Tokens are never put in the redirect URL (where they would land in browser history, logs and
 * Referer headers). The front end receives only the code and exchanges it once, over a POST, for
 * real tokens — the same idea as the OAuth2 authorization-code grant.
 */
@Service
public class SocialLoginService {

    private final UserRepository users;
    private final OAuthAccountRepository accounts;
    private final LoginCodeRepository codes;
    private final Duration codeTtl;

    public SocialLoginService(UserRepository users, OAuthAccountRepository accounts, LoginCodeRepository codes,
                              AuthFlowProperties props) {
        this.users = users;
        this.accounts = accounts;
        this.codes = codes;
        this.codeTtl = props.oauth2().codeTtl();
    }

    /** @return the one-time code to hand to the front end */
    @Transactional
    public String loginAndIssueCode(OAuth2Identity identity) {
        AppUser user = resolveUser(identity);
        if (!user.isEnabled()) {
            throw new DisabledException("Account is disabled");
        }
        String code = Secrets.newSecret();
        codes.save(new LoginCode(Secrets.sha256Hex(code), user.getId(), Instant.now().plus(codeTtl)));
        return code;
    }

    /** Single use: a second redemption of the same code fails. */
    @Transactional
    public AppUser redeem(String code) {
        Instant now = Instant.now();
        LoginCode loginCode = codes.lockByHash(Secrets.sha256Hex(code))
                .filter(c -> c.usable(now))
                .orElseThrow(() -> ApiException.unauthorized("INVALID_CODE", "Login code is invalid or expired"));
        loginCode.markUsed(now);
        AppUser user = users.findById(loginCode.getUserId()).orElseThrow();
        if (!user.isEnabled()) {
            throw ApiException.unauthorized("ACCOUNT_DISABLED", "Account is disabled");
        }
        return user;
    }

    /**
     * 1. Known external identity → its user.
     * 2. Otherwise, if the provider verified the email and we have an account with it → link to it.
     * 3. Otherwise create a new user. An unverified email is never used to join an existing account:
     *    anyone can put any email on a GitHub profile, and linking on it would be an account takeover.
     */
    private AppUser resolveUser(OAuth2Identity id) {
        var linked = accounts.findByProviderAndProviderUserId(id.provider(), id.providerUserId());
        if (linked.isPresent()) {
            return users.findById(linked.get().getUserId()).orElseThrow();
        }
        String email = id.email() == null ? null : id.email().trim().toLowerCase(Locale.ROOT);

        AppUser user = null;
        if (email != null && id.emailVerified()) {
            user = users.findByEmail(email).orElse(null);
        }
        if (user == null) {
            String usableEmail = email != null && !users.existsByEmail(email) ? email : null;
            user = users.save(new AppUser(usableEmail, null, id.displayName()));
        }
        accounts.save(new OAuthAccount(user.getId(), id.provider(), id.providerUserId(), email));
        return user;
    }
}
