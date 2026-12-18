package com.leogao.authflow.token;

import com.leogao.authflow.config.AuthFlowProperties;
import com.leogao.authflow.web.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Refresh-token rotation with reuse detection (RFC 9700 §4.14):
 * <ul>
 *   <li>every refresh returns a <em>new</em> refresh token and revokes the one presented;</li>
 *   <li>presenting an already-revoked token means it was copied — by an attacker or by the client
 *       after the attacker already used it. We cannot tell which, so the whole family is revoked
 *       and both parties must log in again.</li>
 * </ul>
 */
@Service
public class RefreshTokenService {

    public static final String INVALID = "INVALID_REFRESH_TOKEN";
    public static final String REUSED = "REFRESH_TOKEN_REUSED";

    private static final Logger log = LoggerFactory.getLogger(RefreshTokenService.class);

    private final RefreshTokenRepository tokens;
    private final Duration ttl;

    public RefreshTokenService(RefreshTokenRepository tokens, AuthFlowProperties props) {
        this.tokens = tokens;
        this.ttl = props.jwt().refreshTokenTtl();
    }

    public record Issued(String value, RefreshToken token) {
    }

    /** Starts a new family (a new login). */
    @Transactional(propagation = Propagation.MANDATORY)
    public Issued issueNewFamily(UUID userId) {
        return issue(userId, UUID.randomUUID());
    }

    /**
     * Validates and rotates. {@code noRollbackFor}: when reuse is detected we revoke the family
     * <em>and then</em> throw — the revocation must be committed, not rolled back with the error.
     */
    @Transactional(propagation = Propagation.MANDATORY, noRollbackFor = ApiException.class)
    public Issued rotate(String presented) {
        Instant now = Instant.now();
        RefreshToken current = tokens.lockByHash(Secrets.sha256Hex(presented))
                .orElseThrow(() -> ApiException.unauthorized(INVALID, "Invalid refresh token"));
        if (current.isRevoked()) {
            int revoked = tokens.revokeFamily(current.getFamilyId(), now);
            log.warn("Refresh token reuse for user {} (family {}); revoked {} active token(s)",
                    current.getUserId(), current.getFamilyId(), revoked);
            throw ApiException.unauthorized(REUSED, "Refresh token was already used; please log in again");
        }
        if (current.isExpired(now)) {
            throw ApiException.unauthorized(INVALID, "Refresh token expired");
        }
        Issued next = issue(current.getUserId(), current.getFamilyId());
        current.revoke(now, next.token().getId());
        return next;
    }

    /** Logout: ends this session (family) only. Unknown tokens are ignored so logout is idempotent. */
    @Transactional(propagation = Propagation.MANDATORY)
    public void revokeFamilyOf(String presented) {
        tokens.lockByHash(Secrets.sha256Hex(presented))
                .ifPresent(t -> tokens.revokeFamily(t.getFamilyId(), Instant.now()));
    }

    /** Logs the user out everywhere (password change, account disabled...). */
    @Transactional(propagation = Propagation.MANDATORY)
    public void revokeAll(UUID userId) {
        tokens.revokeAllForUser(userId, Instant.now());
    }

    private Issued issue(UUID userId, UUID familyId) {
        Instant now = Instant.now();
        String value = Secrets.newSecret();
        RefreshToken token = tokens.save(new RefreshToken(userId, familyId, Secrets.sha256Hex(value), now, now.plus(ttl)));
        return new Issued(value, token);
    }

    public Duration ttl() {
        return ttl;
    }
}
