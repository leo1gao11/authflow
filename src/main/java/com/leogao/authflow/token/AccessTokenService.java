package com.leogao.authflow.token;

import com.leogao.authflow.config.AuthFlowProperties;
import com.leogao.authflow.user.AppUser;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

/**
 * Short-lived (15 min) stateless access tokens. They are not stored and cannot be revoked
 * individually; the short lifetime bounds the damage, and revocation is enforced at the next
 * refresh, which re-reads the user's current roles and status from the database.
 */
@Service
public class AccessTokenService {

    private final JwtEncoder encoder;
    private final String issuer;
    private final Duration ttl;

    public AccessTokenService(JwtEncoder encoder, AuthFlowProperties props) {
        this.encoder = encoder;
        this.issuer = props.jwt().issuer();
        this.ttl = props.jwt().accessTokenTtl();
    }

    public String issue(AppUser user) {
        Instant now = Instant.now();
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(user.getId().toString())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(now.plus(ttl))
                .claim(JwtConfig.ROLES_CLAIM, user.getRoles().stream().map(Enum::name).sorted().toList())
                .claim("name", user.getDisplayName());
        if (user.getEmail() != null) {
            claims.claim("email", user.getEmail());
        }
        return encoder.encode(JwtEncoderParameters.from(JwsHeader.with(SignatureAlgorithm.RS256).build(), claims.build()))
                .getTokenValue();
    }

    public Duration ttl() {
        return ttl;
    }
}
