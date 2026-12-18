package com.leogao.authflow.auth;

import com.leogao.authflow.token.AccessTokenService;
import com.leogao.authflow.token.RefreshTokenService;
import com.leogao.authflow.user.AppUser;
import com.leogao.authflow.user.LoginAttemptService;
import com.leogao.authflow.user.OAuthAccount;
import com.leogao.authflow.user.OAuthAccountRepository;
import com.leogao.authflow.user.UserRepository;
import com.leogao.authflow.web.ApiException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;
import java.util.UUID;

@Service
public class AuthService {

    private final UserRepository users;
    private final OAuthAccountRepository oauthAccounts;
    private final PasswordEncoder passwords;
    private final AuthenticationManager authenticationManager;
    private final LoginAttemptService attempts;
    private final AccessTokenService accessTokens;
    private final RefreshTokenService refreshTokens;

    public AuthService(UserRepository users, OAuthAccountRepository oauthAccounts, PasswordEncoder passwords,
                       AuthenticationManager authenticationManager, LoginAttemptService attempts,
                       AccessTokenService accessTokens, RefreshTokenService refreshTokens) {
        this.users = users;
        this.oauthAccounts = oauthAccounts;
        this.passwords = passwords;
        this.authenticationManager = authenticationManager;
        this.attempts = attempts;
        this.accessTokens = accessTokens;
        this.refreshTokens = refreshTokens;
    }

    @Transactional
    public AppUser register(AuthDtos.RegisterRequest req) {
        String email = normalize(req.email());
        if (users.existsByEmail(email)) {
            throw ApiException.conflict("EMAIL_TAKEN", "Email is already registered");
        }
        try {
            return users.saveAndFlush(new AppUser(email, passwords.encode(req.password()), req.displayName().trim()));
        } catch (DataIntegrityViolationException race) {
            throw ApiException.conflict("EMAIL_TAKEN", "Email is already registered");
        }
    }

    /**
     * Password login through Spring Security's AuthenticationManager (DaoAuthenticationProvider),
     * which checks the password hash and the account's enabled / locked flags.
     */
    @Transactional
    public AuthDtos.TokenResponse login(AuthDtos.LoginRequest req) {
        Authentication auth;
        try {
            auth = authenticationManager.authenticate(
                    UsernamePasswordAuthenticationToken.unauthenticated(req.email(), req.password()));
        } catch (BadCredentialsException e) {
            attempts.failed(req.email());
            // Same answer for unknown email and wrong password: no account enumeration.
            throw ApiException.unauthorized("INVALID_CREDENTIALS", "Invalid email or password");
        } catch (LockedException e) {
            throw new ApiException(HttpStatus.LOCKED, "ACCOUNT_LOCKED",
                    "Too many failed attempts; try again later");
        } catch (DisabledException e) {
            throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_DISABLED", "Account is disabled");
        }
        UUID userId = UUID.fromString(auth.getName());
        attempts.succeeded(userId);
        return issueTokens(users.findById(userId).orElseThrow());
    }

    /** Issues a fresh access + refresh token pair (a new session). */
    @Transactional
    public AuthDtos.TokenResponse issueTokens(AppUser user) {
        return response(user, refreshTokens.issueNewFamily(user.getId()));
    }

    /**
     * Rotates the refresh token. The user is re-read here, so a role change or a disabled
     * account takes effect at the next refresh at the latest.
     */
    @Transactional(noRollbackFor = ApiException.class)
    public AuthDtos.TokenResponse refresh(String refreshToken) {
        RefreshTokenService.Issued next = refreshTokens.rotate(refreshToken);
        AppUser user = users.findById(next.token().getUserId())
                .orElseThrow(() -> ApiException.unauthorized(RefreshTokenService.INVALID, "Unknown user"));
        if (!user.isEnabled()) {
            refreshTokens.revokeAll(user.getId());
            throw new ApiException(HttpStatus.FORBIDDEN, "ACCOUNT_DISABLED", "Account is disabled");
        }
        return response(user, next);
    }

    @Transactional
    public void logout(String refreshToken) {
        refreshTokens.revokeFamilyOf(refreshToken);
    }

    @Transactional
    public void changePassword(UUID userId, AuthDtos.ChangePasswordRequest req) {
        AppUser user = users.findById(userId).orElseThrow(() -> ApiException.notFound("User"));
        if (user.hasPassword()
                && (req.currentPassword() == null || !passwords.matches(req.currentPassword(), user.getPasswordHash()))) {
            throw ApiException.unauthorized("INVALID_CREDENTIALS", "Current password is incorrect");
        }
        user.changePassword(passwords.encode(req.newPassword()));
        refreshTokens.revokeAll(userId); // sign out every other session
    }

    @Transactional(readOnly = true)
    public AuthDtos.UserResponse describe(UUID userId) {
        AppUser u = users.findById(userId).orElseThrow(() -> ApiException.notFound("User"));
        return new AuthDtos.UserResponse(u.getId(), u.getEmail(), u.getDisplayName(), u.getRoles(), u.isEnabled(),
                u.hasPassword(), oauthAccounts.findByUserId(userId).stream().map(OAuthAccount::getProvider).sorted().toList());
    }

    private AuthDtos.TokenResponse response(AppUser user, RefreshTokenService.Issued refresh) {
        return new AuthDtos.TokenResponse(accessTokens.issue(user), "Bearer", accessTokens.ttl().toSeconds(),
                refresh.value(), refreshTokens.ttl().toSeconds());
    }

    static String normalize(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }
}
