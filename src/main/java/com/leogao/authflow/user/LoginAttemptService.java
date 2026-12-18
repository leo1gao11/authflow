package com.leogao.authflow.user;

import com.leogao.authflow.config.AuthFlowProperties;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/** Brute-force protection: lock an account for a while after too many wrong passwords. */
@Service
public class LoginAttemptService {

    private final UserRepository users;
    private final AuthFlowProperties.Login config;

    public LoginAttemptService(UserRepository users, AuthFlowProperties props) {
        this.users = users;
        this.config = props.login();
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void failed(String email) {
        users.findByEmail(email.trim().toLowerCase(Locale.ROOT))
                .ifPresent(u -> u.recordFailedLogin(config.maxFailedAttempts(), config.lockDuration(), Instant.now()));
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void succeeded(UUID userId) {
        users.findById(userId).ifPresent(u -> u.recordSuccessfulLogin(Instant.now()));
    }
}
