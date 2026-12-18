package com.leogao.authflow.config;

import com.leogao.authflow.user.AppUser;
import com.leogao.authflow.user.Role;
import com.leogao.authflow.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;

/** Creates (or promotes) the first administrator from ADMIN_EMAIL / ADMIN_PASSWORD, if set. */
@Component
public class BootstrapAdmin implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(BootstrapAdmin.class);

    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final AuthFlowProperties.BootstrapAdmin config;

    public BootstrapAdmin(UserRepository users, PasswordEncoder passwords, AuthFlowProperties props) {
        this.users = users;
        this.passwords = passwords;
        this.config = props.bootstrapAdmin();
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (config == null || config.email() == null || config.email().isBlank()
                || config.password() == null || config.password().isBlank()) {
            return;
        }
        String email = config.email().trim().toLowerCase(Locale.ROOT);
        AppUser admin = users.findByEmail(email)
                .orElseGet(() -> users.save(new AppUser(email, passwords.encode(config.password()), "Administrator")));
        admin.grant(Role.ADMIN);
        log.info("Bootstrap admin ready: {}", email);
    }
}
