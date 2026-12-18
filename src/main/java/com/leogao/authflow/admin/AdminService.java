package com.leogao.authflow.admin;

import com.leogao.authflow.auth.AuthDtos;
import com.leogao.authflow.auth.AuthService;
import com.leogao.authflow.token.RefreshTokenService;
import com.leogao.authflow.user.AppUser;
import com.leogao.authflow.user.Role;
import com.leogao.authflow.user.UserRepository;
import com.leogao.authflow.web.ApiException;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;
import java.util.UUID;

@Service
public class AdminService {

    private final UserRepository users;
    private final AuthService auth;
    private final RefreshTokenService refreshTokens;

    public AdminService(UserRepository users, AuthService auth, RefreshTokenService refreshTokens) {
        this.users = users;
        this.auth = auth;
        this.refreshTokens = refreshTokens;
    }

    @Transactional(readOnly = true)
    public List<AuthDtos.UserResponse> list(int page, int size) {
        return users.findAll(PageRequest.of(page, size, Sort.by("createdAt")))
                .map(u -> auth.describe(u.getId())).getContent();
    }

    /** Takes effect at the user's next token refresh (at most one access-token lifetime). */
    @Transactional
    public AuthDtos.UserResponse setRoles(UUID actorId, UUID userId, Set<Role> roles) {
        AppUser user = find(userId);
        if (actorId.equals(userId) && !roles.contains(Role.ADMIN)) {
            throw ApiException.conflict("CANNOT_DEMOTE_SELF", "Admins cannot remove their own ADMIN role");
        }
        user.setRoles(roles);
        return auth.describe(userId);
    }

    /** Disabling also revokes every refresh token, so the user is out within one access-token lifetime. */
    @Transactional
    public AuthDtos.UserResponse setEnabled(UUID actorId, UUID userId, boolean enabled) {
        if (actorId.equals(userId) && !enabled) {
            throw ApiException.conflict("CANNOT_DISABLE_SELF", "Admins cannot disable themselves");
        }
        AppUser user = find(userId);
        user.setEnabled(enabled);
        if (!enabled) {
            refreshTokens.revokeAll(userId);
        }
        return auth.describe(userId);
    }

    private AppUser find(UUID id) {
        return users.findById(id).orElseThrow(() -> ApiException.notFound("User"));
    }
}
