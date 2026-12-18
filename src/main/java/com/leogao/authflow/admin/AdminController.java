package com.leogao.authflow.admin;

import com.leogao.authflow.auth.AuthDtos;
import com.leogao.authflow.user.Role;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotEmpty;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Set;
import java.util.UUID;

/**
 * Admin-only. Protected twice: by the URL rule for /api/admin/** in SecurityConfig and by
 * method security here, so a routing mistake cannot expose these operations.
 */
@RestController
@RequestMapping("/api/admin/users")
@PreAuthorize("hasRole('ADMIN')")
public class AdminController {

    public record RolesRequest(@NotEmpty Set<Role> roles) {
    }

    private final AdminService admin;

    public AdminController(AdminService admin) {
        this.admin = admin;
    }

    @GetMapping
    public List<AuthDtos.UserResponse> list(@RequestParam(defaultValue = "0") int page,
                                            @RequestParam(defaultValue = "50") int size) {
        return admin.list(Math.max(page, 0), Math.min(Math.max(size, 1), 200));
    }

    @PutMapping("/{id}/roles")
    public AuthDtos.UserResponse setRoles(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id,
                                          @Valid @RequestBody RolesRequest request) {
        return admin.setRoles(UUID.fromString(jwt.getSubject()), id, request.roles());
    }

    @PostMapping("/{id}/disable")
    public AuthDtos.UserResponse disable(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return admin.setEnabled(UUID.fromString(jwt.getSubject()), id, false);
    }

    @PostMapping("/{id}/enable")
    public AuthDtos.UserResponse enable(@AuthenticationPrincipal Jwt jwt, @PathVariable UUID id) {
        return admin.setEnabled(UUID.fromString(jwt.getSubject()), id, true);
    }
}
