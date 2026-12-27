package org.kush.vaultyauth.controller.user;

import lombok.RequiredArgsConstructor;
import org.kush.vaultyauth.controller.dto.UserInfoResponse;
import org.kush.vaultyauth.database.model.User;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequiredArgsConstructor
@RequestMapping("/api/user")
public class UserController {

    private final UserService userService;

    @GetMapping
    @PreAuthorize("@apiAuthorization.canReadOwnProfile(authentication)")
    public ResponseEntity<UserInfoResponse> getUserInfo(JwtAuthenticationToken authentication)
    {
        var userId = UUID.fromString(authentication.getName());
        var appId = UUID.fromString(authentication.getToken().getClaimAsString("app_id"));
        User u = userService.getUser(userId, appId);
        if (u == null)
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);

        UserInfoResponse response = new UserInfoResponse(u.getUsername(), u.getEmail());
        return ResponseEntity.ok(response);
    }

    @PostMapping
    @PreAuthorize("@apiAuthorization.canLookupUsers(authentication)")
    public ResponseEntity<Map<UUID, String>> searchUsers(@RequestBody List<UUID> userIds, JwtAuthenticationToken authentication)
    {
        return ResponseEntity.ok(userService.getUsers(UUID.fromString(authentication.getToken().getClaimAsString("app_id")), userIds));
    }
}
