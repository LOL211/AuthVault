package org.kush.vaultyauth.controller.register;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.kush.vaultyauth.controller.dto.UserRegisterRequest;
import org.kush.vaultyauth.controller.dto.UserRegistrationResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RequiredArgsConstructor
@RestController
@RequestMapping("/api/register")
public class RegisterController
{
    private final RegisterService registerService;

    @PostMapping
    public ResponseEntity<UserRegistrationResponse> register(@RequestBody @Valid UserRegisterRequest userRegisterRequest,
                                                            @RequestHeader(value = "client_id", required = false) String clientId) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(new UserRegistrationResponse(registerService.register(userRegisterRequest, clientId)));
    }
}
