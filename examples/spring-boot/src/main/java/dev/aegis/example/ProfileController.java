package dev.aegis.example;

import java.util.Map;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
class ProfileController {
    @GetMapping("/")
    Map<String, Object> home() {
        return Map.of(
            "application", "Aegis Spring Boot example",
            "login", "/oauth2/authorization/aegis"
        );
    }

    @GetMapping("/me")
    Map<String, Object> me(@AuthenticationPrincipal OidcUser user) {
        return Map.of(
            "subject", user.getSubject(),
            "email", user.getEmail(),
            "name", user.getFullName(),
            "issuer", user.getIssuer()
        );
    }
}

