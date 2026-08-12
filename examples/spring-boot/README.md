# Spring Boot integration

Aegis provides standard OpenID Connect metadata, so Spring Security works out of the box without a custom starter.

To run the example application:

```bash
mvn spring-boot:run
```

Open http://localhost:8080 and click the `/oauth2/authorization/aegis` link. After login, `GET /me` returns the verified ID token claims.

## Configuration

Add the OAuth 2 client and resource server starters to your project, then configure `application.yml`:

```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          aegis:
            provider: aegis
            client-id: app_spring
            authorization-grant-type: authorization_code
            redirect-uri: "{baseUrl}/login/oauth2/code/{registrationId}"
            scope: openid,profile,email,offline_access
        provider:
          aegis:
            issuer-uri: http://localhost:4000
      resourceserver:
        jwt:
          issuer-uri: http://localhost:4000
```

Register the exact redirect URI in your `aegis.yaml`:

```yaml
redirect_uris:
  - http://localhost:8080/login/oauth2/code/aegis
```

Spring auto-discovers the authorization, token, userinfo, and JWKS endpoints from the issuer URI. Keep issuer validation enabled in production.
