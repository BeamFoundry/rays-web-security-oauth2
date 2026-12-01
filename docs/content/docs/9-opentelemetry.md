---
title: "9. OpenTelemetry Integration"
weight: 9
---

# OpenTelemetry Integration

`rays-web-security-oauth2` propagates the active `TransactionManager.GetContext()` to outbound HTTP calls made during authentication, token validation, and OAuth2 client grants so distributed traces remain connected when using `rays-otel` and `rays-fiber`.

## How Context Propagation Works

When `rays-fiber` binds `fiber.Ctx.Context()` to `TransactionManager` before `SecurityFilterChain` runs:

- **Resource Server**: [`BearerTokenAuthenticationFilter`](file:///pkg/resourceserver/bearer_token_filter.go) and [`OpaqueTokenAuthenticationProvider`](file:///pkg/resourceserver/opaque_provider.go) propagate `TransactionManager` to [`NimbusOpaqueTokenIntrospector`](file:///pkg/resourceserver/opaque_introspector.go) and [`JwxJwtDecoder`](file:///pkg/jwt/jwx.go), so introspection requests and remote JWKS fetches inherit the active span context.
- **OAuth2 Login**: [`OAuth2LoginAuthenticationProvider`](file:///pkg/login/provider.go) and [`DefaultOAuth2UserService`](file:///pkg/login/user_service.go) use `TransactionManager.GetContext()` for token exchange and UserInfo HTTP requests.
- **OAuth2 Client**: [`DefaultOAuth2AuthorizedClientManager`](file:///pkg/client/client_manager.go), [`RefreshTokenAuthorizedClientProvider`](file:///pkg/client/client_manager.go), and [`ClientCredentialsAuthorizedClientProvider`](file:///pkg/client/client_manager.go) use `TransactionManager.GetContext()` for token refresh and `client_credentials` requests.

Because `rays-otel` instruments `http.DefaultTransport` (used by `http.DefaultClient` and `&http.Client{}`), outbound OAuth2 HTTP requests automatically produce child client spans and inject W3C `traceparent` headers.

## Manual Wiring

If you instantiate a client, introspector, decoder, or provider manually outside the Rays container, call `.WithTransactionManager(txMgr)` to enable context propagation.
