---
title: "9. OpenTelemetry Integration"
weight: 9
---

# OpenTelemetry Integration

`rays-web-security-oauth2` propagates the active `TransactionManager.GetContext()` to outbound HTTP calls made during authentication, token validation, and OAuth2 client grants so distributed traces remain connected when using `rays-otel` and `rays-fiber`.

## How Context Propagation Works

When `rays-fiber` binds `fiber.Ctx.Context()` to `TransactionManager` before `SecurityFilterChain` runs:

- **Resource Server** ([JWT Validation](/rays-web-security-oauth2/docs/5-resource-server/1-jwt-validation/) / [Opaque Tokens](/rays-web-security-oauth2/docs/5-resource-server/3-opaque-tokens/)): `BearerTokenAuthenticationFilter` and `OpaqueTokenAuthenticationProvider` propagate `TransactionManager` to `NimbusOpaqueTokenIntrospector` and `JwxJwtDecoder`, so introspection requests and remote JWKS fetches inherit the active span context.
- **OAuth2 Login** ([User Services](/rays-web-security-oauth2/docs/3-oauth2-login/2-user-services/) / [Filter & Endpoints](/rays-web-security-oauth2/docs/3-oauth2-login/3-filter-and-endpoints/)): `OAuth2LoginAuthenticationProvider` and `DefaultOAuth2UserService` use `TransactionManager.GetContext()` for token exchange and UserInfo HTTP requests.
- **OAuth2 Client** ([Authorized Client Manager](/rays-web-security-oauth2/docs/4-oauth2-client/1-authorized-client-manager/)): `DefaultOAuth2AuthorizedClientManager`, `RefreshTokenAuthorizedClientProvider`, and `ClientCredentialsAuthorizedClientProvider` use `TransactionManager.GetContext()` for token refresh and `client_credentials` requests.

Because `rays-otel` instruments `http.DefaultTransport` (used by `http.DefaultClient` and `&http.Client{}`), outbound OAuth2 HTTP requests automatically produce child client spans and inject W3C `traceparent` headers.

## Manual Wiring

If you instantiate a client, introspector, decoder, or provider manually outside the Rays container, call `.WithTransactionManager(txMgr)` to enable context propagation.
