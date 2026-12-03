# Changelog

## [0.1.0](https://github.com/BeamFoundry/rays-web-security-oauth2/compare/v0.0.1...v0.1.0) (2026-12-03)


### Features

* **jwt:** expand NimbusJwtDecoder algorithms, add variadic WithAudience, and update docs ([0b62b49](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/0b62b49476f1703e47ae837d8be82c76ef784af3))
* **otel:** propagate TransactionManager context to outbound OAuth2 HTTP calls ([25da80a](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/25da80ac7bfe3fde57377344fdf4f5f789302693))
* **server:** add RegisteredClientBuilder and update documentation ([b8eee1a](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/b8eee1af261d02d4757d15cb09857a22c0d965c8))


### Bug Fixes

* **jwt:** pass detached TransactionManager context to Decode-time JWKS fetch ([a59a551](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/a59a55112782df477033a5f00615992c3f6090f3))
* **jwt:** use ResourceBase.Sync for cache-updating JWKS refresh and detach readyCtx ([4c74ac1](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/4c74ac1ad8b81467414be5e4ba3ca4366f0bf1f2))
* **otel:** detach shared JWKS refresh, add DI PostConstruct, and fix doc links ([582f1c2](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/582f1c251074ed3c1cafd53145863a8eab60b274))


### Miscellaneous Chores

* **release:** prepare version v0.1.0 ([9fdcb7e](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/9fdcb7e16f95eb8043b34895556e6962ff7abcad))
* **release:** update release process to release-please ([#20](https://github.com/BeamFoundry/rays-web-security-oauth2/issues/20)) ([e88b3b4](https://github.com/BeamFoundry/rays-web-security-oauth2/commit/e88b3b4de0de1bed8ccf494f98f67abfbae151f3))
