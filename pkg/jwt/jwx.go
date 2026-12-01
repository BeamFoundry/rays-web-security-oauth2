package jwt

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/lang"
	"github.com/lestrrat-go/httprc/v3"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"golang.org/x/sync/singleflight"
)

var parseUnverified = ParseUnverified

// JwxJwtDecoder implements JwtDecoder using github.com/lestrrat-go/jwx/v3
// Supporting RS256-512, PS256-512, ES256-512, EdDSA, HS256-512, and remote JWKS
type JwxJwtDecoder struct {
	keySet       jwk.Set
	jwksURI      string
	cache        *jwk.Cache
	cachedSet    jwk.CachedSet
	refreshGroup *singleflight.Group
	initErr      error
	issuer       string
	txManager    Optional[TransactionManager]
	audience     []string
	clockSkew    time.Duration
}

// NewWithKeySet creates a decoder verifying tokens against a local or static JWK Set
func (this JwxJwtDecoder) NewWithKeySet(set jwk.Set) *JwxJwtDecoder {
	this.keySet = set
	this.clockSkew = 60 * time.Second
	return &this
}

// NewWithRemoteJWKS creates a decoder that fetches keys from a remote jwks_uri
func (this JwxJwtDecoder) NewWithRemoteJWKS(jwksURI string) *JwxJwtDecoder {
	this.jwksURI = jwksURI
	this.clockSkew = 60 * time.Second
	this.refreshGroup = &singleflight.Group{}

	httpClient := &http.Client{Timeout: 5 * time.Second}
	rcClient := httprc.NewClient(httprc.WithHTTPClient(httpClient))
	ctx := context.Background()
	var cache *jwk.Cache
	Try(func() {
		var err error
		cache, err = jwk.NewCache(ctx, rcClient)
		RaiseNilErr(err)
	}).LogError()
	this.cache = cache
	if regErr := cache.Register(ctx, jwksURI, jwk.WithWaitReady(false), jwk.WithHttprcResourceOption(httprc.WithHTTPClient(httpClient))); regErr != nil {
		this.initErr = regErr
		return &this
	}
	var cs jwk.CachedSet
	Try(func() {
		var csErr error
		cs, csErr = cache.CachedSet(jwksURI)
		RaiseNilErr(csErr)
	}).LogError()
	this.cachedSet = cs
	return &this
}

// NewJwxJwtDecoderWithKeySet creates a JwxJwtDecoder that verifies tokens against a static JWK Set.
func NewJwxJwtDecoderWithKeySet(set jwk.Set) *JwxJwtDecoder {
	return JwxJwtDecoder{}.NewWithKeySet(set)
}

// NewJwxJwtDecoderWithRemoteJWKS creates a JwxJwtDecoder that fetches and caches verification keys from a remote JWKS URI.
func NewJwxJwtDecoderWithRemoteJWKS(jwksURI string) *JwxJwtDecoder {
	return JwxJwtDecoder{}.NewWithRemoteJWKS(jwksURI)
}

// WithIssuer configures the expected "iss" (issuer) claim for token validation.
func (this *JwxJwtDecoder) WithIssuer(issuer string) *JwxJwtDecoder {
	this.issuer = issuer
	return this
}

// WithAudience configures one or more expected "aud" (audience) values for token validation.
func (this *JwxJwtDecoder) WithAudience(aud ...string) *JwxJwtDecoder {
	this.audience = append(this.audience, aud...)
	return this
}

// WithClockSkew configures the acceptable clock skew duration for temporal claim validation.
func (this *JwxJwtDecoder) WithClockSkew(skew time.Duration) *JwxJwtDecoder {
	this.clockSkew = skew
	return this
}

// WithTransactionManager configures the [TransactionManager] used to propagate active request/span contexts.
func (this *JwxJwtDecoder) WithTransactionManager(txMgr TransactionManager) *JwxJwtDecoder {
	if txMgr != nil {
		this.txManager = OptionalOf(txMgr)
	}
	return this
}

// Decode parses, verifies the signature, and validates standard claims
func (this *JwxJwtDecoder) Decode(tokenString string) (*Jwt, Error) {
	ctx := context.Background()
	if mgr, ok := this.txManager.Get(); ok && mgr != nil {
		if active := mgr.GetContext(); active != nil {
			ctx = active
		}
	}

	var parseOptions []jwt.ParseOption
	parseOptions = append(parseOptions, jwt.WithValidate(false))

	if this.jwksURI != "" {
		if this.initErr != nil {
			return nil, NewError("JWKSFetchError", fmt.Sprintf("failed to initialize remote jwks cache: %s", this.initErr))
		}
		readyCtx, readyCancel := context.WithTimeout(context.WithoutCancel(ctx), 100*time.Millisecond)
		isReady := this.cache.Ready(readyCtx, this.jwksURI)
		readyCancel()

		if !isReady {
			if this.refreshGroup == nil {
				this.refreshGroup = &singleflight.Group{}
			}
			_, refErr, _ := this.refreshGroup.Do(this.jwksURI, func() (any, error) {
				refCtx, refCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer refCancel()
				res, err := this.cache.LookupResource(refCtx, this.jwksURI)
				if err != nil {
					return nil, fmt.Errorf("lookup jwks resource: %w", err)
				}
				if err := res.Sync(refCtx); err != nil {
					return nil, fmt.Errorf("sync jwks resource: %w", err)
				}
				return res.Resource(), nil
			})
			if refErr != nil {
				return nil, NewError("JWKSFetchError", fmt.Sprintf("failed to fetch remote jwks: %s", refErr))
			}
		}
		var keySet jwk.Set = this.cachedSet
		if keySet == nil {
			lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			Try(func() {
				var err error
				keySet, err = this.cache.Lookup(lookupCtx, this.jwksURI)
				RaiseNilErr(err)
			}).LogError()
		}
		parseOptions = append(parseOptions, jwt.WithKeySet(keySet))
	} else if this.keySet != nil {
		parseOptions = append(parseOptions, jwt.WithKeySet(this.keySet))
	}

	tok, err := jwt.Parse([]byte(tokenString), parseOptions...)
	if err != nil {
		return nil, NewError("JwtParseError", fmt.Sprintf("failed to parse or verify jwt: %s", err))
	}

	// Validate standard claims: expiration is always required
	validateOptions := []jwt.ValidateOption{jwt.WithRequiredClaim(jwt.ExpirationKey)}
	if this.clockSkew > 0 {
		validateOptions = append(validateOptions, jwt.WithAcceptableSkew(this.clockSkew))
	}
	if this.issuer != "" {
		validateOptions = append(validateOptions, jwt.WithIssuer(this.issuer))
	}
	if len(this.audience) > 0 {
		expectedAudiences := this.audience
		validateOptions = append(validateOptions, jwt.WithValidator(jwt.ValidatorFunc(func(_ context.Context, t jwt.Token) error {
			tokenAudiences, _ := t.Audience()
			for _, expected := range expectedAudiences {
				if slices.Contains(tokenAudiences, expected) {
					return nil
				}
			}
			return fmt.Errorf("invalid audience: got %v, expected one of %v", tokenAudiences, expectedAudiences)
		})))
	}

	if valErr := jwt.Validate(tok, validateOptions...); valErr != nil {
		return nil, NewError("JwtValidationError", fmt.Sprintf("jwt validation failed: %s", valErr))
	}

	// Convert claims to standard map[string]any
	claimsMap := make(map[string]any)
	for _, key := range tok.Keys() {
		var val any
		Try(func() {
			RaiseNilErr(tok.Get(key, &val))
		}).LogError()
		claimsMap[key] = val
	}

	headersMap, _, unverifiedErr := parseUnverified(tokenString)
	if unverifiedErr != nil || headersMap == nil {
		headersMap = make(map[string]any)
		normalizedToken := strings.TrimSpace(tokenString)
		parts := strings.Split(normalizedToken, ".")
		if len(parts) == 3 {
			if headerBytes, b64Err := base64.RawURLEncoding.DecodeString(parts[0]); b64Err == nil {
				Try(func() {
					RaiseNilErr(json.Unmarshal(headerBytes, &headersMap))
				}).LogError()
			}
		}
	}

	var issuedAt, expiresAt time.Time
	if iat, ok := tok.IssuedAt(); ok {
		issuedAt = iat
	}
	if exp, ok := tok.Expiration(); ok {
		expiresAt = exp
	}

	return NewJwt(tokenString, issuedAt, expiresAt, headersMap, claimsMap), nil
}

// JwxJwtEncoder signs JWT tokens using github.com/lestrrat-go/jwx/v3
type JwxJwtEncoder struct {
	signKey   any
	keyID     string
	algorithm jwa.SignatureAlgorithm
}

// New creates an encoder supporting any RSA, ECDSA, Ed25519 or HMAC key
func (this JwxJwtEncoder) New(signKey any, alg jwa.SignatureAlgorithm, keyID string) *JwxJwtEncoder {
	this.signKey = signKey
	this.algorithm = alg
	this.keyID = keyID
	return &this
}

// NewJwxJwtEncoder creates a new JwxJwtEncoder for the given signing key, signature algorithm, and key ID.
func NewJwxJwtEncoder(signKey any, alg jwa.SignatureAlgorithm, keyID string) *JwxJwtEncoder {
	return JwxJwtEncoder{}.New(signKey, alg, keyID)
}

// Encode builds and signs a JWT token from the provided JwtEncoderParameters.
func (this *JwxJwtEncoder) Encode(params *JwtEncoderParameters) (*Jwt, Error) {
	builder := jwt.NewBuilder()

	if params.ClaimsSet != nil {
		cs := params.ClaimsSet
		if cs.Issuer != "" {
			builder.Issuer(cs.Issuer)
		}
		if cs.Subject != "" {
			builder.Subject(cs.Subject)
		}
		if len(cs.Audience) > 0 {
			builder.Audience(cs.Audience)
		}
		if !cs.ExpiresAt.IsZero() {
			builder.Expiration(cs.ExpiresAt)
		}
		if !cs.NotBefore.IsZero() {
			builder.NotBefore(cs.NotBefore)
		}
		if !cs.IssuedAt.IsZero() {
			builder.IssuedAt(cs.IssuedAt)
		}
		if cs.JWTID != "" {
			builder.JwtID(cs.JWTID)
		}
		for k, v := range cs.Claims {
			builder.Claim(k, v)
		}
	}

	tok, err := builder.Build()
	if err != nil {
		return nil, NewError("JwtBuildError", fmt.Sprintf("failed to build token: %s", err))
	}

	// Sign key setup
	key, err := jwk.Import(this.signKey)
	if err != nil {
		return nil, NewError("JWKImportError", fmt.Sprintf("failed to import jwk from raw key: %s", err))
	}
	if this.keyID != "" {
		Try(func() {
			RaiseNilErr(key.Set(jwk.KeyIDKey, this.keyID))
		}).LogError()
	}
	Try(func() {
		RaiseNilErr(key.Set(jwk.AlgorithmKey, this.algorithm))
	}).LogError()

	signedBytes, err := jwt.Sign(tok, jwt.WithKey(this.algorithm, key))
	if err != nil {
		return nil, NewError("JwtSignError", fmt.Sprintf("failed to sign token: %s", err))
	}

	var issuedAt, expiresAt time.Time
	if params.ClaimsSet != nil {
		issuedAt = params.ClaimsSet.IssuedAt
		expiresAt = params.ClaimsSet.ExpiresAt
	}

	headers := map[string]any{
		"alg": this.algorithm.String(),
		"typ": "JWT",
	}
	if this.keyID != "" {
		headers["kid"] = this.keyID
	}

	claims := make(map[string]any)
	if params.ClaimsSet != nil {
		maps.Copy(claims, params.ClaimsSet.Claims)
		if params.ClaimsSet.Subject != "" {
			claims["sub"] = params.ClaimsSet.Subject
		}
		if params.ClaimsSet.Issuer != "" {
			claims["iss"] = params.ClaimsSet.Issuer
		}
	}

	return NewJwt(string(signedBytes), issuedAt, expiresAt, headers, claims), nil
}
