package jwt

import (
	"context"
	"crypto/rsa"
	"fmt"
	"io"

	. "github.com/BeamFoundry/rays/pkg/lang"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"golang.org/x/sync/singleflight"
)

// ParseJwtTimestampForTest exposes parseJwtTimestamp for unit tests.
var ParseJwtTimestampForTest = parseJwtTimestamp

// SetRefreshGroupForTest sets the singleflight.Group for testing.
func (this *JwxJwtDecoder) SetRefreshGroupForTest(rg *singleflight.Group) {
	this.refreshGroup = rg
}

// SetCachedSetForTest sets the cachedSet for testing.
func (this *JwxJwtDecoder) SetCachedSetForTest(cs jwk.CachedSet) {
	this.cachedSet = cs
}

// UnregisterRemoteJWKSForTest unregisters the remote JWKS URI from the underlying cache.
func (this *JwxJwtDecoder) UnregisterRemoteJWKSForTest(ctx context.Context) error {
	if err := this.cache.Unregister(ctx, this.jwksURI); err != nil {
		return fmt.Errorf("unregister jwks: %w", err)
	}
	return nil
}

// SetParseUnverifiedForTest sets parseUnverified for unit tests.
func SetParseUnverifiedForTest(fn func(string) (map[string]any, map[string]any, Error)) func() {
	orig := parseUnverified
	parseUnverified = fn
	return func() { parseUnverified = orig }
}

// SetRsaGenerateKeyForTest sets rsaGenerateKey for unit tests.
func SetRsaGenerateKeyForTest(fn func(io.Reader, int) (*rsa.PrivateKey, error)) func() {
	orig := rsaGenerateKey
	rsaGenerateKey = fn
	return func() { rsaGenerateKey = orig }
}
