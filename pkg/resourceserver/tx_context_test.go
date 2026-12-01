package resourceserver_test

import (
	"context"
	"io"
	"net/http"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	_ "github.com/BeamFoundry/rays"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/jwt"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/resourceserver"
	. "github.com/BeamFoundry/rays-web-security/pkg/config"
	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/testing"
	"github.com/lestrrat-go/jwx/v3/jwk"
)

type rsTxCtxKey struct{}

type rsCtxRoundTripper struct {
	seen []any
}

func (this *rsCtxRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	this.seen = append(this.seen, req.Context().Value(rsTxCtxKey{}))
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"active":true,"sub":"alice","scope":"read"}`)),
		Header:     make(http.Header),
	}, nil
}

var _ = Describe("ResourceServer TransactionManager context propagation", func() {
	It("propagates TransactionManager context from BearerTokenAuthenticationFilter to introspector and JwxJwtDecoder", func() {
		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())

		txMgr := GetBeamScopedInstance[TransactionManager]()
		txMgr.SetContext(context.WithValue(context.Background(), rsTxCtxKey{}, "rs-span"))
		DeferCleanup(txMgr.ClearContext)

		rt := &rsCtxRoundTripper{}
		introspector := NewNimbusOpaqueTokenIntrospector("https://auth.example.com/introspect", "cid", "sec").
			WithHTTPClient(&http.Client{Transport: rt})

		secBuilder := &HttpSecurityBuilder{}
		sec := secBuilder.Build()
		sec.SecurityFilters()["bearerTokenAuthenticationFilter"] = &BearerTokenConfig{
			JwtDecoder:              NewJwxJwtDecoderWithKeySet(jwk.NewSet()),
			OpaqueTokenIntrospector: introspector,
		}

		filter := GetBeamScopedInstance[*BearerTokenAuthenticationFilter]()
		ctx := context.WithValue(context.Background(), PrototypeContextParentInstance, sec)
		Expect(filter.WithContext(ctx)).To(Succeed())

		principal, err := introspector.Introspect("tok-123")
		Expect(err).NotTo(HaveOccurred())
		Expect(principal.GetName()).To(Equal("alice"))
		Expect(rt.seen).To(Equal([]any{"rs-span"}))
	})
})
