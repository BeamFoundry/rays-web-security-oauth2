package jwt_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	_ "github.com/BeamFoundry/rays"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/jwt"
	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/testing"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

type jwtTxCtxKey struct{}

type jwksCtxTransport struct {
	base    http.RoundTripper
	onFetch func()
	seen    []any
	mu      sync.Mutex
}

func (this *jwksCtxTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	this.mu.Lock()
	val := req.Context().Value(jwtTxCtxKey{})
	this.seen = append(this.seen, val)
	cb := this.onFetch
	this.mu.Unlock()
	if val != nil {
		req = req.Clone(req.Context())
		req.Header.Set("X-Has-Span", "1")
		if cb != nil {
			cb()
		}
	}
	resp, err := this.base.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("roundtrip: %w", err)
	}
	return resp, nil
}

var _ = Describe("JwxJwtDecoder TransactionManager", func() {
	It("accepts WithTransactionManager and decodes with bound context", func() {
		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())
		txMgr := GetBeamScopedInstance[TransactionManager]()
		txMgr.SetContext(context.WithValue(context.Background(), jwtTxCtxKey{}, "jwt-trace"))
		DeferCleanup(txMgr.ClearContext)

		privKey, err := rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
		pubJwk, err := jwk.Import(privKey.Public())
		Expect(err).NotTo(HaveOccurred())
		Expect(pubJwk.Set(jwk.KeyIDKey, "k1")).To(Succeed())
		Expect(pubJwk.Set(jwk.AlgorithmKey, jwa.RS256().String())).To(Succeed())

		set := jwk.NewSet()
		Expect(set.AddKey(pubJwk)).To(Succeed())

		tok, err := jwt.NewBuilder().
			Subject("alice").
			Expiration(time.Now().Add(time.Minute)).
			Build()
		Expect(err).NotTo(HaveOccurred())

		privJwk, err := jwk.Import(privKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(privJwk.Set(jwk.KeyIDKey, "k1")).To(Succeed())
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), privJwk))
		Expect(err).NotTo(HaveOccurred())

		decoder := NewJwxJwtDecoderWithKeySet(set).WithTransactionManager(txMgr)
		decoded, decErr := decoder.Decode(string(signed))
		Expect(decErr).NotTo(HaveOccurred())
		Expect(decoded.Subject()).To(Equal("alice"))
	})

	It("propagates TransactionManager context to remote JWKS refresh and detaches from caller cancellation", func() {
		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())
		txMgr := GetBeamScopedInstance[TransactionManager]()

		privKey, err := rsa.GenerateKey(rand.Reader, 2048)
		Expect(err).NotTo(HaveOccurred())
		pubJwk, err := jwk.Import(privKey.Public())
		Expect(err).NotTo(HaveOccurred())
		Expect(pubJwk.Set(jwk.KeyIDKey, "k-remote")).To(Succeed())
		Expect(pubJwk.Set(jwk.AlgorithmKey, jwa.RS256().String())).To(Succeed())

		set := jwk.NewSet()
		Expect(set.AddKey(pubJwk)).To(Succeed())
		jwksJSON, err := json.Marshal(set)
		Expect(err).NotTo(HaveOccurred())

		var allowSuccess sync.Mutex
		readyForDecode := false
		regDone := make(chan struct{})
		var regOnce sync.Once

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			allowSuccess.Lock()
			ok := readyForDecode && r.Header.Get("X-Has-Span") == "1"
			allowSuccess.Unlock()
			if !ok {
				w.WriteHeader(http.StatusServiceUnavailable)
				regOnce.Do(func() { close(regDone) })
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, writeErr := w.Write(jwksJSON)
			Expect(writeErr).NotTo(HaveOccurred())
		}))
		DeferCleanup(srv.Close)

		callerCtx, cancelCaller := context.WithCancel(context.WithValue(context.Background(), jwtTxCtxKey{}, "jwks-span"))
		DeferCleanup(cancelCaller)

		origTransport := http.DefaultTransport
		capture := &jwksCtxTransport{base: origTransport}
		http.DefaultTransport = capture
		DeferCleanup(func() {
			http.DefaultTransport = origTransport
		})

		tok, err := jwt.NewBuilder().
			Subject("bob").
			Expiration(time.Now().Add(time.Minute)).
			Build()
		Expect(err).NotTo(HaveOccurred())

		privJwk, err := jwk.Import(privKey)
		Expect(err).NotTo(HaveOccurred())
		Expect(privJwk.Set(jwk.KeyIDKey, "k-remote")).To(Succeed())
		signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), privJwk))
		Expect(err).NotTo(HaveOccurred())

		decoder := NewJwxJwtDecoderWithRemoteJWKS(srv.URL).WithTransactionManager(txMgr)

		// Wait for the registration-time background fetch to complete and fail (503)
		// so the cache stays unready until Decode runs.
		Eventually(regDone, 2*time.Second).Should(BeClosed())

		capture.mu.Lock()
		capture.seen = nil
		capture.onFetch = func() {
			// Cancel caller context while the Decode-time JWKS request is in flight;
			// WithoutCancel must keep the shared refresh alive.
			cancelCaller()
		}
		capture.mu.Unlock()

		allowSuccess.Lock()
		readyForDecode = true
		allowSuccess.Unlock()

		txMgr.SetContext(callerCtx)
		DeferCleanup(txMgr.ClearContext)

		decoded, decErr := decoder.Decode(string(signed))
		Expect(decErr).NotTo(HaveOccurred())
		Expect(decoded.Subject()).To(Equal("bob"))

		capture.mu.Lock()
		seen := append([]any(nil), capture.seen...)
		capture.mu.Unlock()
		Expect(seen).To(ContainElement("jwks-span"))

		// Subsequent Decode uses the populated cache without issuing another HTTP fetch.
		decoded2, decErr2 := decoder.Decode(string(signed))
		Expect(decErr2).NotTo(HaveOccurred())
		Expect(decoded2.Subject()).To(Equal("bob"))
		capture.mu.Lock()
		Expect(capture.seen).To(HaveLen(len(seen)))
		capture.mu.Unlock()

		// LookupResource error is surfaced when the URI is unregistered.
		Expect(decoder.UnregisterRemoteJWKSForTest(context.Background())).To(Succeed())
		_, unregErr := decoder.Decode(string(signed))
		Expect(unregErr).To(HaveOccurred())
	})
})
