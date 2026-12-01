package jwt_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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
})
