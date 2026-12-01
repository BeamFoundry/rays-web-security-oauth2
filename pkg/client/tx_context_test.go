package client_test

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	_ "github.com/BeamFoundry/rays"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/client"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/testing"
)

type clientTxCtxKey struct{}

type contextCaptureRoundTripper struct {
	seen []any
}

func (this *contextCaptureRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	this.seen = append(this.seen, req.Context().Value(clientTxCtxKey{}))
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"access_token":"tok","token_type":"Bearer","expires_in":3600}`)),
		Header:     make(http.Header),
	}, nil
}

var _ = Describe("Client TransactionManager context propagation", func() {
	It("propagates TransactionManager context in RefreshToken and ClientCredentials providers", func() {
		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())
		txMgr := GetBeamScopedInstance[TransactionManager]()
		txMgr.SetContext(context.WithValue(context.Background(), clientTxCtxKey{}, "client-span"))
		DeferCleanup(txMgr.ClearContext)

		rt := &contextCaptureRoundTripper{}
		httpClient := &http.Client{Transport: rt}
		rf := NewRefreshTokenAuthorizedClientProvider(httpClient)
		cc := NewClientCredentialsAuthorizedClientProvider(httpClient)
		mgr := NewDefaultOAuth2AuthorizedClientManager(nil, nil, rf, cc).WithTransactionManager(txMgr)
		Expect(mgr.WithTransactionManager(nil)).To(Equal(mgr))

		reg := &ClientRegistration{
			RegistrationID:         "reg1",
			ClientID:               "cid",
			ClientSecret:           "sec",
			AuthorizationGrantType: GrantTypeClientCredentials,
			//nolint:gosec // Test fixture URL
			ProviderDetails: ProviderDetails{TokenURI: "https://auth.example.com/token"},
		}
		_, err := mgr.Authorize(&OAuth2AuthorizeRequest{
			ClientRegistration: reg,
			PrincipalName:      "svc",
		})
		Expect(err).NotTo(HaveOccurred())

		_, err = mgr.Authorize(&OAuth2AuthorizeRequest{
			ClientRegistration: reg,
			PrincipalName:      "user",
			AuthorizedClient: &OAuth2AuthorizedClient{
				AccessToken:  &OAuth2AccessToken{TokenValue: "old", ExpiresAt: time.Now().Add(-time.Minute)},
				RefreshToken: &OAuth2RefreshToken{TokenValue: "ref"},
			},
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(rt.seen).To(Equal([]any{"client-span", "client-span"}))
	})

	It("propagates container-injected TransactionManager via PostConstruct", func() {
		rt := &contextCaptureRoundTripper{}
		httpClient := &http.Client{Transport: rt}
		rf := NewRefreshTokenAuthorizedClientProvider(httpClient)
		cc := NewClientCredentialsAuthorizedClientProvider(httpClient)
		mgr := NewDefaultOAuth2AuthorizedClientManager(nil, nil, rf, cc)

		AddBeamFor(mgr)
		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())

		txMgr := GetBeamScopedInstance[TransactionManager]()
		txMgr.SetContext(context.WithValue(context.Background(), clientTxCtxKey{}, "di-span"))
		DeferCleanup(txMgr.ClearContext)

		reg := &ClientRegistration{
			RegistrationID:         "reg-di",
			ClientID:               "cid",
			ClientSecret:           "sec",
			AuthorizationGrantType: GrantTypeClientCredentials,
			//nolint:gosec // Test fixture URL
			ProviderDetails: ProviderDetails{TokenURI: "https://auth.example.com/token"},
		}
		_, err := mgr.Authorize(&OAuth2AuthorizeRequest{
			ClientRegistration: reg,
			PrincipalName:      "svc",
		})
		Expect(err).NotTo(HaveOccurred())
		Expect(rt.seen).To(Equal([]any{"di-span"}))
		Expect((&DefaultOAuth2AuthorizedClientManager{}).PostConstruct()).To(Succeed())
	})
})
