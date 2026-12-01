package login_test

import (
	"context"
	"io"
	"net/http"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	_ "github.com/BeamFoundry/rays"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/core"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/login"
	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/testing"
)

type loginTxCtxKey struct{}

type loginCtxRoundTripper struct {
	seen []any
}

func (this *loginCtxRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	this.seen = append(this.seen, req.Context().Value(loginTxCtxKey{}))
	body := `{"sub":"u1","name":"Alice"}`
	if strings.Contains(req.URL.Path, "token") {
		body = `{"access_token":"tok","token_type":"Bearer","expires_in":3600}`
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(body)),
		Header:     make(http.Header),
	}, nil
}

var _ = Describe("Login TransactionManager context propagation", func() {
	It("propagates TransactionManager context in token exchange and UserInfo requests", func() {
		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())
		txMgr := GetBeamScopedInstance[TransactionManager]()
		txMgr.SetContext(context.WithValue(context.Background(), loginTxCtxKey{}, "login-span"))
		DeferCleanup(txMgr.ClearContext)

		rt := &loginCtxRoundTripper{}
		httpClient := &http.Client{Transport: rt}
		provider := NewOAuth2LoginAuthenticationProvider(httpClient, nil, nil).WithTransactionManager(txMgr)

		reg := &ClientRegistration{
			RegistrationID: "reg1",
			ClientID:       "cid",
			ClientSecret:   "sec",
			//nolint:gosec // Test fixture URLs
			ProviderDetails: ProviderDetails{
				TokenURI:              "https://idp.example.com/token",
				UserInfoURI:           "https://idp.example.com/userinfo",
				UserNameAttributeName: "sub",
			},
		}
		tok := &OAuth2LoginAuthenticationToken{
			ClientRegistration: reg,
			AuthorizationExchange: OAuth2AuthorizationExchange{
				AuthorizationRequest:  &OAuth2AuthorizationRequest{RedirectURI: "https://app.example.com/cb"},
				AuthorizationResponse: &OAuth2AuthorizationResponse{Code: "code1"},
			},
		}

		res, err := provider.Authenticate(tok)
		Expect(err).ToNot(HaveOccurred())
		Expect(res).NotTo(BeNil())
		Expect(rt.seen).To(Equal([]any{"login-span", "login-span"}))
	})
})
