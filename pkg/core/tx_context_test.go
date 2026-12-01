package core_test

import (
	"context"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	_ "github.com/BeamFoundry/rays"
	. "github.com/BeamFoundry/rays-web-security-oauth2/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/lang"
	. "github.com/BeamFoundry/rays/pkg/testing"
)

type activeCtxKey struct{}

var _ = Describe("ActiveContext", func() {
	It("returns the bound TransactionManager context when present and Background otherwise", func() {
		Expect(ActiveContext(Optional[TransactionManager]{})).To(Equal(context.Background()))

		GetContainer().EnableScanning()
		Expect(GetContainer().Initialize()).To(Succeed())
		txMgr := GetBeamScopedInstance[TransactionManager]()
		boundCtx := context.WithValue(context.Background(), activeCtxKey{}, "trace-123")
		txMgr.SetContext(boundCtx)
		DeferCleanup(txMgr.ClearContext)

		resolved := ActiveContext(OptionalOf(txMgr))
		Expect(resolved.Value(activeCtxKey{})).To(Equal("trace-123"))
	})
})
