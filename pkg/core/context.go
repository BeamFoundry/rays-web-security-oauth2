package core

import (
	"context"

	. "github.com/BeamFoundry/rays/pkg/core"
	. "github.com/BeamFoundry/rays/pkg/lang"
)

// ActiveContext returns the [context.Context] bound to the current goroutine
// by txMgr when present, or [context.Background] otherwise.
func ActiveContext(txMgr Optional[TransactionManager]) context.Context {
	if mgr, ok := txMgr.Get(); ok && mgr != nil {
		if ctx := mgr.GetContext(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}
