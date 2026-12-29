package runtime

import (
	"context"

	"github.com/Kadxy/cgw-client/internal/store"
)

// LifecycleHook is an optional extension point invoked during gateway lifecycle
// transitions (reserved for future integrations such as Claude Desktop).
type LifecycleHook interface {
	OnConnect(ctx context.Context, profile *store.Profile) error
	OnDisconnect(ctx context.Context) error
	OnReset(ctx context.Context) error
}

// NoopHook is the default LifecycleHook implementation that performs no action.
type NoopHook struct{}

// OnConnect implements LifecycleHook.
func (NoopHook) OnConnect(context.Context, *store.Profile) error { return nil }

// OnDisconnect implements LifecycleHook.
func (NoopHook) OnDisconnect(context.Context) error { return nil }

// OnReset implements LifecycleHook.
func (NoopHook) OnReset(context.Context) error { return nil }
