package main

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

const (
	statusEventName      = "cgw:status"
	requestQuitEventName = "cgw:request-quit"
)

// GatewayService exposes the typed Wails v3 backend methods consumed by app/frontend/src/lib/bridge.ts.
// Every exported method name and parameter list matches Call.ByName("main.GatewayService.<Method>", ...).
type GatewayService struct {
	controller *cgwruntime.Controller
	logger     *slog.Logger

	mu     sync.RWMutex
	onQuit func()

	shutdownOnce sync.Once
	shutdownErr  error
}

// NewGatewayService constructs a Wails service backed by the shared runtime Controller.
func NewGatewayService(
	controller *cgwruntime.Controller,
	onQuit func(),
	logger *slog.Logger,
) *GatewayService {
	if logger == nil {
		logger = slog.Default()
	}
	return &GatewayService{
		controller: controller,
		onQuit:     onQuit,
		logger:     logger,
	}
}

// setQuitHandler updates the callback invoked after clean shutdown inside Quit.
// Unexported so Wails v3 does not expose it as a frontend RPC binding.
func (s *GatewayService) setQuitHandler(fn func()) {
	s.mu.Lock()
	s.onQuit = fn
	s.mu.Unlock()
}

// Status returns the current runtime state snapshot for the popover UI.
func (s *GatewayService) Status(ctx context.Context) (cgwruntime.Snapshot, error) {
	snap, err := s.controller.Snapshot(ctx)
	if err != nil {
		s.logger.Debug("snapshot inspection reported warning", "err", err)
	}
	return snap, nil
}

// Enroll redeems an enrollment code, stores the sealed profile, and connects immediately.
func (s *GatewayService) Enroll(
	ctx context.Context,
	code string,
	alias string,
) (cgwruntime.Snapshot, error) {
	if _, err := s.controller.Enroll(ctx, cgwruntime.EnrollOptions{
		Code:  code,
		Alias: alias,
	}); err != nil {
		return s.boundaryError(ctx, "enroll", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// Connect starts the local proxy and activates ~/.claude/* for the selected profile.
func (s *GatewayService) Connect(ctx context.Context) (cgwruntime.Snapshot, error) {
	if err := s.controller.Connect(ctx); err != nil {
		return s.boundaryError(ctx, "connect", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// Disconnect closes active tunnels, disarms the crash watchdog, and restores ~/.claude/*.
func (s *GatewayService) Disconnect(ctx context.Context) (cgwruntime.Snapshot, error) {
	if err := s.controller.Disconnect(ctx); err != nil {
		return s.boundaryError(ctx, "disconnect", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// SwitchProfile switches the active profile (hot-swapping tunnels and config when connected).
func (s *GatewayService) SwitchProfile(
	ctx context.Context,
	profileID string,
) (cgwruntime.Snapshot, error) {
	if _, err := s.controller.SwitchProfile(ctx, profileID); err != nil {
		return s.boundaryError(ctx, "switch_profile", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// RemoveProfile deletes a stored profile, falling back cleanly if it was active.
func (s *GatewayService) RemoveProfile(
	ctx context.Context,
	profileID string,
) (cgwruntime.Snapshot, error) {
	if _, err := s.controller.RemoveProfile(ctx, profileID); err != nil {
		return s.boundaryError(ctx, "remove_profile", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// Restore restores ~/.claude/* to its pre-gateway state while keeping saved profiles intact.
func (s *GatewayService) Restore(ctx context.Context) (cgwruntime.Snapshot, error) {
	if _, err := s.controller.Restore(ctx, false); err != nil {
		return s.boundaryError(ctx, "restore", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// Reset disconnects, restores ~/.claude/*, and purges all stored profiles and local gateway state.
func (s *GatewayService) Reset(ctx context.Context) (cgwruntime.Snapshot, error) {
	if err := s.controller.Reset(ctx); err != nil {
		return s.boundaryError(ctx, "reset", err)
	}
	return s.snapshotAfterMutation(ctx)
}

// Quit shuts down the proxy, restores ~/.claude/* synchronously, and exits the application.
func (s *GatewayService) Quit(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()

	err := s.shutdown(shutdownCtx)

	s.mu.RLock()
	quitFn := s.onQuit
	s.mu.RUnlock()
	if quitFn != nil {
		quitFn()
	}

	if err != nil {
		return errors.New(cgwruntime.FriendlyError(err))
	}
	return nil
}

// shutdown executes Controller.Shutdown synchronously at most once across all exit paths.
// Unexported so Wails v3 does not expose it as a frontend RPC binding.
func (s *GatewayService) shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		if ctx == nil {
			ctx = context.Background()
		}
		err := s.controller.Shutdown(ctx)
		if err != nil {
			s.logger.Warn("runtime shutdown completed with error", "err", err)
		}
		s.shutdownErr = err
	})
	return s.shutdownErr
}

func (s *GatewayService) snapshotAfterMutation(ctx context.Context) (cgwruntime.Snapshot, error) {
	snap, err := s.controller.Snapshot(ctx)
	if err != nil {
		s.logger.Debug("post-mutation snapshot inspection warning", "err", err)
	}
	return snap, nil
}

func (s *GatewayService) boundaryError(
	ctx context.Context,
	op string,
	err error,
) (cgwruntime.Snapshot, error) {
	s.logger.Warn("gateway service operation failed", "op", op, "err", err)
	snap, _ := s.controller.Snapshot(ctx)
	return snap, errors.New(cgwruntime.FriendlyError(err))
}
