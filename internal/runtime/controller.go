// Package runtime provides the unified lifecycle Controller shared by both
// cmd/cgw-cli (ModeDirect) and the Wails v3 desktop tray client (ModeProxy).
package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Kadxy/cgw-client/internal/claudecfg"
	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/proxy"
	"github.com/Kadxy/cgw-client/internal/store"
)

const (
	// EnvControlURL overrides the default control-plane HTTPS URL.
	EnvControlURL = "CGW_CONTROL_URL"

	notifySnapshotTimeout = 2 * time.Second
)

// ErrNoProfile indicates an operation requires at least one enrolled profile.
var ErrNoProfile = errors.New("runtime: no profile available")

// ProfileSummary is the safe UI/CLI projection of a stored profile containing no private keys.
type ProfileSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	LocalAlias    string `json:"localAlias,omitempty"`
	PlanType      string `json:"planType"`
	RateLimitTier string `json:"rateLimitTier,omitempty"`
	DisplayEmail  string `json:"displayEmail"`
	DisplayName   string `json:"displayName"`
	GatewayHost   string `json:"gatewayHost"`
	GatewayPort   int    `json:"gatewayPort"`
	CertExpiresAt string `json:"certExpiresAt"`
	EnrolledAt    string `json:"enrolledAt"`
}

// Snapshot represents the unified runtime state consumed by CLI status and the Wails v3 frontend.
type Snapshot struct {
	IsConnected         bool             `json:"connected"`
	HasProfile          bool             `json:"hasProfile"`
	ActiveProfileID     string           `json:"activeProfileId"`
	Mode                string           `json:"mode,omitempty"`
	ListenAddr          string           `json:"listenAddr"`
	ClaudeDir           string           `json:"claudeDir,omitempty"`
	StateDir            string           `json:"stateDir,omitempty"`
	IsConfigPatched     bool             `json:"configPatched"`
	IsConfigDirty       bool             `json:"configDirty"`
	HasMacKeychainCreds bool             `json:"hasMacKeychainCreds"`
	KeychainNote        string           `json:"keychainNote"`
	RequestsTotal       int64            `json:"requestsTotal"`
	ErrorsTotal         int64            `json:"errorsTotal"`
	LastError           string           `json:"lastError"`
	Profiles            []ProfileSummary `json:"profiles"`
}

// Options configures a runtime Controller.
type Options struct {
	Mode               claudecfg.Mode
	ControlURL         string
	ClientVersion      string
	ClientOS           string
	HTTPClient         *http.Client
	ClaudeDir          string
	HomeDir            string
	StateDir           string
	KeySeed            string
	ListenAddr         string
	CanFallbackPort    bool
	IsDirectPrivate    *bool
	HostFingerprint    string
	IsPersist          bool
	UseWatchdog        bool
	WatchdogExecutable string
	WatchdogExtraArgs  []string
	Hook               LifecycleHook
	OnChange           func(Snapshot)
	Logger             *slog.Logger
}

// EnrollOptions configures a single enrollment redemption call.
type EnrollOptions struct {
	Code       string
	ControlURL string
	Alias      string
}

// Controller orchestrates enrollment, multi-profile storage, Claude Code config patching,
// local TLS 1.3 mTLS proxying, crash watchdog management, and lifecycle hooks.
type Controller struct {
	opts         Options
	mode         claudecfg.Mode
	targets      claudecfg.TargetPaths
	store        *store.Store
	enrollClient *enroll.Client
	proxy        *proxy.Server
	hook         LifecycleHook
	logger       *slog.Logger

	// opMu serializes mutating lifecycle transitions.
	opMu sync.Mutex

	mu              sync.RWMutex
	activeProfileID string
	isConnected     bool
	lastError       string
	watchdog        *claudecfg.Watchdog
}

// New constructs a Controller configured for either ModeDirect or ModeProxy.
func New(opts Options) (*Controller, error) {
	if opts.Mode != claudecfg.ModeDirect && opts.Mode != claudecfg.ModeProxy {
		return nil, fmt.Errorf("runtime: unsupported mode %q", opts.Mode.String())
	}

	targets, err := claudecfg.ResolveTargets(opts.ClaudeDir, opts.HomeDir, opts.StateDir)
	if err != nil {
		return nil, fmt.Errorf("runtime: resolve targets: %w", err)
	}

	st, err := store.New(store.Options{
		BaseDir: targets.StateDir,
		KeySeed: opts.KeySeed,
	})
	if err != nil {
		return nil, fmt.Errorf("runtime: open store: %w", err)
	}

	controlURL := resolveControlURL(opts.ControlURL)
	enrollClient := enroll.New(enroll.Options{
		BaseURL:       controlURL,
		HTTPClient:    opts.HTTPClient,
		ClientVersion: opts.ClientVersion,
		ClientOS:      opts.ClientOS,
	})

	hook := opts.Hook
	if hook == nil {
		hook = NoopHook{}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	c := &Controller{
		opts:         opts,
		mode:         opts.Mode,
		targets:      targets,
		store:        st,
		enrollClient: enrollClient,
		hook:         hook,
		logger:       logger,
	}

	if opts.Mode == claudecfg.ModeProxy {
		c.proxy = proxy.New(proxy.Options{
			ListenAddr:      opts.ListenAddr,
			CanFallbackPort: opts.CanFallbackPort,
			IsDirectPrivate: opts.IsDirectPrivate,
			HostFingerprint: opts.HostFingerprint,
			Logger:          logger,
			OnError:         c.handleProxyError,
			OnSuccess:       c.handleProxySuccess,
		})
	}

	c.loadInitialProfile()
	return c, nil
}

// FriendlyError translates runtime, store, enrollment, and proxy errors into concise Chinese messages.
func FriendlyError(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, ErrNoProfile):
		return "尚无可用配置文件，请先使用激活码激活"
	case errors.Is(err, store.ErrNotFound):
		return "未找到指定的配置文件"
	case errors.Is(err, store.ErrAmbiguousProfile):
		return "匹配到多个配置文件，请输入更完整的名称或 ID"
	case errors.Is(err, store.ErrSealDecrypt):
		return "本地凭证已失效或来自其他设备，请重新接入"
	case errors.Is(err, store.ErrInvalidProfile):
		return "本地配置文件格式异常，请重新接入"
	default:
		return enroll.FriendlyError(err)
	}
}

// Start binds the local proxy listener in ModeProxy (no-op in ModeDirect).
func (c *Controller) Start(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	if c.mode != claudecfg.ModeProxy || c.proxy == nil {
		return "", nil
	}
	addr, err := c.proxy.Start(ctx)
	if err != nil {
		return "", fmt.Errorf("runtime: start proxy: %w", err)
	}
	return addr, nil
}

// ListenAddr returns the active proxy listen address in ModeProxy (or empty string in ModeDirect).
func (c *Controller) ListenAddr() string {
	if c.proxy == nil {
		return ""
	}
	return c.proxy.ListenAddr()
}

// Mode returns the Controller's configured activation mode.
func (c *Controller) Mode() claudecfg.Mode {
	return c.mode
}

// Targets returns the resolved Claude Code and ~/.cgw filesystem paths.
func (c *Controller) Targets() claudecfg.TargetPaths {
	return c.targets
}

// ProxyStats returns live atomic proxy traffic counters (zero values in ModeDirect).
func (c *Controller) ProxyStats() proxy.Stats {
	if c.proxy == nil {
		return proxy.Stats{}
	}
	return c.proxy.Stats()
}

// Enroll redeems a one-time enrollment code, saves the sealed profile, and activates/connects it.
// The HTTP call runs outside opMu so Shutdown/Disconnect never block behind slow networks.
func (c *Controller) Enroll(ctx context.Context, opts EnrollOptions) (*store.Profile, error) {
	if ctx == nil {
		ctx = context.TODO()
	}

	client := c.enrollClient
	if customURL := strings.TrimSpace(opts.ControlURL); customURL != "" {
		client = enroll.New(enroll.Options{
			BaseURL:       customURL,
			HTTPClient:    c.opts.HTTPClient,
			ClientVersion: c.opts.ClientVersion,
			ClientOS:      c.opts.ClientOS,
		})
	}

	resp, err := client.Enroll(ctx, opts.Code)
	if err != nil {
		return nil, fmt.Errorf("runtime: enroll: %w", err)
	}

	prof, err := store.ProfileFromEnroll(resp, client.BaseURL(), opts.Alias)
	if err != nil {
		return nil, fmt.Errorf("runtime: build profile: %w", err)
	}

	c.opMu.Lock()
	err = c.saveAndActivateLocked(ctx, prof)
	c.opMu.Unlock()

	c.notifyChange(ctx)
	if err != nil {
		return nil, err
	}
	return prof, nil
}

// UseProfile selects and activates a stored profile by exact ID, alias, name, or unique prefix.
func (c *Controller) UseProfile(ctx context.Context, idOrName string) (*store.Profile, error) {
	return c.SwitchProfile(ctx, idOrName)
}

// SwitchProfile selects a stored profile; in ModeDirect it activates it immediately,
// and in ModeProxy it hot-swaps the active proxy/config if connected or selects it for next Connect.
func (c *Controller) SwitchProfile(ctx context.Context, idOrName string) (*store.Profile, error) {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	prof, err := c.switchProfileLocked(ctx, idOrName)
	c.opMu.Unlock()

	c.notifyChange(ctx)
	if err != nil {
		return nil, err
	}
	return prof, nil
}

// Connect activates the selected profile (starting the local proxy and watchdog in ModeProxy).
func (c *Controller) Connect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	err := c.connectLocked(ctx)
	c.opMu.Unlock()

	c.notifyChange(ctx)
	return err
}

// Disconnect disables forwarding, closes active tunnels, invokes OnDisconnect,
// restores ~/.claude/* (unless persistent), and disarms the crash watchdog.
func (c *Controller) Disconnect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	err := c.disconnectLocked(ctx, false)
	c.opMu.Unlock()

	c.notifyChange(ctx)
	return err
}

// RemoveProfile deletes a stored profile. If it was active, switches to the next remaining profile
// or cleanly restores ~/.claude/* when no profiles remain.
func (c *Controller) RemoveProfile(ctx context.Context, idOrName string) (*store.Profile, error) {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	removed, err := c.removeProfileLocked(ctx, idOrName)
	c.opMu.Unlock()

	c.notifyChange(ctx)
	if err != nil {
		return nil, err
	}
	return removed, nil
}

// Restore force-restores ~/.claude/* regardless of persistence settings.
// When purgeAll is true, all stored profiles and ~/.cgw/ state are also purged.
func (c *Controller) Restore(ctx context.Context, purgeAll bool) (bool, error) {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	restored, err := c.restoreLocked(ctx, purgeAll)
	c.opMu.Unlock()

	c.notifyChange(ctx)
	return restored, err
}

// Reset disconnects, restores ~/.claude/*, invokes OnReset, and purges all stored profiles and state.
func (c *Controller) Reset(ctx context.Context) error {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	_, err := c.restoreLocked(ctx, true)
	if c.proxy != nil {
		c.proxy.ResetStats()
	}
	c.opMu.Unlock()

	c.notifyChange(ctx)
	return err
}

// Shutdown cleanly disconnects, restores config when non-persistent, disarms the watchdog,
// and shuts down the local proxy listener.
func (c *Controller) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.TODO()
	}

	c.opMu.Lock()
	disconnectErr := c.disconnectLocked(ctx, false)
	var proxyErr error
	if c.proxy != nil {
		proxyErr = c.proxy.Shutdown(ctx)
	}
	c.opMu.Unlock()

	return errors.Join(disconnectErr, proxyErr)
}

// Snapshot returns the current point-in-time state for UI rendering or CLI inspection.
func (c *Controller) Snapshot(ctx context.Context) (Snapshot, error) {
	if ctx == nil {
		ctx = context.TODO()
	}

	profiles, listErr := c.store.ListProfiles()
	if listErr != nil {
		profiles = []*store.Profile{}
	}

	cfgStatus, inspectErr := claudecfg.Inspect(ctx, claudecfg.InspectOptions{
		ClaudeDir: c.targets.ClaudeDir,
		HomeDir:   c.targets.HomeDir,
		StateDir:  c.targets.StateDir,
		Store:     c.store,
	})

	c.mu.RLock()
	activeID := c.activeProfileID
	isProxyConnected := c.isConnected
	lastErr := c.lastError
	c.mu.RUnlock()

	activeID = c.resolveSnapshotActiveID(activeID, cfgStatus.ProfileID, profiles)

	summaries := make([]ProfileSummary, 0, len(profiles))
	for _, p := range profiles {
		summaries = append(summaries, summarizeProfile(p))
	}

	var (
		listenAddr  string
		stats       proxy.Stats
		isConnected bool
		isDirty     bool
	)
	if c.mode == claudecfg.ModeProxy {
		if c.proxy != nil {
			listenAddr = c.proxy.ListenAddr()
			stats = c.proxy.Stats()
		}
		isConnected = isProxyConnected
		isStaleProxySession := !c.opts.IsPersist &&
			!isProxyConnected &&
			cfgStatus.IsActive &&
			cfgStatus.Mode == claudecfg.ModeProxy
		isDirty = cfgStatus.IsDirty || isStaleProxySession
	} else {
		isConnected = cfgStatus.IsActive
		isDirty = cfgStatus.IsDirty
	}

	if lastErr == "" && listErr != nil {
		lastErr = FriendlyError(listErr)
	}

	snap := Snapshot{
		IsConnected:         isConnected,
		HasProfile:          len(summaries) > 0,
		ActiveProfileID:     activeID,
		Mode:                c.mode.String(),
		ListenAddr:          listenAddr,
		ClaudeDir:           cfgStatus.ClaudeDir,
		StateDir:            c.targets.StateDir,
		IsConfigPatched:     cfgStatus.IsActive,
		IsConfigDirty:       isDirty,
		HasMacKeychainCreds: cfgStatus.HasMacKeychainCreds,
		KeychainNote:        cfgStatus.KeychainNote,
		RequestsTotal:       stats.RequestsTotal,
		ErrorsTotal:         stats.ErrorsTotal,
		LastError:           lastErr,
		Profiles:            summaries,
	}

	return snap, errors.Join(listErr, inspectErr)
}

func (c *Controller) loadInitialProfile() {
	var selected *store.Profile

	if active, exists, err := c.store.ActiveState(); err == nil && exists && active.ActiveProfileID != "" {
		if prof, getErr := c.store.GetProfile(active.ActiveProfileID); getErr == nil {
			selected = prof
		} else if !errors.Is(getErr, store.ErrNotFound) {
			c.logger.Warn(
				"failed to load active profile",
				"profileId", active.ActiveProfileID,
				"err", getErr,
			)
			c.lastError = FriendlyError(getErr)
		}
	}

	if selected == nil {
		profiles, err := c.store.ListProfiles()
		if err != nil {
			c.logger.Warn("failed to list stored profiles on startup", "err", err)
			if c.lastError == "" {
				c.lastError = FriendlyError(err)
			}
			return
		}
		if len(profiles) > 0 {
			selected = profiles[0]
		}
	}

	if selected == nil {
		return
	}

	c.activeProfileID = selected.ProfileID
	if c.proxy != nil {
		if err := c.proxy.ApplyProfile(selected); err != nil {
			c.logger.Warn(
				"failed to apply initial profile to proxy",
				"profileId", selected.ProfileID,
				"err", err,
			)
			c.lastError = FriendlyError(err)
		}
	}
}

func (c *Controller) saveAndActivateLocked(ctx context.Context, prof *store.Profile) error {
	if err := c.store.SaveProfile(prof); err != nil {
		return fmt.Errorf("runtime: save profile: %w", err)
	}

	c.mu.Lock()
	c.activeProfileID = prof.ProfileID
	c.lastError = ""
	c.mu.Unlock()

	if c.mode == claudecfg.ModeDirect {
		if err := c.activateDirectLocked(ctx, prof); err != nil {
			return err
		}
		return nil
	}

	return c.connectProfileLocked(ctx, prof)
}

func (c *Controller) switchProfileLocked(ctx context.Context, idOrName string) (*store.Profile, error) {
	prof, err := c.store.FindProfile(idOrName)
	if err != nil {
		return nil, fmt.Errorf("runtime: find profile %q: %w", idOrName, err)
	}

	if c.mode == claudecfg.ModeDirect {
		if err := c.activateDirectLocked(ctx, prof); err != nil {
			return nil, err
		}
		c.mu.Lock()
		c.activeProfileID = prof.ProfileID
		c.lastError = ""
		c.mu.Unlock()
		return prof, nil
	}

	if err := c.proxy.ApplyProfile(prof); err != nil {
		return nil, fmt.Errorf("runtime: apply profile to proxy: %w", err)
	}

	c.mu.Lock()
	c.activeProfileID = prof.ProfileID
	wasConnected := c.isConnected
	c.lastError = ""
	c.mu.Unlock()

	if !wasConnected {
		if err := c.store.SetActiveState(store.ActiveState{
			ActiveProfileID: prof.ProfileID,
			Mode:            c.mode.String(),
			UpdatedAt:       time.Now().UTC(),
		}); err != nil {
			return nil, fmt.Errorf("runtime: persist active selection: %w", err)
		}
		return prof, nil
	}

	proxyURL := "http://" + c.proxy.ListenAddr()
	if err := c.activateClaudeConfigLocked(
		ctx,
		claudecfg.ModeProxy,
		prof,
		proxyURL,
	); err != nil {
		return nil, err
	}
	if err := c.hook.OnConnect(ctx, prof); err != nil {
		return nil, fmt.Errorf("runtime: lifecycle hook on connect: %w", err)
	}
	return prof, nil
}

func (c *Controller) connectLocked(ctx context.Context) error {
	prof, err := c.resolveTargetProfileLocked()
	if err != nil {
		return err
	}
	if c.mode == claudecfg.ModeDirect {
		if err := c.activateDirectLocked(ctx, prof); err != nil {
			return err
		}
		c.mu.Lock()
		c.activeProfileID = prof.ProfileID
		c.lastError = ""
		c.mu.Unlock()
		return nil
	}
	return c.connectProfileLocked(ctx, prof)
}

func (c *Controller) connectProfileLocked(ctx context.Context, prof *store.Profile) error {
	listenAddr, err := c.proxy.Start(ctx)
	if err != nil {
		return fmt.Errorf("runtime: start proxy: %w", err)
	}
	if err := c.proxy.ApplyProfile(prof); err != nil {
		return fmt.Errorf("runtime: apply profile to proxy: %w", err)
	}

	proxyURL := "http://" + listenAddr
	if err := c.activateClaudeConfigLocked(
		ctx,
		claudecfg.ModeProxy,
		prof,
		proxyURL,
	); err != nil {
		return err
	}

	c.armWatchdogIfNeededLocked()
	c.proxy.SetConnected(true)

	if err := c.hook.OnConnect(ctx, prof); err != nil {
		c.proxy.SetConnected(false)
		if !c.opts.IsPersist {
			_, _ = claudecfg.Restore(ctx, c.restoreOptions())
			c.disarmWatchdogLocked()
		}
		return fmt.Errorf("runtime: lifecycle hook on connect: %w", err)
	}

	c.mu.Lock()
	c.activeProfileID = prof.ProfileID
	c.isConnected = true
	c.lastError = ""
	c.mu.Unlock()
	return nil
}

func (c *Controller) activateDirectLocked(ctx context.Context, prof *store.Profile) error {
	if err := c.activateClaudeConfigLocked(
		ctx,
		claudecfg.ModeDirect,
		prof,
		"",
	); err != nil {
		return err
	}
	if err := c.hook.OnConnect(ctx, prof); err != nil {
		return fmt.Errorf("runtime: lifecycle hook on connect: %w", err)
	}
	return nil
}

func (c *Controller) activateClaudeConfigLocked(
	ctx context.Context,
	mode claudecfg.Mode,
	prof *store.Profile,
	proxyURL string,
) error {
	_, err := claudecfg.Activate(ctx, claudecfg.ActivateOptions{
		Mode:      mode,
		Profile:   prof,
		Store:     c.store,
		ProxyURL:  proxyURL,
		ClaudeDir: c.targets.ClaudeDir,
		HomeDir:   c.targets.HomeDir,
		StateDir:  c.targets.StateDir,
		IsPersist: c.opts.IsPersist,
		PID:       os.Getpid(),
		Logger:    c.logger,
	})
	if err != nil {
		return fmt.Errorf("runtime: activate claude config: %w", err)
	}
	return nil
}

func (c *Controller) disconnectLocked(ctx context.Context, isForceRestore bool) error {
	c.mu.Lock()
	wasConnected := c.isConnected
	c.isConnected = false
	c.mu.Unlock()

	if c.proxy != nil {
		c.proxy.SetConnected(false)
	}

	var hookErr error
	if wasConnected {
		if err := c.hook.OnDisconnect(ctx); err != nil {
			hookErr = fmt.Errorf("runtime: lifecycle hook on disconnect: %w", err)
		}
	}

	var restoreErr error
	var isRestored bool
	shouldRestore := isForceRestore || c.mode == claudecfg.ModeDirect || !c.opts.IsPersist
	if shouldRestore {
		restored, err := claudecfg.Restore(ctx, c.restoreOptions())
		if err != nil {
			restoreErr = fmt.Errorf("runtime: restore claude config: %w", err)
		}
		isRestored = restored
	}

	if !wasConnected && c.mode == claudecfg.ModeDirect && isRestored {
		if err := c.hook.OnDisconnect(ctx); err != nil {
			hookErr = fmt.Errorf("runtime: lifecycle hook on disconnect: %w", err)
		}
	}

	if restoreErr == nil {
		c.disarmWatchdogLocked()
	}

	return errors.Join(hookErr, restoreErr)
}

func (c *Controller) restoreLocked(ctx context.Context, purgeAll bool) (bool, error) {
	c.mu.Lock()
	wasConnected := c.isConnected
	c.isConnected = false
	c.mu.Unlock()

	if c.proxy != nil {
		c.proxy.SetConnected(false)
	}

	var hookDisconnectErr error
	if wasConnected {
		if err := c.hook.OnDisconnect(ctx); err != nil {
			hookDisconnectErr = fmt.Errorf("runtime: lifecycle hook on disconnect: %w", err)
		}
	}

	restored, restoreErr := claudecfg.Restore(ctx, c.restoreOptions())
	if restoreErr != nil {
		restoreErr = fmt.Errorf("runtime: restore claude config: %w", restoreErr)
	} else {
		c.disarmWatchdogLocked()
	}

	if !wasConnected && c.mode == claudecfg.ModeDirect && restored {
		if err := c.hook.OnDisconnect(ctx); err != nil {
			hookDisconnectErr = fmt.Errorf("runtime: lifecycle hook on disconnect: %w", err)
		}
	}

	if !purgeAll {
		return restored, errors.Join(hookDisconnectErr, restoreErr)
	}

	var hookResetErr error
	if err := c.hook.OnReset(ctx); err != nil {
		hookResetErr = fmt.Errorf("runtime: lifecycle hook on reset: %w", err)
	}

	if c.proxy != nil {
		c.proxy.ClearProfile()
	}

	c.mu.Lock()
	c.activeProfileID = ""
	c.lastError = ""
	c.mu.Unlock()

	var purgeErr error
	if err := c.store.PurgeAll(); err != nil {
		purgeErr = fmt.Errorf("runtime: purge state: %w", err)
	}

	return restored, errors.Join(hookDisconnectErr, restoreErr, hookResetErr, purgeErr)
}

func (c *Controller) removeProfileLocked(ctx context.Context, idOrName string) (*store.Profile, error) {
	prof, err := c.store.FindProfile(idOrName)
	if err != nil {
		return nil, fmt.Errorf("runtime: find profile %q: %w", idOrName, err)
	}

	cfgStatus, _ := claudecfg.Inspect(ctx, claudecfg.InspectOptions{
		ClaudeDir: c.targets.ClaudeDir,
		HomeDir:   c.targets.HomeDir,
		StateDir:  c.targets.StateDir,
		Store:     c.store,
	})

	c.mu.RLock()
	curActiveID := c.activeProfileID
	wasConnected := c.isConnected
	c.mu.RUnlock()

	wasActive := curActiveID == prof.ProfileID || cfgStatus.ProfileID == prof.ProfileID

	if err := c.store.DeleteProfile(prof.ProfileID); err != nil {
		return nil, fmt.Errorf("runtime: delete profile %q: %w", prof.ProfileID, err)
	}

	remaining, err := c.store.ListProfiles()
	if err != nil {
		return prof, fmt.Errorf("runtime: list remaining profiles: %w", err)
	}

	if len(remaining) == 0 {
		if c.proxy != nil {
			c.proxy.ClearProfile()
		}
		c.mu.Lock()
		c.activeProfileID = ""
		c.lastError = ""
		c.mu.Unlock()

		if wasConnected || cfgStatus.IsActive {
			if err := c.disconnectLocked(ctx, true); err != nil {
				return prof, err
			}
		}
		return prof, nil
	}

	if !wasActive {
		return prof, nil
	}

	next := remaining[0]
	c.mu.Lock()
	c.activeProfileID = next.ProfileID
	c.lastError = ""
	c.mu.Unlock()

	if c.mode == claudecfg.ModeProxy {
		if err := c.proxy.ApplyProfile(next); err != nil {
			return prof, fmt.Errorf("runtime: apply fallback profile: %w", err)
		}
		if wasConnected {
			proxyURL := "http://" + c.proxy.ListenAddr()
			if err := c.activateClaudeConfigLocked(
				ctx,
				claudecfg.ModeProxy,
				next,
				proxyURL,
			); err != nil {
				return prof, err
			}
			if err := c.hook.OnConnect(ctx, next); err != nil {
				return prof, fmt.Errorf("runtime: lifecycle hook on connect: %w", err)
			}
			return prof, nil
		}
		if err := c.store.SetActiveState(store.ActiveState{
			ActiveProfileID: next.ProfileID,
			Mode:            c.mode.String(),
			UpdatedAt:       time.Now().UTC(),
		}); err != nil {
			return prof, fmt.Errorf("runtime: update active profile: %w", err)
		}
		return prof, nil
	}

	if cfgStatus.IsActive && cfgStatus.ProfileID == prof.ProfileID {
		if err := c.activateDirectLocked(ctx, next); err != nil {
			return prof, err
		}
	}
	return prof, nil
}

func (c *Controller) resolveTargetProfileLocked() (*store.Profile, error) {
	c.mu.RLock()
	activeID := c.activeProfileID
	c.mu.RUnlock()

	if activeID != "" {
		prof, err := c.store.GetProfile(activeID)
		if err == nil {
			return prof, nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, fmt.Errorf("runtime: load active profile: %w", err)
		}
	}

	if active, exists, err := c.store.ActiveState(); err == nil && exists && active.ActiveProfileID != "" {
		if prof, getErr := c.store.GetProfile(active.ActiveProfileID); getErr == nil {
			return prof, nil
		}
	}

	profiles, err := c.store.ListProfiles()
	if err != nil {
		return nil, fmt.Errorf("runtime: list profiles: %w", err)
	}
	if len(profiles) == 0 {
		return nil, ErrNoProfile
	}
	return profiles[0], nil
}

func (c *Controller) resolveSnapshotActiveID(
	memActiveID string,
	sessionProfileID string,
	profiles []*store.Profile,
) string {
	if len(profiles) == 0 {
		return ""
	}
	hasProfile := func(id string) bool {
		if id == "" {
			return false
		}
		for _, p := range profiles {
			if p.ProfileID == id {
				return true
			}
		}
		return false
	}

	if hasProfile(memActiveID) {
		return memActiveID
	}
	if hasProfile(sessionProfileID) {
		return sessionProfileID
	}
	if active, exists, err := c.store.ActiveState(); err == nil && exists && hasProfile(active.ActiveProfileID) {
		return active.ActiveProfileID
	}
	return profiles[0].ProfileID
}

func (c *Controller) armWatchdogIfNeededLocked() {
	if c.mode != claudecfg.ModeProxy || !c.opts.UseWatchdog || c.opts.IsPersist {
		return
	}
	c.mu.RLock()
	hasWatchdog := c.watchdog != nil
	c.mu.RUnlock()
	if hasWatchdog {
		return
	}

	wd, err := claudecfg.StartWatchdog(claudecfg.WatchdogOptions{
		Executable: c.opts.WatchdogExecutable,
		ExtraArgs:  c.opts.WatchdogExtraArgs,
		ClaudeDir:  c.targets.ClaudeDir,
		HomeDir:    c.targets.HomeDir,
		StateDir:   c.targets.StateDir,
		ParentPID:  os.Getpid(),
	})
	if err != nil {
		c.logger.Warn("failed to start crash-recovery watchdog", "err", err)
		return
	}

	c.mu.Lock()
	c.watchdog = wd
	c.mu.Unlock()
}

func (c *Controller) disarmWatchdogLocked() {
	c.mu.Lock()
	wd := c.watchdog
	c.watchdog = nil
	c.mu.Unlock()

	if wd != nil {
		wd.Disarm()
	}
}

func (c *Controller) restoreOptions() claudecfg.RestoreOptions {
	return claudecfg.RestoreOptions{
		ClaudeDir: c.targets.ClaudeDir,
		HomeDir:   c.targets.HomeDir,
		StateDir:  c.targets.StateDir,
		Store:     c.store,
		Logger:    c.logger,
	}
}

func (c *Controller) handleProxyError(err error) {
	friendly := FriendlyError(err)
	if friendly == "" {
		return
	}

	c.mu.Lock()
	if c.lastError == friendly {
		c.mu.Unlock()
		return
	}
	c.lastError = friendly
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), notifySnapshotTimeout)
	defer cancel()
	c.notifyChange(ctx)
}

func (c *Controller) handleProxySuccess() {
	c.mu.Lock()
	if c.lastError == "" {
		c.mu.Unlock()
		return
	}
	c.lastError = ""
	c.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), notifySnapshotTimeout)
	defer cancel()
	c.notifyChange(ctx)
}

func (c *Controller) notifyChange(ctx context.Context) {
	if c.opts.OnChange == nil {
		return
	}
	snapCtx := ctx
	if snapCtx == nil || snapCtx.Err() != nil {
		var cancel context.CancelFunc
		snapCtx, cancel = context.WithTimeout(context.Background(), notifySnapshotTimeout)
		defer cancel()
	}
	snap, _ := c.Snapshot(snapCtx)
	c.opts.OnChange(snap)
}

func summarizeProfile(p *store.Profile) ProfileSummary {
	certExpiresAt := ""
	if !p.CertExpiresAt.IsZero() {
		certExpiresAt = p.CertExpiresAt.UTC().Format(time.RFC3339)
	}
	enrolledAt := ""
	if !p.EnrolledAt.IsZero() {
		enrolledAt = p.EnrolledAt.UTC().Format(time.RFC3339)
	}
	return ProfileSummary{
		ID:            p.ProfileID,
		Name:          p.DisplayLabel(),
		LocalAlias:    p.LocalAlias,
		PlanType:      p.PlanType,
		RateLimitTier: p.RateLimitTier,
		DisplayEmail:  p.DisplayEmail,
		DisplayName:   p.DisplayName,
		GatewayHost:   p.GatewayHost,
		GatewayPort:   p.GatewayPort,
		CertExpiresAt: certExpiresAt,
		EnrolledAt:    enrolledAt,
	}
}

func resolveControlURL(explicit string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if envURL := strings.TrimSpace(os.Getenv(EnvControlURL)); envURL != "" {
		return envURL
	}
	return enroll.DefaultControlURL
}
