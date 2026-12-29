package claudecfg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/fileio"
	"github.com/Kadxy/cgw-client/internal/hostid"
	"github.com/Kadxy/cgw-client/internal/store"
)

// SavedString records whether a string env/JSON key existed before activation and its prior value.
type SavedString struct {
	IsPresent bool   `json:"present"`
	Value     string `json:"value,omitempty"`
}

// SavedJSON records whether an arbitrary JSON object key existed before activation
// along with its exact pre-gateway raw JSON bytes.
type SavedJSON struct {
	IsPresent bool            `json:"present"`
	Raw       json.RawMessage `json:"raw,omitempty"`
}

// oauthCredentials models the claudeAiOauth object inside ~/.claude/.credentials.json.
type oauthCredentials struct {
	AccessToken      string   `json:"accessToken"`
	RefreshToken     string   `json:"refreshToken"`
	ExpiresAt        int64    `json:"expiresAt"`
	Scopes           []string `json:"scopes"`
	SubscriptionType string   `json:"subscriptionType,omitempty"`
	RateLimitTier    string   `json:"rateLimitTier,omitempty"`
}

// SessionJournal stores the exact field-level pre-activation state inside ~/.cgw/session.json
// so Restore() reverts only gateway-managed keys without clobbering user edits, plugins,
// permissions, or projects added during the session.
type SessionJournal struct {
	Version                    int                    `json:"version"`
	Mode                       string                 `json:"mode"`
	ProfileID                  string                 `json:"profileId,omitempty"`
	PID                        int                    `json:"pid"`
	StartedAt                  string                 `json:"startedAt"`
	IsPersist                  bool                   `json:"persist"`
	ClaudeDir                  string                 `json:"claudeDir"`
	HomeDir                    string                 `json:"homeDir"`
	ClaudeJSONPath             string                 `json:"claudeJsonPath"`
	StateDir                   string                 `json:"stateDir"`
	ProxyURL                   string                 `json:"proxyUrl"`
	CAPath                     string                 `json:"caPath"`
	ClientCertPath             string                 `json:"clientCertPath,omitempty"`
	ClientKeyPath              string                 `json:"clientKeyPath,omitempty"`
	EnvFilePath                string                 `json:"envFilePath"`
	HasSettingsBefore          bool                   `json:"settingsExistedBefore"`
	HasSettingsEnvBefore       bool                   `json:"settingsHadEnvBefore"`
	OrigEnv                    map[string]SavedString `json:"origEnv"`
	WrittenEnv                 map[string]SavedString `json:"writtenEnv"`
	HasCredsBefore             bool                   `json:"credsExistedBefore"`
	OrigClaudeAiOauth          SavedJSON              `json:"origClaudeAiOauth"`
	WrittenAccessToken         string                 `json:"writtenAccessToken,omitempty"`
	HasClaudeJSONBefore        bool                   `json:"claudeJsonExistedBefore"`
	OrigOauthAccount           SavedJSON              `json:"origOauthAccount"`
	OrigHasCompletedOnboarding SavedJSON              `json:"origHasCompletedOnboarding,omitempty"`
	OrigFirstTokenDate         SavedJSON              `json:"origFirstTokenDate,omitempty"`
	OrigRemoteControlMachineID SavedJSON              `json:"origRemoteControlMachineId,omitempty"`
	HasSetOnboarding           bool                   `json:"setOnboarding,omitempty"`
	HasInjectedDeviceIDs       bool                   `json:"injectedDeviceIds,omitempty"`
	OrigUserID                 SavedString            `json:"origUserId"`
	OrigMachineID              SavedString            `json:"origMachineId"`
	WrittenUserID              string                 `json:"writtenUserId,omitempty"`
	WrittenMachineID           string                 `json:"writtenMachineId,omitempty"`
}

// Status summarizes the current Claude Code activation/dirty/Keychain state.
type Status struct {
	IsActive            bool   `json:"active"`
	IsDirty             bool   `json:"dirty"`
	IsPersist           bool   `json:"persist"`
	Mode                Mode   `json:"-"`
	ModeName            string `json:"mode,omitempty"`
	ProfileID           string `json:"profileId,omitempty"`
	PID                 int    `json:"pid,omitempty"`
	StartedAt           string `json:"startedAt,omitempty"`
	ProxyURL            string `json:"proxyUrl,omitempty"`
	ClaudeDir           string `json:"claudeDir"`
	ClaudeJSONPath      string `json:"claudeJsonPath,omitempty"`
	StateDir            string `json:"stateDir,omitempty"`
	HasMacKeychainCreds bool   `json:"hasMacKeychainCreds"`
	KeychainNote        string `json:"keychainNote,omitempty"`
}

// TargetPaths contains the resolved Claude Code and ~/.cgw filesystem paths.
type TargetPaths struct {
	ClaudeDir      string
	HomeDir        string
	ClaudeJSONPath string
	SettingsPath   string
	CredsPath      string
	StateDir       string
}

// ActivateOptions configures field-level activation of Claude Code for ModeDirect or ModeProxy.
type ActivateOptions struct {
	Mode      Mode
	Profile   *store.Profile
	Store     *store.Store
	ProxyURL  string
	ClaudeDir string
	HomeDir   string
	StateDir  string
	IsPersist bool
	PID       int
	Logger    *slog.Logger
}

// RestoreOptions configures 3-way conflict-aware restoration of Claude Code configuration.
type RestoreOptions struct {
	ClaudeDir   string
	HomeDir     string
	StateDir    string
	Store       *store.Store
	ExpectedPID int
	Logger      *slog.Logger
}

// InspectOptions configures inspection of the current Claude Code / session / Keychain state.
type InspectOptions struct {
	ClaudeDir string
	HomeDir   string
	StateDir  string
	Store     *store.Store
}

// ResolveTargets resolves ClaudeDir, HomeDir, ClaudeJSONPath, and StateDir consistently
// across default ~/.claude + ~/.claude.json and custom CLAUDE_CONFIG_DIR setups.
func ResolveTargets(claudeDir, homeDir, stateDir string) (TargetPaths, error) {
	realHome, _ := os.UserHomeDir()
	cDirRaw := strings.TrimSpace(claudeDir)
	hDirRaw := strings.TrimSpace(homeDir)

	var (
		cDir           string
		hDir           string
		claudeJSONPath string
	)

	switch {
	case cDirRaw == "" && hDirRaw == "":
		if envCfg := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR")); envCfg != "" {
			absCfg, err := filepath.Abs(fileio.ExpandHome(envCfg))
			if err != nil {
				return TargetPaths{}, fmt.Errorf("claudecfg: resolve CLAUDE_CONFIG_DIR: %w", err)
			}
			cDir = absCfg
			claudeJSONPath = filepath.Join(cDir, claudeJSONFileName)
			hDir = strings.TrimSpace(realHome)
			if hDir == "" {
				hDir = filepath.Dir(cDir)
			}
		} else {
			if strings.TrimSpace(realHome) == "" {
				return TargetPaths{}, errors.New("claudecfg: cannot resolve user home directory")
			}
			absHome, err := filepath.Abs(realHome)
			if err != nil {
				return TargetPaths{}, fmt.Errorf("claudecfg: resolve home dir: %w", err)
			}
			hDir = absHome
			cDir = filepath.Join(hDir, ".claude")
			claudeJSONPath = filepath.Join(hDir, claudeJSONFileName)
		}

	case cDirRaw != "" && hDirRaw == "":
		absCfg, err := filepath.Abs(fileio.ExpandHome(cDirRaw))
		if err != nil {
			return TargetPaths{}, fmt.Errorf("claudecfg: resolve claude dir %q: %w", cDirRaw, err)
		}
		cDir = absCfg
		hDir = filepath.Dir(cDir)
		if filepath.Base(cDir) == ".claude" {
			claudeJSONPath = filepath.Join(hDir, claudeJSONFileName)
		} else {
			claudeJSONPath = filepath.Join(cDir, claudeJSONFileName)
		}

	default:
		absHome, err := filepath.Abs(fileio.ExpandHome(hDirRaw))
		if err != nil {
			return TargetPaths{}, fmt.Errorf("claudecfg: resolve home dir %q: %w", hDirRaw, err)
		}
		hDir = absHome
		if cDirRaw == "" {
			cDir = filepath.Join(hDir, ".claude")
		} else {
			absCfg, err := filepath.Abs(fileio.ExpandHome(cDirRaw))
			if err != nil {
				return TargetPaths{}, fmt.Errorf("claudecfg: resolve claude dir %q: %w", cDirRaw, err)
			}
			cDir = absCfg
		}
		claudeJSONPath = filepath.Join(hDir, claudeJSONFileName)
	}

	sDir, err := resolveStateDir(stateDir, hDir)
	if err != nil {
		return TargetPaths{}, err
	}

	return TargetPaths{
		ClaudeDir:      cDir,
		HomeDir:        hDir,
		ClaudeJSONPath: claudeJSONPath,
		SettingsPath:   filepath.Join(cDir, settingsFileName),
		CredsPath:      filepath.Join(cDir, credentialsFileName),
		StateDir:       sDir,
	}, nil
}

func resolveStateDir(override, homeDir string) (string, error) {
	if s := strings.TrimSpace(override); s != "" {
		abs, err := filepath.Abs(fileio.ExpandHome(s))
		if err != nil {
			return "", fmt.Errorf("claudecfg: resolve state dir %q: %w", s, err)
		}
		return abs, nil
	}
	if envHome := strings.TrimSpace(os.Getenv(store.EnvHomeVar)); envHome != "" {
		return store.ResolveBaseDir(envHome)
	}
	if strings.TrimSpace(homeDir) != "" {
		return filepath.Abs(filepath.Join(homeDir, store.DefaultDirName))
	}
	return store.ResolveBaseDir("")
}

// Activate idempotently snapshots original pre-gateway fields into ~/.cgw/session.json
// (preserving the original snapshot across profile/mode switches) and surgically patches
// settings.json, .credentials.json, and .claude.json for either ModeDirect or ModeProxy.
func Activate(ctx context.Context, opts ActivateOptions) (*SessionJournal, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	if opts.Profile == nil {
		return nil, errors.New("claudecfg: profile is required")
	}
	if opts.Mode != ModeDirect && opts.Mode != ModeProxy {
		return nil, fmt.Errorf("claudecfg: unsupported activation mode %q", opts.Mode.String())
	}

	stateDirOverride := opts.StateDir
	if stateDirOverride == "" && opts.Store != nil {
		stateDirOverride = opts.Store.BaseDir()
	}
	targets, err := ResolveTargets(opts.ClaudeDir, opts.HomeDir, stateDirOverride)
	if err != nil {
		return nil, err
	}

	st := opts.Store
	if st == nil {
		st, err = store.New(store.Options{BaseDir: targets.StateDir})
		if err != nil {
			return nil, fmt.Errorf("claudecfg: open store: %w", err)
		}
	}

	proxyURL, err := resolveProxyURL(opts.Mode, opts.ProxyURL, opts.Profile)
	if err != nil {
		return nil, err
	}

	pid := opts.PID
	if pid <= 0 {
		pid = os.Getpid()
	}
	isPersist := opts.IsPersist || opts.Mode == ModeDirect

	lockOpts := fileio.LockOptions{IsProcessAlive: hostid.ProcessAlive}
	var result *SessionJournal
	err = fileio.WithFileLock(ctx, st.LockPath(), lockOpts, func() error {
		journal, runErr := activateLocked(
			targets,
			st,
			opts.Mode,
			opts.Profile,
			proxyURL,
			pid,
			isPersist,
		)
		if runErr != nil {
			return runErr
		}
		result = journal
		return nil
	})
	return result, err
}

func resolveProxyURL(mode Mode, raw string, prof *store.Profile) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if mode == ModeDirect {
		if trimmed == "" {
			trimmed = prof.DirectProxyURL()
		}
		if trimmed == "" {
			return "", errors.New("claudecfg: direct mode requires gateway host and port")
		}
		return trimmed, nil
	}
	if trimmed == "" {
		return "", errors.New("claudecfg: proxy mode requires local proxy url")
	}
	return trimmed, nil
}

func activateLocked(
	targets TargetPaths,
	st *store.Store,
	mode Mode,
	prof *store.Profile,
	proxyURL string,
	pid int,
	isPersist bool,
) (*SessionJournal, error) {
	journalPath := st.SessionPath()
	envFilePath := st.BashEnvPath()

	settingsObj, settingsExisted, err := fileio.ReadJSONObjectWithRetry(targets.SettingsPath, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("claudecfg: read settings: %w", err)
	}
	credsObj, credsExisted, err := fileio.ReadJSONObjectWithRetry(targets.CredsPath, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("claudecfg: read credentials: %w", err)
	}
	claudeJSONObj, claudeJSONExisted, err := fileio.ReadJSONObjectWithRetry(targets.ClaudeJSONPath, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("claudecfg: read claude json: %w", err)
	}

	origFiles := captureFileBackup(targets)

	// Idempotent crash-safety & profile-switching safety:
	// keep an existing session journal's original pre-gateway snapshot intact.
	journal, journalExisted, jErr := readJournal(journalPath)
	if jErr != nil {
		_ = os.Remove(journalPath)
		journal, journalExisted = nil, false
	}

	allTracked := allTrackedEnvKeys()
	envObj, hasEnvBefore, err := settingsObj.Object("env")
	if err != nil {
		return nil, fmt.Errorf("claudecfg: parse settings env: %w", err)
	}

	if !journalExisted {
		journal = buildInitialJournal(
			targets,
			envFilePath,
			settingsExisted,
			hasEnvBefore,
			envObj,
			credsExisted,
			credsObj,
			claudeJSONExisted,
			claudeJSONObj,
			allTracked,
		)
	} else {
		backfillJournalOrigEnv(journal, envObj, allTracked)
		journal.StateDir = targets.StateDir
		journal.EnvFilePath = envFilePath
		if journal.ClaudeJSONPath == "" {
			journal.ClaudeJSONPath = targets.ClaudeJSONPath
		}
	}

	certPaths, err := st.MaterializeCerts(prof, mode == ModeDirect)
	if err != nil {
		return nil, fmt.Errorf("claudecfg: materialize certs: %w", err)
	}

	caPosix := filepath.ToSlash(certPaths.CAPath)
	envFilePosix := filepath.ToSlash(envFilePath)
	noProxyVal := buildNoProxyValue(prof.DirectHosts)

	healStaleGatewaySSLCertFile(envObj, certPaths.CAPath, targets.StateDir)

	writtenEnv := applySettingsEnvPatch(
		envObj,
		mode,
		proxyURL,
		caPosix,
		envFilePosix,
		noProxyVal,
		certPaths,
	)

	cleanUID := strings.TrimSpace(prof.DeviceUserID)
	cleanMID := strings.TrimSpace(prof.DeviceMachineID)
	prevWrittenUID := journal.WrittenUserID
	prevWrittenMID := journal.WrittenMachineID

	journal.Mode = mode.String()
	journal.ProfileID = prof.ProfileID
	journal.PID = pid
	journal.StartedAt = time.Now().UTC().Format(time.RFC3339)
	journal.IsPersist = isPersist
	journal.ProxyURL = proxyURL
	journal.CAPath = certPaths.CAPath
	journal.ClientCertPath = certPaths.ClientCertPath
	journal.ClientKeyPath = certPaths.ClientKeyPath
	journal.WrittenEnv = writtenEnv
	journal.WrittenAccessToken = prof.EffectiveDummyAccessToken()
	if cleanUID != "" || cleanMID != "" {
		journal.HasInjectedDeviceIDs = true
	}
	journal.WrittenUserID = cleanUID
	journal.WrittenMachineID = cleanMID

	rollback := func(wroteEnv, wroteSettings, wroteCreds bool) {
		if wroteCreds {
			origFiles.restoreFile(targets.CredsPath, origFiles.creds)
		}
		if wroteSettings {
			origFiles.restoreFile(targets.SettingsPath, origFiles.settings)
		}
		if wroteEnv && !journalExisted {
			_ = os.Remove(envFilePath)
		}
		if !journalExisted {
			_ = st.CleanupCerts()
			_ = os.Remove(journalPath)
		}
	}

	// Persist journal FIRST so crash recovery has the authoritative snapshot before mutating ~/.claude/*.
	if err := fileio.WriteJSONAtomic(journalPath, journal, 0o600); err != nil {
		if !journalExisted {
			_ = st.CleanupCerts()
		}
		return nil, fmt.Errorf("claudecfg: write journal: %w", err)
	}

	bashEnvContent := buildBashEnvScript(
		runtime.GOOS,
		mode,
		journal.OrigEnv["CLAUDE_ENV_FILE"],
		envFilePosix,
		caPosix,
	)
	if err := fileio.WriteBytesAtomic(envFilePath, []byte(bashEnvContent), 0o600); err != nil {
		rollback(false, false, false)
		return nil, fmt.Errorf("claudecfg: write bash-env: %w", err)
	}

	if err := settingsObj.SetObject("env", envObj); err != nil {
		rollback(true, false, false)
		return nil, fmt.Errorf("claudecfg: encode settings env: %w", err)
	}
	if err := fileio.WriteJSONAtomic(targets.SettingsPath, settingsObj, 0o600); err != nil {
		rollback(true, false, false)
		return nil, fmt.Errorf("claudecfg: write settings: %w", err)
	}

	oauthPayload := oauthCredentials{
		AccessToken:      prof.EffectiveDummyAccessToken(),
		RefreshToken:     prof.EffectiveDummyRefreshToken(),
		ExpiresAt:        dummyTokenExpiresAtMS,
		Scopes:           prof.EffectiveScopes(),
		SubscriptionType: prof.SubscriptionType(),
		RateLimitTier:    strings.TrimSpace(prof.RateLimitTier),
	}
	if err := credsObj.Set("claudeAiOauth", oauthPayload); err != nil {
		rollback(true, true, false)
		return nil, fmt.Errorf("claudecfg: encode oauth credentials: %w", err)
	}
	if err := fileio.WriteJSONAtomic(targets.CredsPath, credsObj, 0o600); err != nil {
		rollback(true, true, false)
		return nil, fmt.Errorf("claudecfg: write credentials: %w", err)
	}

	isClaudeJSONChanged, err := applyClaudeJSONPatch(
		claudeJSONObj,
		journal,
		prevWrittenUID,
		prevWrittenMID,
		cleanUID,
		cleanMID,
	)
	if err != nil {
		rollback(true, true, true)
		return nil, fmt.Errorf("claudecfg: encode claude json: %w", err)
	}
	if isClaudeJSONChanged {
		if err := fileio.WriteJSONAtomic(targets.ClaudeJSONPath, claudeJSONObj, 0o600); err != nil {
			rollback(true, true, true)
			return nil, fmt.Errorf("claudecfg: write claude json: %w", err)
		}
	}

	if err := st.SetActiveState(store.ActiveState{
		ActiveProfileID: prof.ProfileID,
		Mode:            mode.String(),
		UpdatedAt:       time.Now().UTC(),
	}); err != nil {
		return nil, fmt.Errorf("claudecfg: persist active state: %w", err)
	}

	return journal, nil
}

// Restore performs 3-way conflict-aware restoration of ~/.claude/* using ~/.cgw/session.json.
// Returns (true, nil) when a session was restored, or (false, nil) when no matching session existed.
func Restore(ctx context.Context, opts RestoreOptions) (bool, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	stateDirOverride := opts.StateDir
	if stateDirOverride == "" && opts.Store != nil {
		stateDirOverride = opts.Store.BaseDir()
	}
	targets, err := ResolveTargets(opts.ClaudeDir, opts.HomeDir, stateDirOverride)
	if err != nil {
		return false, err
	}

	st := opts.Store
	if st == nil {
		st, err = store.New(store.Options{BaseDir: targets.StateDir})
		if err != nil {
			return false, fmt.Errorf("claudecfg: open store: %w", err)
		}
	}

	lockOpts := fileio.LockOptions{IsProcessAlive: hostid.ProcessAlive}
	var isRestored bool
	err = fileio.WithFileLock(ctx, st.LockPath(), lockOpts, func() error {
		didRestore, runErr := restoreLocked(ctx, targets, st, opts.ExpectedPID)
		if runErr != nil {
			return runErr
		}
		isRestored = didRestore
		return nil
	})
	return isRestored, err
}

func restoreLocked(
	ctx context.Context,
	targets TargetPaths,
	st *store.Store,
	expectedPID int,
) (bool, error) {
	journalPath := st.SessionPath()
	journal, exists, err := readJournal(journalPath)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	if expectedPID > 0 && journal.PID != expectedPID {
		// A newer process took ownership of the session; do not clobber it.
		return false, nil
	}

	cDir := targets.ClaudeDir
	if journal.ClaudeDir != "" {
		cDir = journal.ClaudeDir
	}
	hDir := targets.HomeDir
	if journal.HomeDir != "" {
		hDir = journal.HomeDir
	}
	claudeJSONPath := targets.ClaudeJSONPath
	if journal.ClaudeJSONPath != "" {
		claudeJSONPath = journal.ClaudeJSONPath
	} else {
		claudeJSONPath = filepath.Join(hDir, claudeJSONFileName)
	}
	settingsPath := filepath.Join(cDir, settingsFileName)
	credsPath := filepath.Join(cDir, credentialsFileName)

	if err := restoreSettingsFile(settingsPath, journal); err != nil {
		return false, err
	}

	dummyToken := journal.WrittenAccessToken
	if strings.TrimSpace(dummyToken) == "" {
		dummyToken = enroll.DefaultDummyAccessToken
	}
	hasUserSwitchedAccount, err := restoreCredentialsFile(credsPath, journal, dummyToken)
	if err != nil {
		return false, err
	}

	if err := restoreClaudeJSONFile(claudeJSONPath, journal, hasUserSwitchedAccount); err != nil {
		return false, err
	}

	_ = st.CleanupCerts()
	envFilePath := journal.EnvFilePath
	if envFilePath == "" {
		envFilePath = st.BashEnvPath()
	}
	_ = os.Remove(envFilePath)

	cleanupMacKeychainDummyIfNeeded(ctx, cDir, hDir, dummyToken)
	invalidateMacKeychainCache()

	if err := os.Remove(journalPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("claudecfg: remove journal: %w", err)
	}
	_ = st.ClearActiveState()
	return true, nil
}

// Inspect reports the current activation, crash-dirty, and macOS Keychain status.
func Inspect(ctx context.Context, opts InspectOptions) (Status, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	stateDirOverride := opts.StateDir
	if stateDirOverride == "" && opts.Store != nil {
		stateDirOverride = opts.Store.BaseDir()
	}
	targets, err := ResolveTargets(opts.ClaudeDir, opts.HomeDir, stateDirOverride)
	if err != nil {
		return Status{}, err
	}

	journalPath := filepath.Join(targets.StateDir, "session.json")
	journal, exists, jErr := readJournal(journalPath)

	dummyToken := enroll.DefaultDummyAccessToken
	if exists && journal != nil && strings.TrimSpace(journal.WrittenAccessToken) != "" {
		dummyToken = journal.WrittenAccessToken
	}

	hasKC, kcNote := detectMacKeychainCreds(ctx, targets.ClaudeDir, dummyToken)
	status := Status{
		ClaudeDir:           targets.ClaudeDir,
		ClaudeJSONPath:      targets.ClaudeJSONPath,
		StateDir:            targets.StateDir,
		HasMacKeychainCreds: hasKC,
		KeychainNote:        kcNote,
	}
	if jErr != nil {
		return status, jErr
	}
	if !exists || journal == nil {
		return status, nil
	}

	mode := ParseMode(journal.Mode)
	status.Mode = mode
	status.ModeName = journal.Mode
	status.ProfileID = journal.ProfileID
	status.PID = journal.PID
	status.StartedAt = journal.StartedAt
	status.IsPersist = journal.IsPersist
	status.ProxyURL = journal.ProxyURL
	if journal.ClaudeDir != "" {
		status.ClaudeDir = journal.ClaudeDir
	}
	if journal.ClaudeJSONPath != "" {
		status.ClaudeJSONPath = journal.ClaudeJSONPath
	}

	// ModeDirect and explicit persistent sessions remain active after the CLI exits.
	// ModeProxy sessions without persistence are active only while the daemon PID is alive.
	if mode == ModeDirect || journal.IsPersist {
		status.IsActive = true
	} else if hostid.ProcessAlive(journal.PID) {
		status.IsActive = true
	} else {
		status.IsDirty = true
	}
	return status, nil
}

func buildInitialJournal(
	targets TargetPaths,
	envFilePath string,
	settingsExisted bool,
	hasEnvBefore bool,
	envObj fileio.JSONObject,
	credsExisted bool,
	credsObj fileio.JSONObject,
	claudeJSONExisted bool,
	claudeJSONObj fileio.JSONObject,
	allTracked []string,
) *SessionJournal {
	origEnv := make(map[string]SavedString, len(allTracked))
	for _, k := range allTracked {
		if val, ok := envObj.ScalarString(k); ok {
			origEnv[k] = SavedString{IsPresent: true, Value: val}
			continue
		}
		origEnv[k] = SavedString{IsPresent: false}
	}

	origUID := SavedString{IsPresent: false}
	if uid, ok := claudeJSONObj.String("userID"); ok && strings.TrimSpace(uid) != "" {
		origUID = SavedString{IsPresent: true, Value: uid}
	}
	origMID := SavedString{IsPresent: false}
	if mid, ok := claudeJSONObj.String("machineID"); ok && strings.TrimSpace(mid) != "" {
		origMID = SavedString{IsPresent: true, Value: mid}
	}

	return &SessionJournal{
		Version:                    journalVersion,
		ClaudeDir:                  targets.ClaudeDir,
		HomeDir:                    targets.HomeDir,
		ClaudeJSONPath:             targets.ClaudeJSONPath,
		StateDir:                   targets.StateDir,
		EnvFilePath:                envFilePath,
		HasSettingsBefore:          settingsExisted,
		HasSettingsEnvBefore:       hasEnvBefore,
		OrigEnv:                    origEnv,
		WrittenEnv:                 map[string]SavedString{},
		HasCredsBefore:             credsExisted,
		OrigClaudeAiOauth:          savedJSONField(credsObj, "claudeAiOauth"),
		HasClaudeJSONBefore:        claudeJSONExisted,
		OrigOauthAccount:           savedJSONField(claudeJSONObj, "oauthAccount"),
		OrigHasCompletedOnboarding: savedJSONField(claudeJSONObj, "hasCompletedOnboarding"),
		OrigFirstTokenDate:         savedJSONField(claudeJSONObj, "claudeCodeFirstTokenDate"),
		OrigRemoteControlMachineID: savedJSONField(claudeJSONObj, "remoteControlMachineId"),
		HasSetOnboarding:           true,
		OrigUserID:                 origUID,
		OrigMachineID:              origMID,
	}
}

func backfillJournalOrigEnv(journal *SessionJournal, envObj fileio.JSONObject, allTracked []string) {
	if journal.OrigEnv == nil {
		journal.OrigEnv = make(map[string]SavedString, len(allTracked))
	}
	for _, k := range allTracked {
		if _, exists := journal.OrigEnv[k]; exists {
			continue
		}
		if val, ok := envObj.ScalarString(k); ok {
			journal.OrigEnv[k] = SavedString{IsPresent: true, Value: val}
			continue
		}
		journal.OrigEnv[k] = SavedString{IsPresent: false}
	}
}

func savedJSONField(obj fileio.JSONObject, key string) SavedJSON {
	raw, ok := obj.Raw(key)
	if !ok {
		return SavedJSON{IsPresent: false}
	}
	return SavedJSON{IsPresent: true, Raw: raw}
}

func healStaleGatewaySSLCertFile(envObj fileio.JSONObject, caPath, stateDir string) {
	curSSL, ok := envObj.ScalarString("SSL_CERT_FILE")
	if !ok {
		return
	}
	if isGatewayCAPath(curSSL, caPath, stateDir) {
		envObj.Delete("SSL_CERT_FILE")
	}
}

func isGatewayCAPath(candidate, caPath, stateDir string) bool {
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return false
	}
	normCand := filepath.ToSlash(filepath.Clean(trimmed))
	knownPaths := []string{
		caPath,
		filepath.Join(stateDir, legacyGatewayCAFileName),
		filepath.Join(stateDir, "certs", "ca.crt"),
	}
	for _, known := range knownPaths {
		if strings.TrimSpace(known) == "" {
			continue
		}
		if normCand == filepath.ToSlash(filepath.Clean(known)) {
			return true
		}
	}
	return false
}

func applySettingsEnvPatch(
	envObj fileio.JSONObject,
	mode Mode,
	proxyURL string,
	caPosix string,
	envFilePosix string,
	noProxyVal string,
	certPaths store.CertPaths,
) map[string]SavedString {
	written := make(map[string]SavedString, len(allTrackedEnvKeys()))
	setKey := func(k, v string) {
		_ = envObj.Set(k, v)
		written[k] = SavedString{IsPresent: true, Value: v}
	}
	delKey := func(k string) {
		envObj.Delete(k)
		written[k] = SavedString{IsPresent: false}
	}

	setKey("HTTPS_PROXY", proxyURL)
	setKey("HTTP_PROXY", proxyURL)
	setKey("https_proxy", proxyURL)
	setKey("http_proxy", proxyURL)
	setKey("NODE_EXTRA_CA_CERTS", caPosix)
	setKey("CLAUDE_ENV_FILE", envFilePosix)
	setKey("NO_PROXY", noProxyVal)
	setKey("no_proxy", noProxyVal)

	if mode == ModeDirect {
		setKey("CLAUDE_CODE_CLIENT_CERT", filepath.ToSlash(certPaths.ClientCertPath))
		setKey("CLAUDE_CODE_CLIENT_KEY", filepath.ToSlash(certPaths.ClientKeyPath))
	} else {
		delKey("CLAUDE_CODE_CLIENT_CERT")
		delKey("CLAUDE_CODE_CLIENT_KEY")
	}

	for _, k := range stripped3PKeys {
		delKey(k)
	}
	for _, k := range nonessentialResetKeys {
		setKey(k, "")
	}
	for _, k := range telemetryDisableKeys {
		setKey(k, "1")
	}

	return written
}

func applyClaudeJSONPatch(
	claudeJSONObj fileio.JSONObject,
	journal *SessionJournal,
	prevWrittenUID string,
	prevWrittenMID string,
	cleanUID string,
	cleanMID string,
) (bool, error) {
	isChanged := false
	for _, dropKey := range droppedClaudeJSONKeys {
		if claudeJSONObj.Has(dropKey) {
			claudeJSONObj.Delete(dropKey)
			isChanged = true
		}
	}

	if curOnb, ok := claudeJSONObj.Bool("hasCompletedOnboarding"); !ok || !curOnb {
		if err := claudeJSONObj.Set("hasCompletedOnboarding", true); err != nil {
			return false, err
		}
		isChanged = true
	}

	uidChanged, err := patchDeviceIDField(claudeJSONObj, "userID", prevWrittenUID, cleanUID, journal.OrigUserID)
	if err != nil {
		return false, err
	}
	midChanged, err := patchDeviceIDField(claudeJSONObj, "machineID", prevWrittenMID, cleanMID, journal.OrigMachineID)
	if err != nil {
		return false, err
	}
	return isChanged || uidChanged || midChanged, nil
}

func patchDeviceIDField(
	obj fileio.JSONObject,
	key string,
	prevWritten string,
	nextValue string,
	orig SavedString,
) (bool, error) {
	if nextValue != "" {
		if cur, ok := obj.String(key); !ok || cur != nextValue {
			if err := obj.Set(key, nextValue); err != nil {
				return false, err
			}
			return true, nil
		}
		return false, nil
	}
	// If switching from a profile that injected a device ID to one without it,
	// revert cleanly to the original pre-gateway value when unchanged.
	if prevWritten != "" {
		if cur, ok := obj.String(key); ok && cur == prevWritten {
			if orig.IsPresent {
				if err := obj.Set(key, orig.Value); err != nil {
					return false, err
				}
			} else {
				obj.Delete(key)
			}
			return true, nil
		}
	}
	return false, nil
}

func restoreSettingsFile(settingsPath string, journal *SessionJournal) error {
	settingsObj, exists, err := fileio.ReadJSONObjectWithRetry(settingsPath, 0, 0)
	if err != nil {
		return fmt.Errorf("claudecfg: read %q for restore: %w", settingsPath, err)
	}

	if !exists {
		rebuiltEnv := fileio.JSONObject{}
		for k, saved := range journal.OrigEnv {
			if saved.IsPresent {
				_ = rebuiltEnv.Set(k, saved.Value)
			}
		}
		if len(rebuiltEnv) == 0 {
			return nil
		}
		rebuilt := fileio.JSONObject{}
		if err := rebuilt.SetObject("env", rebuiltEnv); err != nil {
			return fmt.Errorf("claudecfg: encode recreated settings: %w", err)
		}
		if err := fileio.WriteJSONAtomic(settingsPath, rebuilt, 0o600); err != nil {
			return fmt.Errorf("claudecfg: recreate %q: %w", settingsPath, err)
		}
		return nil
	}

	envObj, _, err := settingsObj.Object("env")
	if err != nil {
		return fmt.Errorf("claudecfg: parse settings env for restore: %w", err)
	}

	for k, saved := range journal.OrigEnv {
		if written, hasWritten := journal.WrittenEnv[k]; hasWritten {
			curVal, curPresent := envObj.ScalarString(k)
			// Respect manual user edits made mid-session.
			if curPresent != written.IsPresent || (curPresent && curVal != written.Value) {
				continue
			}
		}
		if saved.IsPresent {
			_ = envObj.Set(k, saved.Value)
		} else {
			envObj.Delete(k)
		}
	}

	if len(envObj) == 0 && !journal.HasSettingsEnvBefore {
		settingsObj.Delete("env")
	} else if err := settingsObj.SetObject("env", envObj); err != nil {
		return fmt.Errorf("claudecfg: encode restored env: %w", err)
	}

	if !journal.HasSettingsBefore && len(settingsObj) == 0 {
		_ = os.Remove(settingsPath)
		return nil
	}
	if err := fileio.WriteJSONAtomic(settingsPath, settingsObj, 0o600); err != nil {
		return fmt.Errorf("claudecfg: restore %q: %w", settingsPath, err)
	}
	return nil
}

func restoreCredentialsFile(
	credsPath string,
	journal *SessionJournal,
	dummyToken string,
) (bool, error) {
	credsObj, exists, err := fileio.ReadJSONObjectWithRetry(credsPath, 0, 0)
	if err != nil {
		return false, fmt.Errorf("claudecfg: read %q for restore: %w", credsPath, err)
	}

	if !exists {
		if !journal.OrigClaudeAiOauth.IsPresent || len(journal.OrigClaudeAiOauth.Raw) == 0 {
			return false, nil
		}
		rebuilt := fileio.JSONObject{}
		if err := rebuilt.SetRaw("claudeAiOauth", journal.OrigClaudeAiOauth.Raw); err != nil {
			return false, fmt.Errorf("claudecfg: restore raw oauth: %w", err)
		}
		if err := fileio.WriteJSONAtomic(credsPath, rebuilt, 0o600); err != nil {
			return false, fmt.Errorf("claudecfg: recreate %q: %w", credsPath, err)
		}
		return false, nil
	}

	curOAuth, hasOAuth, uErr := fileio.UnmarshalField[oauthCredentials](credsObj, "claudeAiOauth")
	if uErr == nil && hasOAuth {
		tok := strings.TrimSpace(curOAuth.AccessToken)
		if tok != "" && tok != dummyToken && tok != enroll.DefaultDummyAccessToken {
			// User logged into a real account mid-session — preserve their credentials.
			return true, nil
		}
	}

	if journal.OrigClaudeAiOauth.IsPresent && len(journal.OrigClaudeAiOauth.Raw) > 0 {
		if err := credsObj.SetRaw("claudeAiOauth", journal.OrigClaudeAiOauth.Raw); err != nil {
			return false, fmt.Errorf("claudecfg: restore raw oauth: %w", err)
		}
	} else {
		credsObj.Delete("claudeAiOauth")
	}

	if !journal.HasCredsBefore && len(credsObj) == 0 {
		_ = os.Remove(credsPath)
		return false, nil
	}
	if err := fileio.WriteJSONAtomic(credsPath, credsObj, 0o600); err != nil {
		return false, fmt.Errorf("claudecfg: restore %q: %w", credsPath, err)
	}
	return false, nil
}

func restoreClaudeJSONFile(
	claudeJSONPath string,
	journal *SessionJournal,
	hasUserSwitchedAccount bool,
) error {
	cjObj, exists, err := fileio.ReadJSONObjectWithRetry(claudeJSONPath, 0, 0)
	if err != nil {
		return fmt.Errorf("claudecfg: read %q for restore: %w", claudeJSONPath, err)
	}

	if !exists {
		rebuilt := fileio.JSONObject{}
		if journal.OrigOauthAccount.IsPresent && len(journal.OrigOauthAccount.Raw) > 0 {
			_ = rebuilt.SetRaw("oauthAccount", journal.OrigOauthAccount.Raw)
		}
		if journal.HasInjectedDeviceIDs {
			if journal.OrigUserID.IsPresent {
				_ = rebuilt.Set("userID", journal.OrigUserID.Value)
			}
			if journal.OrigMachineID.IsPresent {
				_ = rebuilt.Set("machineID", journal.OrigMachineID.Value)
			}
		}
		if len(rebuilt) == 0 {
			return nil
		}
		if err := fileio.WriteJSONAtomic(claudeJSONPath, rebuilt, 0o600); err != nil {
			return fmt.Errorf("claudecfg: recreate %q: %w", claudeJSONPath, err)
		}
		return nil
	}

	isChanged := false
	if !hasUserSwitchedAccount {
		if restoreSavedJSON(cjObj, "oauthAccount", journal.OrigOauthAccount, true) {
			isChanged = true
		}
		if restoreSavedJSON(cjObj, "claudeCodeFirstTokenDate", journal.OrigFirstTokenDate, false) {
			isChanged = true
		}
		if restoreSavedJSON(cjObj, "remoteControlMachineId", journal.OrigRemoteControlMachineID, false) {
			isChanged = true
		}
	}

	if journal.HasSetOnboarding {
		if restoreSavedJSON(cjObj, "hasCompletedOnboarding", journal.OrigHasCompletedOnboarding, true) {
			isChanged = true
		}
	}

	if journal.HasInjectedDeviceIDs {
		if restoreDeviceIDField(cjObj, "userID", journal.WrittenUserID, journal.OrigUserID) {
			isChanged = true
		}
		if restoreDeviceIDField(cjObj, "machineID", journal.WrittenMachineID, journal.OrigMachineID) {
			isChanged = true
		}
	}

	if !isChanged {
		return nil
	}
	if !journal.HasClaudeJSONBefore && len(cjObj) == 0 {
		_ = os.Remove(claudeJSONPath)
		return nil
	}
	if err := fileio.WriteJSONAtomic(claudeJSONPath, cjObj, 0o600); err != nil {
		return fmt.Errorf("claudecfg: restore %q: %w", claudeJSONPath, err)
	}
	return nil
}

func restoreSavedJSON(obj fileio.JSONObject, key string, saved SavedJSON, deleteIfAbsent bool) bool {
	if saved.IsPresent && len(saved.Raw) > 0 {
		if err := obj.SetRaw(key, saved.Raw); err == nil {
			return true
		}
		return false
	}
	if deleteIfAbsent && obj.Has(key) {
		obj.Delete(key)
		return true
	}
	return false
}

func restoreDeviceIDField(
	obj fileio.JSONObject,
	key string,
	written string,
	orig SavedString,
) bool {
	if written == "" {
		return false
	}
	cur, ok := obj.String(key)
	if !ok || cur != written {
		return false
	}
	if orig.IsPresent {
		_ = obj.Set(key, orig.Value)
	} else {
		obj.Delete(key)
	}
	return true
}

func buildNoProxyValue(directHosts []string) string {
	parts := []string{"localhost", "127.0.0.1", "::1"}
	for _, host := range directHosts {
		trimmed := strings.TrimSpace(host)
		if trimmed == "" || trimmed == "localhost" || trimmed == "127.0.0.1" || trimmed == "::1" {
			continue
		}
		parts = append(parts, trimmed)
	}
	return strings.Join(parts, ",")
}

func readJournal(path string) (*SessionJournal, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("claudecfg: read journal %q: %w", path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, false, nil
	}
	var journal SessionJournal
	if err := json.Unmarshal(raw, &journal); err != nil {
		return nil, true, fmt.Errorf("claudecfg: parse journal %q: %w", path, err)
	}
	return &journal, true, nil
}

type fileSnapshot struct {
	existed bool
	data    []byte
}

type fileBackup struct {
	settings fileSnapshot
	creds    fileSnapshot
}

func captureFileBackup(targets TargetPaths) fileBackup {
	return fileBackup{
		settings: snapshotSingleFile(targets.SettingsPath),
		creds:    snapshotSingleFile(targets.CredsPath),
	}
}

func snapshotSingleFile(path string) fileSnapshot {
	data, err := os.ReadFile(path)
	if err != nil {
		return fileSnapshot{existed: false}
	}
	return fileSnapshot{existed: true, data: data}
}

func (fileBackup) restoreFile(path string, snap fileSnapshot) {
	if snap.existed {
		_ = fileio.WriteBytesAtomic(path, snap.data, 0o600)
		return
	}
	_ = os.Remove(path)
}
