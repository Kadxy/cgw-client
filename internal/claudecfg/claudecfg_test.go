package claudecfg

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/fileio"
	"github.com/Kadxy/cgw-client/internal/store"
)

func testProfile(id, host, plan, uid, mid string) *store.Profile {
	return &store.Profile{
		Version:           1,
		ProfileID:         id,
		GatewayHost:       host,
		GatewayPort:       443,
		ClientCertPEM:     "-----BEGIN CERTIFICATE-----\nLEAF-" + id + "\n-----END CERTIFICATE-----",
		ClientKeyPEM:      "-----BEGIN EC PRIVATE KEY-----\nKEY-" + id + "\n-----END EC PRIVATE KEY-----",
		ClientChainPEM:    "-----BEGIN CERTIFICATE-----\nCHAIN-" + id + "\n-----END CERTIFICATE-----",
		FleetRootCAPEM:    "-----BEGIN CERTIFICATE-----\nROOT-" + id + "\n-----END CERTIFICATE-----",
		CertExpiresAt:     time.Now().UTC().Add(30 * 24 * time.Hour),
		DeviceUserID:      uid,
		DeviceMachineID:   mid,
		DisplayEmail:      id + "@workspace.local",
		DisplayName:       "User",
		DisplayOrgName:    "Workspace",
		PlanType:          plan,
		RateLimitTier:     "default_claude_max_5x",
		Scopes:            []string{"user:profile", "user:inference"},
		DummyAccessToken:  enroll.DefaultDummyAccessToken,
		DummyRefreshToken: enroll.DefaultDummyRefreshToken,
		DirectHosts:       []string{"internal.corp"},
	}
}

func setupFixtureHome(t *testing.T) (homeDir, claudeDir, stateDir string, st *store.Store) {
	t.Helper()
	homeDir = t.TempDir()
	claudeDir = filepath.Join(homeDir, ".claude")
	stateDir = filepath.Join(homeDir, ".cgw")

	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	origSettings := `{
  "statusLine": {"type": "command", "command": "echo ok"},
  "enabledPlugins": ["demo-plugin"],
  "env": {
    "USER_CUSTOM": "keep-me",
    "SSL_CERT_FILE": "/etc/ssl/corp-root.pem",
    "CLAUDE_ENV_FILE": "/Users/dev/.my-env.sh",
    "ANTHROPIC_BASE_URL": "https://old-3p.example.com",
    "CLAUDE_CODE_USE_BEDROCK": "1",
    "CLAUDE_CODE_CLIENT_CERT": "/Users/dev/orig-client.crt",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"
  }
}`
	if err := os.WriteFile(filepath.Join(claudeDir, "settings.json"), []byte(origSettings), 0o600); err != nil {
		t.Fatalf("write settings fixture: %v", err)
	}

	origCreds := `{
  "claudeAiOauth": {
    "accessToken": "sk-ant-oat01-PERSONAL-ORIG",
    "refreshToken": "sk-ant-ort01-PERSONAL-ORIG",
    "expiresAt": 1900000000000,
    "subscriptionType": "pro"
  },
  "mcpOAuth": {
    "github": {"accessToken": "gho_preserve_exact", "expiresAt": 9007199254740993}
  }
}`
	if err := os.WriteFile(filepath.Join(claudeDir, ".credentials.json"), []byte(origCreds), 0o600); err != nil {
		t.Fatalf("write creds fixture: %v", err)
	}

	origClaudeJSON := `{
  "oauthAccount": {"emailAddress": "personal@example.com", "accountUuid": "acct-orig"},
  "claudeCodeFirstTokenDate": "2025-01-01T00:00:00.000Z",
  "remoteControlMachineId": "rc-orig",
  "userID": "orig-user-id",
  "machineID": "orig-machine-id",
  "projects": {"/work/repo": {"hasTrustDialogAccepted": true}}
}`
	if err := os.WriteFile(filepath.Join(homeDir, ".claude.json"), []byte(origClaudeJSON), 0o600); err != nil {
		t.Fatalf("write .claude.json fixture: %v", err)
	}

	var err error
	st, err = store.New(store.Options{BaseDir: stateDir, KeySeed: "test-host-seed"})
	if err != nil {
		t.Fatalf("open test store: %v", err)
	}
	return homeDir, claudeDir, stateDir, st
}

func TestActivateAndRestore_DirectMode(t *testing.T) {
	ctx := context.Background()
	homeDir, claudeDir, stateDir, st := setupFixtureHome(t)
	prof := testProfile("prof_direct", "203.0.113.10", "claude_max", "gw-uid-1", "gw-mid-1")

	journal, err := Activate(ctx, ActivateOptions{
		Mode:      ModeDirect,
		Profile:   prof,
		Store:     st,
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       999999, // simulate exited CLI PID
	})
	if err != nil {
		t.Fatalf("Activate(ModeDirect): %v", err)
	}
	if journal.Mode != "direct" || !journal.IsPersist {
		t.Fatalf("expected direct persistent journal, got mode=%q persist=%v", journal.Mode, journal.IsPersist)
	}

	// Verify settings.json patches + preservation of corporate SSL_CERT_FILE and unrelated keys.
	settingsObj, _, err := fileio.ReadJSONObject(filepath.Join(claudeDir, "settings.json"))
	if err != nil {
		t.Fatalf("read patched settings: %v", err)
	}
	if !settingsObj.Has("statusLine") || !settingsObj.Has("enabledPlugins") {
		t.Fatalf("unrelated settings keys dropped: %v", settingsObj)
	}
	envObj, hasEnv, err := settingsObj.Object("env")
	if err != nil || !hasEnv {
		t.Fatalf("missing env object: err=%v", err)
	}
	assertEnvValue(t, envObj, "HTTPS_PROXY", "https://203.0.113.10:443")
	assertEnvValue(t, envObj, "HTTP_PROXY", "https://203.0.113.10:443")
	assertEnvValue(t, envObj, "https_proxy", "https://203.0.113.10:443")
	assertEnvValue(t, envObj, "http_proxy", "https://203.0.113.10:443")
	assertEnvValue(t, envObj, "NODE_EXTRA_CA_CERTS", filepath.ToSlash(filepath.Join(stateDir, "certs", "ca.crt")))
	assertEnvValue(t, envObj, "CLAUDE_CODE_CLIENT_CERT", filepath.ToSlash(filepath.Join(stateDir, "certs", "client.crt")))
	assertEnvValue(t, envObj, "CLAUDE_CODE_CLIENT_KEY", filepath.ToSlash(filepath.Join(stateDir, "certs", "client.key")))
	assertEnvValue(t, envObj, "CLAUDE_ENV_FILE", filepath.ToSlash(st.BashEnvPath()))
	assertEnvValue(t, envObj, "NO_PROXY", "localhost,127.0.0.1,::1,internal.corp")
	assertEnvValue(t, envObj, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "")
	assertEnvValue(t, envObj, "DISABLE_ERROR_REPORTING", "1")
	assertEnvValue(t, envObj, "USER_CUSTOM", "keep-me")
	assertEnvValue(t, envObj, "SSL_CERT_FILE", "/etc/ssl/corp-root.pem")
	if envObj.Has("ANTHROPIC_BASE_URL") || envObj.Has("CLAUDE_CODE_USE_BEDROCK") {
		t.Fatal("expected 3P conflict vars to be stripped")
	}

	// Verify bash-env.sh unsets client cert vars and chains original CLAUDE_ENV_FILE.
	bashEnvBytes, err := os.ReadFile(st.BashEnvPath())
	if err != nil {
		t.Fatalf("read bash-env.sh: %v", err)
	}
	bashEnvText := string(bashEnvBytes)
	if !strings.Contains(bashEnvText, "CLAUDE_CODE_CLIENT_CERT") || !strings.Contains(bashEnvText, "CLAUDE_CODE_CLIENT_KEY") {
		t.Fatalf("expected direct mode bash-env.sh to clear client cert vars: %s", bashEnvText)
	}
	if runtime.GOOS != "windows" && !strings.Contains(bashEnvText, "/Users/dev/.my-env.sh") {
		t.Fatalf("expected bash-env.sh to chain original CLAUDE_ENV_FILE: %s", bashEnvText)
	}

	// Verify .credentials.json maps PlanType -> subscriptionType and preserves mcpOAuth byte-for-byte.
	credsObj, _, err := fileio.ReadJSONObject(filepath.Join(claudeDir, ".credentials.json"))
	if err != nil {
		t.Fatalf("read patched creds: %v", err)
	}
	oauth, ok, err := fileio.UnmarshalField[oauthCredentials](credsObj, "claudeAiOauth")
	if err != nil || !ok {
		t.Fatalf("unmarshal patched claudeAiOauth: ok=%v err=%v", ok, err)
	}
	if oauth.AccessToken != enroll.DefaultDummyAccessToken || oauth.SubscriptionType != "max" {
		t.Fatalf("unexpected patched oauth: %+v", oauth)
	}
	mcpRaw, hasMCP := credsObj.Raw("mcpOAuth")
	if !hasMCP || !strings.Contains(string(mcpRaw), "9007199254740993") {
		t.Fatalf("expected mcpOAuth preserved byte-for-byte, got %q", string(mcpRaw))
	}

	// Verify .claude.json drops leakage fields, enables onboarding, injects device IDs, keeps projects.
	cjObj, _, err := fileio.ReadJSONObject(filepath.Join(homeDir, ".claude.json"))
	if err != nil {
		t.Fatalf("read patched .claude.json: %v", err)
	}
	for _, dropped := range droppedClaudeJSONKeys {
		if cjObj.Has(dropped) {
			t.Fatalf("expected %q dropped from .claude.json", dropped)
		}
	}
	if onb, ok := cjObj.Bool("hasCompletedOnboarding"); !ok || !onb {
		t.Fatalf("expected hasCompletedOnboarding=true, got (%v, %v)", onb, ok)
	}
	if uid, _ := cjObj.String("userID"); uid != "gw-uid-1" {
		t.Fatalf("userID = %q, expected gw-uid-1", uid)
	}
	if !cjObj.Has("projects") {
		t.Fatal("expected projects preserved in .claude.json")
	}

	// Inspect in ModeDirect reports Active (NOT Dirty) even though PID 999999 is not alive!
	status, err := Inspect(ctx, InspectOptions{ClaudeDir: claudeDir, HomeDir: homeDir, StateDir: stateDir})
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if !status.IsActive || status.IsDirty || status.Mode != ModeDirect {
		t.Fatalf("expected active direct status, got %+v", status)
	}

	// Restore reverts all touched keys and removes gateway files.
	isRestored, err := Restore(ctx, RestoreOptions{ClaudeDir: claudeDir, HomeDir: homeDir, StateDir: stateDir, Store: st})
	if err != nil || !isRestored {
		t.Fatalf("Restore = (%v, %v), expected (true, nil)", isRestored, err)
	}

	restoredSettings, _, _ := fileio.ReadJSONObject(filepath.Join(claudeDir, "settings.json"))
	restoredEnv, _, _ := restoredSettings.Object("env")
	assertEnvValue(t, restoredEnv, "ANTHROPIC_BASE_URL", "https://old-3p.example.com")
	assertEnvValue(t, restoredEnv, "CLAUDE_CODE_USE_BEDROCK", "1")
	assertEnvValue(t, restoredEnv, "CLAUDE_CODE_CLIENT_CERT", "/Users/dev/orig-client.crt")
	assertEnvValue(t, restoredEnv, "SSL_CERT_FILE", "/etc/ssl/corp-root.pem")
	assertEnvValue(t, restoredEnv, "CLAUDE_ENV_FILE", "/Users/dev/.my-env.sh")
	if restoredEnv.Has("HTTPS_PROXY") || restoredEnv.Has("NODE_EXTRA_CA_CERTS") || restoredEnv.Has("CLAUDE_CODE_CLIENT_KEY") {
		t.Fatalf("expected gateway env vars removed after restore: %v", restoredEnv)
	}

	restoredCreds, _, _ := fileio.ReadJSONObject(filepath.Join(claudeDir, ".credentials.json"))
	restoredOAuth, _, _ := fileio.UnmarshalField[oauthCredentials](restoredCreds, "claudeAiOauth")
	if restoredOAuth.AccessToken != "sk-ant-oat01-PERSONAL-ORIG" || restoredOAuth.SubscriptionType != "pro" {
		t.Fatalf("expected original credentials restored, got %+v", restoredOAuth)
	}

	restoredCJ, _, _ := fileio.ReadJSONObject(filepath.Join(homeDir, ".claude.json"))
	if !restoredCJ.Has("oauthAccount") || !restoredCJ.Has("claudeCodeFirstTokenDate") || !restoredCJ.Has("remoteControlMachineId") {
		t.Fatalf("expected original .claude.json account fields restored")
	}
	if restoredCJ.Has("hasCompletedOnboarding") {
		t.Fatal("expected added hasCompletedOnboarding removed on restore")
	}
	if uid, _ := restoredCJ.String("userID"); uid != "orig-user-id" {
		t.Fatalf("expected userID restored to orig-user-id, got %q", uid)
	}
	if _, err := os.Stat(st.SessionPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected session.json removed, stat err=%v", err)
	}
}

func TestActivate_ProxyModeSelfHealsStaleSSLCertFileAndInspectDirty(t *testing.T) {
	ctx := context.Background()
	homeDir, claudeDir, stateDir, st := setupFixtureHome(t)

	// Overwrite settings.json SSL_CERT_FILE with stale gateway CA path to test self-heal.
	settingsPath := filepath.Join(claudeDir, "settings.json")
	settingsObj, _, _ := fileio.ReadJSONObject(settingsPath)
	envObj, _, _ := settingsObj.Object("env")
	staleCA := filepath.ToSlash(filepath.Join(stateDir, "certs", "ca.crt"))
	_ = envObj.Set("SSL_CERT_FILE", staleCA)
	_ = settingsObj.SetObject("env", envObj)
	_ = fileio.WriteJSONAtomic(settingsPath, settingsObj, 0o600)

	prof := testProfile("prof_proxy", "203.0.113.20", "claude_pro", "gw-uid-p", "gw-mid-p")
	_, err := Activate(ctx, ActivateOptions{
		Mode:      ModeProxy,
		Profile:   prof,
		Store:     st,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       os.Getpid(),
	})
	if err != nil {
		t.Fatalf("Activate(ModeProxy): %v", err)
	}

	patchedSettings, _, _ := fileio.ReadJSONObject(settingsPath)
	patchedEnv, _, _ := patchedSettings.Object("env")
	assertEnvValue(t, patchedEnv, "HTTPS_PROXY", "http://127.0.0.1:18897")
	if patchedEnv.Has("SSL_CERT_FILE") {
		t.Fatal("expected stale gateway SSL_CERT_FILE to be self-healed (deleted)")
	}
	if patchedEnv.Has("CLAUDE_CODE_CLIENT_CERT") || patchedEnv.Has("CLAUDE_CODE_CLIENT_KEY") {
		t.Fatal("expected ModeProxy to omit CLAUDE_CODE_CLIENT_CERT/KEY")
	}

	// Live PID -> active=true, dirty=false.
	liveStatus, err := Inspect(ctx, InspectOptions{ClaudeDir: claudeDir, HomeDir: homeDir, StateDir: stateDir})
	if err != nil || !liveStatus.IsActive || liveStatus.IsDirty {
		t.Fatalf("expected active proxy status for live PID, got %+v err=%v", liveStatus, err)
	}

	// Simulate crashed daemon PID -> active=false, dirty=true.
	_, err = Activate(ctx, ActivateOptions{
		Mode:      ModeProxy,
		Profile:   prof,
		Store:     st,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       999998,
	})
	if err != nil {
		t.Fatalf("re-activate with dead PID: %v", err)
	}
	dirtyStatus, err := Inspect(ctx, InspectOptions{ClaudeDir: claudeDir, HomeDir: homeDir, StateDir: stateDir})
	if err != nil || dirtyStatus.IsActive || !dirtyStatus.IsDirty {
		t.Fatalf("expected dirty proxy status for dead PID, got %+v err=%v", dirtyStatus, err)
	}
}

func TestMultiProfileSwitchPreservesOriginalSessionJournal(t *testing.T) {
	ctx := context.Background()
	homeDir, claudeDir, stateDir, st := setupFixtureHome(t)

	profA := testProfile("prof_a", "203.0.113.11", "claude_max", "uid-a", "mid-a")
	profB := testProfile("prof_b", "203.0.113.12", "claude_team", "uid-b", "mid-b")

	// 1. Activate Profile A in ModeDirect.
	if _, err := Activate(ctx, ActivateOptions{
		Mode:      ModeDirect,
		Profile:   profA,
		Store:     st,
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
	}); err != nil {
		t.Fatalf("activate profA: %v", err)
	}

	// 2. Switch to Profile B in ModeProxy without restoring first.
	if _, err := Activate(ctx, ActivateOptions{
		Mode:      ModeProxy,
		Profile:   profB,
		Store:     st,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
	}); err != nil {
		t.Fatalf("switch to profB: %v", err)
	}

	// Verify Profile B fields active and client.key cleaned up.
	cjObj, _, _ := fileio.ReadJSONObject(filepath.Join(homeDir, ".claude.json"))
	if uid, _ := cjObj.String("userID"); uid != "uid-b" {
		t.Fatalf("expected active userID uid-b, got %q", uid)
	}
	credsObj, _, _ := fileio.ReadJSONObject(filepath.Join(claudeDir, ".credentials.json"))
	oauth, _, _ := fileio.UnmarshalField[oauthCredentials](credsObj, "claudeAiOauth")
	if oauth.SubscriptionType != "team" {
		t.Fatalf("expected subscriptionType team, got %q", oauth.SubscriptionType)
	}
	if _, err := os.Stat(filepath.Join(stateDir, "certs", "client.key")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected client.key cleaned up after switching to ModeProxy, err=%v", err)
	}

	// 3. Restore MUST return to original pre-gateway state (NOT Profile A!).
	if _, err := Restore(ctx, RestoreOptions{ClaudeDir: claudeDir, HomeDir: homeDir, StateDir: stateDir, Store: st}); err != nil {
		t.Fatalf("restore after multi-profile switch: %v", err)
	}
	restoredSettings, _, _ := fileio.ReadJSONObject(filepath.Join(claudeDir, "settings.json"))
	restoredEnv, _, _ := restoredSettings.Object("env")
	assertEnvValue(t, restoredEnv, "ANTHROPIC_BASE_URL", "https://old-3p.example.com")
	assertEnvValue(t, restoredEnv, "CLAUDE_CODE_CLIENT_CERT", "/Users/dev/orig-client.crt")

	restoredCJ, _, _ := fileio.ReadJSONObject(filepath.Join(homeDir, ".claude.json"))
	if uid, _ := restoredCJ.String("userID"); uid != "orig-user-id" {
		t.Fatalf("expected original userID restored, got %q", uid)
	}
	if mid, _ := restoredCJ.String("machineID"); mid != "orig-machine-id" {
		t.Fatalf("expected original machineID restored, got %q", mid)
	}
}

func TestRestore_ThreeWayConflictPreservesUserEditsAndRealRelogin(t *testing.T) {
	ctx := context.Background()
	homeDir, claudeDir, stateDir, st := setupFixtureHome(t)
	prof := testProfile("prof_3way", "203.0.113.30", "claude_max", "uid-3way", "mid-3way")

	if _, err := Activate(ctx, ActivateOptions{
		Mode:      ModeDirect,
		Profile:   prof,
		Store:     st,
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
	}); err != nil {
		t.Fatalf("Activate: %v", err)
	}

	// Simulate mid-session user edit to NO_PROXY in settings.json.
	settingsPath := filepath.Join(claudeDir, "settings.json")
	sObj, _, _ := fileio.ReadJSONObject(settingsPath)
	eObj, _, _ := sObj.Object("env")
	_ = eObj.Set("NO_PROXY", "localhost,custom.user.edit")
	_ = sObj.SetObject("env", eObj)
	_ = fileio.WriteJSONAtomic(settingsPath, sObj, 0o600)

	// Simulate user logging into a real account mid-session.
	credsPath := filepath.Join(claudeDir, ".credentials.json")
	cObj, _, _ := fileio.ReadJSONObject(credsPath)
	_ = cObj.Set("claudeAiOauth", oauthCredentials{
		AccessToken:  "sk-ant-oat01-NEW-REAL-LOGIN",
		RefreshToken: "sk-ant-ort01-NEW-REAL-LOGIN",
		ExpiresAt:    2000000000000,
		Scopes:       []string{"user:profile"},
	})
	_ = fileio.WriteJSONAtomic(credsPath, cObj, 0o600)

	cjPath := filepath.Join(homeDir, ".claude.json")
	cjObj, _, _ := fileio.ReadJSONObject(cjPath)
	_ = cjObj.SetRaw("oauthAccount", []byte(`{"emailAddress":"new-real@example.com"}`))
	_ = fileio.WriteJSONAtomic(cjPath, cjObj, 0o600)

	if _, err := Restore(ctx, RestoreOptions{ClaudeDir: claudeDir, HomeDir: homeDir, StateDir: stateDir, Store: st}); err != nil {
		t.Fatalf("Restore: %v", err)
	}

	// User's manual NO_PROXY edit must survive; untouched HTTPS_PROXY must be cleaned.
	afterSettings, _, _ := fileio.ReadJSONObject(settingsPath)
	afterEnv, _, _ := afterSettings.Object("env")
	assertEnvValue(t, afterEnv, "NO_PROXY", "localhost,custom.user.edit")
	if afterEnv.Has("HTTPS_PROXY") {
		t.Fatal("expected untouched HTTPS_PROXY removed")
	}

	// User's real re-login credentials & oauthAccount must survive!
	afterCreds, _, _ := fileio.ReadJSONObject(credsPath)
	afterOAuth, _, _ := fileio.UnmarshalField[oauthCredentials](afterCreds, "claudeAiOauth")
	if afterOAuth.AccessToken != "sk-ant-oat01-NEW-REAL-LOGIN" {
		t.Fatalf("expected new real access token preserved, got %q", afterOAuth.AccessToken)
	}
	afterCJ, _, _ := fileio.ReadJSONObject(cjPath)
	acctRaw, _ := afterCJ.Raw("oauthAccount")
	if !strings.Contains(string(acctRaw), "new-real@example.com") {
		t.Fatalf("expected new real oauthAccount preserved, got %q", string(acctRaw))
	}
}

func TestActivate_PartialFailureRollback(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod read-only rollback test requires non-root unix")
	}
	ctx := context.Background()
	homeDir, claudeDir, stateDir, st := setupFixtureHome(t)
	settingsPath := filepath.Join(claudeDir, "settings.json")
	credsPath := filepath.Join(claudeDir, ".credentials.json")

	origSettings, _ := os.ReadFile(settingsPath)
	origCreds, _ := os.ReadFile(credsPath)

	// Make homeDir 0500 so .claude.json is readable during pre-read, but atomic temp write fails!
	if err := os.Chmod(homeDir, 0o500); err != nil {
		t.Fatalf("chmod homeDir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(homeDir, 0o700) })

	prof := testProfile("prof_fail", "203.0.113.99", "claude_max", "uid-fail", "mid-fail")
	_, err := Activate(ctx, ActivateOptions{
		Mode:      ModeDirect,
		Profile:   prof,
		Store:     st,
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
	})
	if err == nil {
		t.Fatal("expected Activate to fail when homeDir is read-only")
	}

	_ = os.Chmod(homeDir, 0o700)

	afterSettings, _ := os.ReadFile(settingsPath)
	afterCreds, _ := os.ReadFile(credsPath)
	if !bytes.Equal(origSettings, afterSettings) {
		t.Fatalf("settings.json was not rolled back cleanly")
	}
	if !bytes.Equal(origCreds, afterCreds) {
		t.Fatalf(".credentials.json was not rolled back cleanly")
	}
	if _, statErr := os.Stat(st.SessionPath()); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected session.json removed on rollback, stat err=%v", statErr)
	}
}

func TestResolveTargets_ClaudeConfigDir(t *testing.T) {
	customDir := filepath.Join(t.TempDir(), "custom-claude-profile")
	t.Setenv("CLAUDE_CONFIG_DIR", customDir)
	t.Setenv("CGW_HOME", "")

	targets, err := ResolveTargets("", "", "")
	if err != nil {
		t.Fatalf("ResolveTargets: %v", err)
	}
	if targets.ClaudeDir != customDir {
		t.Fatalf("ClaudeDir = %q, expected %q", targets.ClaudeDir, customDir)
	}
	expectedJSON := filepath.Join(customDir, ".claude.json")
	if targets.ClaudeJSONPath != expectedJSON {
		t.Fatalf("ClaudeJSONPath = %q, expected %q", targets.ClaudeJSONPath, expectedJSON)
	}
}

func TestWatchdog_RealCrashRecoveryAndDisarm(t *testing.T) {
	ctx := context.Background()
	homeDir, claudeDir, stateDir, st := setupFixtureHome(t)
	prof := testProfile("prof_wd", "203.0.113.55", "claude_max", "uid-wd", "mid-wd")

	// 1. Test real SIGKILL / process kill crash recovery via subprocess watchdog.
	parentPID := 888777
	if _, err := Activate(ctx, ActivateOptions{
		Mode:      ModeProxy,
		Profile:   prof,
		Store:     st,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       parentPID,
	}); err != nil {
		t.Fatalf("Activate for watchdog test: %v", err)
	}

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test binary: %v", err)
	}

	// Spawn a real watchdog subprocess tethered via stdin pipe.
	wd, err := StartWatchdog(WatchdogOptions{
		Executable: selfExe,
		ExtraArgs:  []string{"-test.run=^TestWatchdogSubprocessHelper$", "--"},
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		ParentPID:  parentPID,
	})
	if err != nil {
		t.Fatalf("StartWatchdog: %v", err)
	}

	// Simulate parent crash: close stdin WITHOUT sending "CLEAN"!
	_ = wd.stdin.Close()
	wd.stdin = nil

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(st.SessionPath()); errors.Is(err, os.ErrNotExist) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if _, err := os.Stat(st.SessionPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("watchdog failed to restore and remove session.json after abrupt pipe close")
	}
	_ = wd.cmd.Wait()

	restoredCJ, _, _ := fileio.ReadJSONObject(filepath.Join(homeDir, ".claude.json"))
	if uid, _ := restoredCJ.String("userID"); uid != "orig-user-id" {
		t.Fatalf("watchdog did not restore .claude.json userID, got %q", uid)
	}

	// 2. Test clean Disarm leaves active session untouched.
	if _, err := Activate(ctx, ActivateOptions{
		Mode:      ModeProxy,
		Profile:   prof,
		Store:     st,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       os.Getpid(),
	}); err != nil {
		t.Fatalf("Activate for disarm test: %v", err)
	}
	wd2, err := StartWatchdog(WatchdogOptions{
		Executable: selfExe,
		ExtraArgs:  []string{"-test.run=^TestWatchdogSubprocessHelper$", "--"},
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		ParentPID:  os.Getpid(),
	})
	if err != nil {
		t.Fatalf("StartWatchdog(2): %v", err)
	}
	wd2.Disarm()

	if _, err := os.Stat(st.SessionPath()); err != nil {
		t.Fatalf("Disarm must NOT restore active session: %v", err)
	}

	// 3. Also test actual OS process Kill() on a parent holding a watchdog pipe.
	readyFile := filepath.Join(t.TempDir(), "parent.ready")
	killerCmd := exec.Command(
		selfExe,
		"-test.run=^TestWatchdogParentKillerHelper$",
	)
	killerCmd.Env = append(
		os.Environ(),
		"CGW_TEST_PARENT_HELPER=1",
		"CGW_TEST_CLAUDE_DIR="+claudeDir,
		"CGW_TEST_HOME_DIR="+homeDir,
		"CGW_TEST_STATE_DIR="+stateDir,
		"CGW_TEST_READY_FILE="+readyFile,
	)
	if err := killerCmd.Start(); err != nil {
		t.Fatalf("start parent helper: %v", err)
	}
	readyDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(readyDeadline) {
		if _, err := os.Stat(readyFile); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(readyFile); err != nil {
		_ = killerCmd.Process.Kill()
		_ = killerCmd.Wait()
		t.Fatalf("parent helper did not signal readiness: %v", err)
	}
	if err := killerCmd.Process.Kill(); err != nil {
		t.Fatalf("SIGKILL parent helper: %v", err)
	}
	_ = killerCmd.Wait()

	killDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(killDeadline) {
		if _, err := os.Stat(st.SessionPath()); errors.Is(err, os.ErrNotExist) {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if _, err := os.Stat(st.SessionPath()); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("real SIGKILL crash recovery failed: session.json still present")
	}
}

func TestWatchdogSubprocessHelper(t *testing.T) {
	opts, isWatchdog, err := ParseWatchdogArgs(os.Args[1:])
	if err != nil {
		t.Fatalf("ParseWatchdogArgs: %v", err)
	}
	if !isWatchdog {
		return
	}
	if err := RunWatchdog(context.Background(), opts); err != nil {
		t.Fatalf("RunWatchdog: %v", err)
	}
}

func TestWatchdogParentKillerHelper(t *testing.T) {
	if os.Getenv("CGW_TEST_PARENT_HELPER") != "1" {
		return
	}
	claudeDir := os.Getenv("CGW_TEST_CLAUDE_DIR")
	homeDir := os.Getenv("CGW_TEST_HOME_DIR")
	stateDir := os.Getenv("CGW_TEST_STATE_DIR")
	readyFile := os.Getenv("CGW_TEST_READY_FILE")

	st, err := store.New(store.Options{BaseDir: stateDir, KeySeed: "test-host-seed"})
	if err != nil {
		os.Exit(2)
	}
	prof := testProfile("prof_kill", "203.0.113.66", "claude_max", "uid-kill", "mid-kill")
	if _, err := Activate(context.Background(), ActivateOptions{
		Mode:      ModeProxy,
		Profile:   prof,
		Store:     st,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       os.Getpid(),
	}); err != nil {
		os.Exit(3)
	}

	selfExe, err := os.Executable()
	if err != nil {
		os.Exit(4)
	}
	if _, err := StartWatchdog(WatchdogOptions{
		Executable: selfExe,
		ExtraArgs:  []string{"-test.run=^TestWatchdogSubprocessHelper$", "--"},
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		ParentPID:  os.Getpid(),
	}); err != nil {
		os.Exit(5)
	}
	_ = os.WriteFile(readyFile, []byte("READY\n"), 0o600)
	time.Sleep(30 * time.Second)
}

func assertEnvValue(t *testing.T, envObj fileio.JSONObject, key, expected string) {
	t.Helper()
	got, ok := envObj.String(key)
	if !ok || got != expected {
		t.Fatalf("env[%q] = (%q, %v), expected (%q, true)", key, got, ok, expected)
	}
}
