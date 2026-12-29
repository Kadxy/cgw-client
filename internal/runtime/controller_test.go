package runtime

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/claudecfg"
	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/store"
)

type recordingHook struct {
	mu          sync.Mutex
	events      []string
	failConnect error
	failReset   error
	lastProfile string
}

func (h *recordingHook) OnConnect(_ context.Context, prof *store.Profile) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failConnect != nil {
		return h.failConnect
	}
	h.events = append(h.events, "connect:"+prof.ProfileID)
	h.lastProfile = prof.ProfileID
	return nil
}

func (h *recordingHook) OnDisconnect(_ context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, "disconnect")
	return nil
}

func (h *recordingHook) OnReset(_ context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.failReset != nil {
		return h.failReset
	}
	h.events = append(h.events, "reset")
	return nil
}

func (h *recordingHook) snapshotEvents() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.events)
}

func makeSelfSignedPEMs(t *testing.T, cn string) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return string(certBytes), string(certBytes), string(keyBytes)
}

func startMockEnrollServer(t *testing.T, responses map[string]enroll.Response) *httptest.Server {
	t.Helper()
	used := map[string]bool{}
	var mu sync.Mutex

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/enroll" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req enroll.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		resp, ok := responses[req.Code]
		if !ok {
			http.Error(w, `{"error":"invalid enroll code"}`, http.StatusBadRequest)
			return
		}
		if used[req.Code] {
			http.Error(w, `{"error":"enroll code already used"}`, http.StatusConflict)
			return
		}
		used[req.Code] = true
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func makeEnrollResponse(t *testing.T, id, name, email, plan, uid, mid string) enroll.Response {
	t.Helper()
	caPEM, certPEM, keyPEM := makeSelfSignedPEMs(t, id)
	return enroll.Response{
		ProfileID:         id,
		GatewayHost:       "127.0.0.1",
		GatewayPort:       443,
		ClientCertPEM:     certPEM,
		ClientKeyPEM:      keyPEM,
		ClientChainPEM:    certPEM,
		FleetRootCAPEM:    caPEM,
		CertExpiresAt:     time.Now().UTC().Add(30 * 24 * time.Hour),
		DeviceUserID:      uid,
		DeviceMachineID:   mid,
		DisplayEmail:      email,
		DisplayName:       name,
		PlanType:          plan,
		DummyAccessToken:  enroll.DefaultDummyAccessToken,
		DummyRefreshToken: enroll.DefaultDummyRefreshToken,
	}
}

func TestControllerModeDirectLifecycleAndSnapshotContract(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(homeDir, ".cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	enrollSrv := startMockEnrollServer(t, map[string]enroll.Response{
		"enroll_seat1": makeEnrollResponse(t, "prof_1", "Seat One", "one@example.com", "claude_max_20x", "uid-1", "mid-1"),
		"enroll_seat2": makeEnrollResponse(t, "prof_2", "Seat Two", "two@example.com", "claude_pro", "uid-2", "mid-2"),
	})

	hook := &recordingHook{}
	var changeCount int
	var changeMu sync.Mutex

	ctrl, err := New(Options{
		Mode:       claudecfg.ModeDirect,
		ControlURL: enrollSrv.URL,
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		KeySeed:    "test-seed-direct",
		Hook:       hook,
		OnChange: func(Snapshot) {
			changeMu.Lock()
			changeCount++
			changeMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}

	// Empty snapshot must serialize profiles as [] and contain all frontend JSON keys.
	emptySnap, err := ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("empty snapshot: %v", err)
	}
	rawJSON, err := json.Marshal(emptySnap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot json: %v", err)
	}
	for _, key := range []string{
		"connected",
		"hasProfile",
		"activeProfileId",
		"listenAddr",
		"configPatched",
		"configDirty",
		"hasMacKeychainCreds",
		"keychainNote",
		"requestsTotal",
		"errorsTotal",
		"lastError",
		"profiles",
	} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("snapshot json missing required frontend field %q: %s", key, string(rawJSON))
		}
	}
	if string(decoded["profiles"]) != "[]" {
		t.Fatalf("expected empty profiles array [], got %s", string(decoded["profiles"]))
	}

	// Enroll two profiles.
	p1, err := ctrl.Enroll(ctx, EnrollOptions{Code: "enroll_seat1", Alias: "work"})
	if err != nil {
		t.Fatalf("enroll seat1: %v", err)
	}
	if p1.DisplayLabel() != "work" {
		t.Fatalf("expected alias work, got %q", p1.DisplayLabel())
	}

	p2, err := ctrl.Enroll(ctx, EnrollOptions{Code: "enroll_seat2"})
	if err != nil {
		t.Fatalf("enroll seat2: %v", err)
	}
	if p2.ProfileID != "prof_2" {
		t.Fatalf("expected prof_2, got %q", p2.ProfileID)
	}

	// Switch back to seat 1 by alias.
	switched, err := ctrl.UseProfile(ctx, "work")
	if err != nil {
		t.Fatalf("use work: %v", err)
	}
	if switched.ProfileID != "prof_1" {
		t.Fatalf("expected prof_1, got %q", switched.ProfileID)
	}

	snap, err := ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !snap.IsConnected || !snap.IsConfigPatched || snap.ActiveProfileID != "prof_1" || len(snap.Profiles) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}

	// Removing active profile falls back to prof_2.
	removed, err := ctrl.RemoveProfile(ctx, "work")
	if err != nil {
		t.Fatalf("remove work: %v", err)
	}
	if removed.ProfileID != "prof_1" {
		t.Fatalf("expected removed prof_1, got %q", removed.ProfileID)
	}
	snap, err = ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after remove: %v", err)
	}
	if snap.ActiveProfileID != "prof_2" || len(snap.Profiles) != 1 {
		t.Fatalf("expected fallback to prof_2, got %+v", snap)
	}

	// Restore without purge preserves prof_2 while unpatching ~/.claude/*.
	restored, err := ctrl.Restore(ctx, false)
	if err != nil || !restored {
		t.Fatalf("restore(false) = (%v, %v)", restored, err)
	}
	snap, err = ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after restore: %v", err)
	}
	if snap.IsConfigPatched || len(snap.Profiles) != 1 {
		t.Fatalf("expected unpatched with 1 stored profile, got %+v", snap)
	}

	// Restore with purgeAll removes remaining profile and calls OnReset.
	if _, err := ctrl.Restore(ctx, true); err != nil {
		t.Fatalf("restore(true): %v", err)
	}
	snap, err = ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after purge: %v", err)
	}
	if snap.HasProfile || len(snap.Profiles) != 0 {
		t.Fatalf("expected 0 profiles after purge, got %+v", snap)
	}

	events := hook.snapshotEvents()
	expectedEvents := []string{
		"connect:prof_1",
		"connect:prof_2",
		"connect:prof_1",
		"connect:prof_2",
		"disconnect",
		"reset",
	}
	if !slices.Equal(events, expectedEvents) {
		t.Fatalf("unexpected hook events: got %v, want %v", events, expectedEvents)
	}

	changeMu.Lock()
	defer changeMu.Unlock()
	if changeCount < 5 {
		t.Fatalf("expected OnChange callbacks to fire, got %d", changeCount)
	}
}

func TestControllerModeProxyConnectDisconnectAndHookRollback(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(homeDir, ".cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	enrollSrv := startMockEnrollServer(t, map[string]enroll.Response{
		"enroll_proxy01": makeEnrollResponse(t, "prof_p1", "Proxy Seat", "p1@example.com", "max", "uid-p1", "mid-p1"),
	})

	hook := &recordingHook{}
	ctrl, err := New(Options{
		Mode:       claudecfg.ModeProxy,
		ControlURL: enrollSrv.URL,
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		KeySeed:    "test-seed-proxy",
		ListenAddr: "127.0.0.1:0",
		Hook:       hook,
	})
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Shutdown(ctx) })

	// Connect without profile returns ErrNoProfile.
	if err := ctrl.Connect(ctx); !errors.Is(err, ErrNoProfile) {
		t.Fatalf("expected ErrNoProfile, got %v", err)
	}

	// Enroll auto-starts proxy and connects.
	if _, err := ctrl.Enroll(ctx, EnrollOptions{Code: "enroll_proxy01"}); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	snap, err := ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !snap.IsConnected || !snap.IsConfigPatched || snap.ListenAddr == "" || snap.ListenAddr == "127.0.0.1:0" {
		t.Fatalf("expected connected proxy snapshot, got %+v", snap)
	}

	// Proxy error updates LastError; proxy success clears it.
	ctrl.handleProxyError(enroll.ErrIPLeaseConflict)
	snap, _ = ctrl.Snapshot(ctx)
	if snap.LastError != enroll.FriendlyError(enroll.ErrIPLeaseConflict) {
		t.Fatalf("expected friendly IP lease error, got %q", snap.LastError)
	}
	ctrl.handleProxySuccess()
	snap, _ = ctrl.Snapshot(ctx)
	if snap.LastError != "" {
		t.Fatalf("expected LastError cleared on success, got %q", snap.LastError)
	}

	// Disconnect restores ~/.claude/* and calls OnDisconnect.
	if err := ctrl.Disconnect(ctx); err != nil {
		t.Fatalf("disconnect: %v", err)
	}
	snap, _ = ctrl.Snapshot(ctx)
	if snap.IsConnected || snap.IsConfigPatched {
		t.Fatalf("expected disconnected and restored snapshot, got %+v", snap)
	}

	// If OnConnect hook fails, Connect must roll back cleanly (disconnected + unpatched).
	hook.failConnect = errors.New("boom")
	if err := ctrl.Connect(ctx); err == nil {
		t.Fatal("expected Connect to fail when hook returns error")
	}
	snap, _ = ctrl.Snapshot(ctx)
	if snap.IsConnected || snap.IsConfigPatched {
		t.Fatalf("expected rollback on hook error, got %+v", snap)
	}

	// Reset purges profile and calls OnReset.
	hook.failConnect = nil
	if err := ctrl.Reset(ctx); err != nil {
		t.Fatalf("reset: %v", err)
	}
	snap, _ = ctrl.Snapshot(ctx)
	if snap.HasProfile || snap.IsConnected || snap.IsConfigPatched {
		t.Fatalf("expected clean state after reset, got %+v", snap)
	}

	events := hook.snapshotEvents()
	if !slices.Equal(events, []string{"connect:prof_p1", "disconnect", "reset"}) {
		t.Fatalf("unexpected hook events: %v", events)
	}
}

func TestControllerModeProxyWatchdogArmAndDisarm(t *testing.T) {
	if opts, isWatchdog, err := claudecfg.ParseWatchdogArgs(os.Args[1:]); isWatchdog {
		if err != nil {
			t.Fatalf("parse watchdog args: %v", err)
		}
		_ = claudecfg.RunWatchdog(context.Background(), opts)
		return
	}

	ctx := context.Background()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(homeDir, ".cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	enrollSrv := startMockEnrollServer(t, map[string]enroll.Response{
		"enroll_watchdog01": makeEnrollResponse(t, "prof_wd", "Watchdog Seat", "wd@example.com", "pro", "uid-wd", "mid-wd"),
	})

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("resolve test binary: %v", err)
	}

	ctrl, err := New(Options{
		Mode:               claudecfg.ModeProxy,
		ControlURL:         enrollSrv.URL,
		ClaudeDir:          claudeDir,
		HomeDir:            homeDir,
		StateDir:           stateDir,
		KeySeed:            "test-seed-wd",
		ListenAddr:         "127.0.0.1:0",
		UseWatchdog:        true,
		WatchdogExecutable: exe,
		WatchdogExtraArgs:  []string{"-test.run=^TestControllerModeProxyWatchdogArmAndDisarm$", "--"},
	})
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}
	t.Cleanup(func() { _ = ctrl.Shutdown(ctx) })

	if _, err := ctrl.Enroll(ctx, EnrollOptions{Code: "enroll_watchdog01"}); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	ctrl.mu.RLock()
	hasWD := ctrl.watchdog != nil
	ctrl.mu.RUnlock()
	if !hasWD {
		t.Fatal("expected watchdog to be armed on Connect in ModeProxy")
	}

	if err := ctrl.Disconnect(ctx); err != nil {
		t.Fatalf("disconnect: %v", err)
	}

	ctrl.mu.RLock()
	hasWD = ctrl.watchdog != nil
	ctrl.mu.RUnlock()
	if hasWD {
		t.Fatal("expected watchdog to be disarmed after clean Disconnect")
	}
}

func TestControllerModeDirectRemoveLastProfileInvokesOnDisconnect(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(homeDir, ".cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	enrollSrv := startMockEnrollServer(t, map[string]enroll.Response{
		"enroll_only01": makeEnrollResponse(t, "prof_only", "Only Seat", "only@example.com", "pro", "uid-o", "mid-o"),
	})

	hook := &recordingHook{}
	ctrl, err := New(Options{
		Mode:       claudecfg.ModeDirect,
		ControlURL: enrollSrv.URL,
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		KeySeed:    "test-seed-remove-last",
		Hook:       hook,
	})
	if err != nil {
		t.Fatalf("new controller: %v", err)
	}

	if _, err := ctrl.Enroll(ctx, EnrollOptions{Code: "enroll_only01"}); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := ctrl.RemoveProfile(ctx, "prof_only"); err != nil {
		t.Fatalf("remove last active profile: %v", err)
	}

	events := hook.snapshotEvents()
	expected := []string{"connect:prof_only", "disconnect"}
	if !slices.Equal(events, expected) {
		t.Fatalf("unexpected hook events: got %v, want %v", events, expected)
	}
}

func TestControllerModeProxySnapshotDoesNotFlagActiveDirectSessionAsDirty(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(homeDir, ".cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	enrollSrv := startMockEnrollServer(t, map[string]enroll.Response{
		"enroll_dir01": makeEnrollResponse(t, "prof_dir", "Direct Seat", "dir@example.com", "max", "uid-d", "mid-d"),
	})

	// Activate a valid ModeDirect session (e.g. via cgw-cli).
	directCtrl, err := New(Options{
		Mode:       claudecfg.ModeDirect,
		ControlURL: enrollSrv.URL,
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		KeySeed:    "test-seed-shared",
	})
	if err != nil {
		t.Fatalf("new direct controller: %v", err)
	}
	if _, err := directCtrl.Enroll(ctx, EnrollOptions{Code: "enroll_dir01"}); err != nil {
		t.Fatalf("direct enroll: %v", err)
	}

	// Open a disconnected ModeProxy controller sharing the same ~/.cgw and ~/.claude.
	proxyCtrl, err := New(Options{
		Mode:       claudecfg.ModeProxy,
		ControlURL: enrollSrv.URL,
		ClaudeDir:  claudeDir,
		HomeDir:    homeDir,
		StateDir:   stateDir,
		KeySeed:    "test-seed-shared",
		ListenAddr: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("new proxy controller: %v", err)
	}
	t.Cleanup(func() { _ = proxyCtrl.Shutdown(ctx) })

	snap, err := proxyCtrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("proxy snapshot: %v", err)
	}
	if snap.IsConnected {
		t.Fatal("expected disconnected ModeProxy controller to report IsConnected=false")
	}
	if !snap.IsConfigPatched {
		t.Fatal("expected active ModeDirect session to report IsConfigPatched=true")
	}
	if snap.IsConfigDirty {
		t.Fatal("active ModeDirect session must not be flagged as crash-dirty in ModeProxy Snapshot")
	}

	// By contrast, a live ModeProxy session left active while proxyCtrl is disconnected MUST report IsConfigDirty=true.
	prof, err := proxyCtrl.store.GetProfile("prof_dir")
	if err != nil {
		t.Fatalf("get stored profile: %v", err)
	}
	if _, err := claudecfg.Activate(ctx, claudecfg.ActivateOptions{
		Mode:      claudecfg.ModeProxy,
		Profile:   prof,
		Store:     proxyCtrl.store,
		ProxyURL:  "http://127.0.0.1:18897",
		ClaudeDir: claudeDir,
		HomeDir:   homeDir,
		StateDir:  stateDir,
		PID:       os.Getpid(),
	}); err != nil {
		t.Fatalf("activate proxy session: %v", err)
	}

	snap, err = proxyCtrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("proxy snapshot with stale proxy session: %v", err)
	}
	if !snap.IsConfigDirty {
		t.Fatal("expected stale ModeProxy session while disconnected to report IsConfigDirty=true")
	}
}
