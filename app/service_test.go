package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/Kadxy/cgw-client/internal/claudecfg"
	"github.com/Kadxy/cgw-client/internal/enroll"
	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

func TestWailsBindingsMatchFrontendContract(t *testing.T) {
	ctrl := newTestController(t, "")
	svc := NewGatewayService(ctrl, nil, nil)

	// Initialize Wails global application state without starting a native event loop.
	_ = application.New(application.Options{Name: "test"})

	bindings := application.NewBindings(nil, nil)
	if err := bindings.Add(application.NewService(svc)); err != nil {
		t.Fatalf("bindings.Add(GatewayService): %v", err)
	}

	// Must match app/frontend/src/lib/bridge.ts SERVICE_PREFIX + method calls exactly.
	// Note: in `go build` package main reflects PkgPath() == "main", while `go test` uses
	// the module import path; asserting both the exact type name and every method suffix
	// verifies the exact runtime FQN ("main.GatewayService.<Method>").
	svcType := reflect.TypeFor[GatewayService]()
	if svcType.Name() != "GatewayService" {
		t.Fatalf("service type name = %q, want GatewayService", svcType.Name())
	}
	prefix := svcType.PkgPath() + "." + svcType.Name() + "."

	expectedMethods := []struct {
		method    string
		numInputs int
	}{
		{method: "Status", numInputs: 1},
		{method: "Enroll", numInputs: 3},
		{method: "Connect", numInputs: 1},
		{method: "Disconnect", numInputs: 1},
		{method: "SwitchProfile", numInputs: 2},
		{method: "RemoveProfile", numInputs: 2},
		{method: "Restore", numInputs: 1},
		{method: "Reset", numInputs: 1},
		{method: "Quit", numInputs: 1},
	}

	if got := reflect.TypeFor[*GatewayService]().NumMethod(); got != len(expectedMethods) {
		t.Fatalf(
			"exported method count on *GatewayService = %d, want %d (no internal helpers in Wails RPC)",
			got,
			len(expectedMethods),
		)
	}

	for _, tc := range expectedMethods {
		fqn := prefix + tc.method
		t.Run(tc.method, func(t *testing.T) {
			bound := bindings.Get(&application.CallOptions{MethodName: fqn})
			if bound == nil {
				t.Fatalf("expected Wails bound method %q to be registered", fqn)
			}
			if got := len(bound.Inputs); got != tc.numInputs {
				t.Fatalf("method %q input count = %d, want %d", fqn, got, tc.numInputs)
			}
		})
	}
}

func TestGatewayServiceLifecycleAndShutdownRestore(t *testing.T) {
	rootPEM, clientCertPEM, clientKeyPEM := generateTestCertPair(t)
	srv := newMockEnrollServer(t, rootPEM, clientCertPEM, clientKeyPEM)
	defer srv.Close()

	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(tmp, "cgw")

	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}
	originalSettings := []byte("{\n  \"env\": {\n    \"CUSTOM_KEY\": \"keep-me\"\n  },\n  \"theme\": \"dark\"\n}\n")
	settingsPath := filepath.Join(claudeDir, "settings.json")
	if err := os.WriteFile(settingsPath, originalSettings, 0o600); err != nil {
		t.Fatalf("write original settings: %v", err)
	}

	ctrl, err := cgwruntime.New(cgwruntime.Options{
		Mode:            claudecfg.ModeProxy,
		ControlURL:      srv.URL,
		ClientVersion:   "test-1.0.0",
		HTTPClient:      srv.Client(),
		ClaudeDir:       claudeDir,
		HomeDir:         homeDir,
		StateDir:        stateDir,
		KeySeed:         "test-app-service-seed",
		ListenAddr:      "127.0.0.1:0",
		CanFallbackPort: true,
		UseWatchdog:     false,
	})
	if err != nil {
		t.Fatalf("runtime.New: %v", err)
	}

	var quitCalls atomic.Int32
	svc := NewGatewayService(ctrl, func() {
		quitCalls.Add(1)
	}, nil)

	ctx := context.Background()

	// 1. Initial unenrolled status.
	snap, err := svc.Status(ctx)
	if err != nil {
		t.Fatalf("Status initial: %v", err)
	}
	if snap.IsConnected || snap.HasProfile || len(snap.Profiles) != 0 {
		t.Fatalf("unexpected initial snapshot: %+v", snap)
	}

	// 2. Enroll first profile -> connects and patches settings.json.
	snap, err = svc.Enroll(ctx, "enroll_alpha1111", "研发主力")
	if err != nil {
		t.Fatalf("Enroll alpha: %v", err)
	}
	if !snap.IsConnected || !snap.HasProfile || snap.ActiveProfileID != "prof_alpha" {
		t.Fatalf("unexpected snapshot after enroll alpha: %+v", snap)
	}
	if !snap.IsConfigPatched || snap.ListenAddr == "" {
		t.Fatalf("expected patched config and non-empty listenAddr, got %+v", snap)
	}

	// 3. Enroll second profile and switch back to first.
	snap, err = svc.Enroll(ctx, "enroll_beta2222", "备用通道")
	if err != nil {
		t.Fatalf("Enroll beta: %v", err)
	}
	if len(snap.Profiles) != 2 || snap.ActiveProfileID != "prof_beta" {
		t.Fatalf("expected 2 profiles with prof_beta active, got %+v", snap)
	}

	snap, err = svc.SwitchProfile(ctx, "prof_alpha")
	if err != nil {
		t.Fatalf("SwitchProfile alpha: %v", err)
	}
	if !snap.IsConnected || snap.ActiveProfileID != "prof_alpha" {
		t.Fatalf("expected prof_alpha connected, got %+v", snap)
	}

	// 4. Disconnect restores original ~/.claude/settings.json.
	snap, err = svc.Disconnect(ctx)
	if err != nil {
		t.Fatalf("Disconnect: %v", err)
	}
	if snap.IsConnected || snap.IsConfigPatched {
		t.Fatalf("expected disconnected and unpatched after Disconnect, got %+v", snap)
	}
	restoredBytes, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	if !bytes.Equal(restoredBytes, originalSettings) {
		t.Fatalf("settings.json mismatch after Disconnect:\ngot:  %s\nwant: %s", restoredBytes, originalSettings)
	}

	// 5. Reconnect then Quit -> synchronous shutdown restores ~/.claude/* and invokes onQuit.
	snap, err = svc.Connect(ctx)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if !snap.IsConnected || !snap.IsConfigPatched {
		t.Fatalf("expected connected after Connect, got %+v", snap)
	}

	if err := svc.Quit(ctx); err != nil {
		t.Fatalf("Quit: %v", err)
	}
	if got := quitCalls.Load(); got != 1 {
		t.Fatalf("quit callback count = %d, want 1", got)
	}
	// Second shutdown call must be a safe idempotent no-op.
	if err := svc.shutdown(ctx); err != nil {
		t.Fatalf("second shutdown: %v", err)
	}

	restoredAfterQuit, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings after Quit: %v", err)
	}
	if !bytes.Equal(restoredAfterQuit, originalSettings) {
		t.Fatalf("settings.json not restored on Quit:\ngot:  %s\nwant: %s", restoredAfterQuit, originalSettings)
	}
}

func TestGatewayServiceRemoveAndReset(t *testing.T) {
	rootPEM, clientCertPEM, clientKeyPEM := generateTestCertPair(t)
	srv := newMockEnrollServer(t, rootPEM, clientCertPEM, clientKeyPEM)
	defer srv.Close()

	ctrl := newTestController(t, srv.URL)
	svc := NewGatewayService(ctrl, nil, nil)
	ctx := context.Background()

	if _, err := svc.Enroll(ctx, "enroll_alpha1111", ""); err != nil {
		t.Fatalf("Enroll alpha: %v", err)
	}
	if _, err := svc.Enroll(ctx, "enroll_beta2222", ""); err != nil {
		t.Fatalf("Enroll beta: %v", err)
	}

	snap, err := svc.RemoveProfile(ctx, "prof_beta")
	if err != nil {
		t.Fatalf("RemoveProfile beta: %v", err)
	}
	if len(snap.Profiles) != 1 || snap.ActiveProfileID != "prof_alpha" {
		t.Fatalf("expected fallback to prof_alpha after removing beta, got %+v", snap)
	}

	snap, err = svc.Restore(ctx)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if snap.IsConnected || snap.IsConfigPatched || !snap.HasProfile {
		t.Fatalf("expected Restore to disconnect while keeping profiles, got %+v", snap)
	}

	snap, err = svc.Reset(ctx)
	if err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if snap.HasProfile || len(snap.Profiles) != 0 || snap.IsConnected {
		t.Fatalf("expected Reset to purge all profiles, got %+v", snap)
	}
}

func TestGatewayServiceFriendlyErrors(t *testing.T) {
	origDefault := enroll.DefaultControlURL
	t.Cleanup(func() { enroll.DefaultControlURL = origDefault })
	enroll.DefaultControlURL = ""
	t.Setenv(cgwruntime.EnvControlURL, "")

	ctrl := newTestController(t, "")
	svc := NewGatewayService(ctrl, nil, nil)
	ctx := context.Background()

	if _, err := svc.Connect(ctx); err == nil || !strings.Contains(err.Error(), "激活码") {
		t.Fatalf("expected friendly no-profile error, got %v", err)
	}
	if _, err := svc.SwitchProfile(ctx, "missing"); err == nil || !strings.Contains(err.Error(), "未找到") {
		t.Fatalf("expected friendly not-found error, got %v", err)
	}
	if _, err := svc.Enroll(ctx, "not-a-valid-code", ""); err == nil || !strings.Contains(err.Error(), "激活码") {
		t.Fatalf("expected friendly invalid-code error, got %v", err)
	}
	if _, err := svc.Enroll(ctx, "enroll_missingurl1", ""); err == nil || !strings.Contains(err.Error(), "CGW_CONTROL_URL") {
		t.Fatalf("expected friendly missing control URL error, got %v", err)
	}
}

func TestInstanceGuardSingleInstanceAndStaleReclaim(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "cgw")
	ctx := context.Background()

	activated := make(chan struct{}, 2)
	guard1, err := AcquireInstanceGuard(ctx, stateDir, func() {
		activated <- struct{}{}
	})
	if err != nil {
		t.Fatalf("AcquireInstanceGuard first: %v", err)
	}
	defer guard1.Release()

	// Second acquisition while first is alive must fail with ErrAlreadyRunning and wake guard1.
	guard2, err := AcquireInstanceGuard(ctx, stateDir, nil)
	if !errors.Is(err, ErrAlreadyRunning) {
		if guard2 != nil {
			guard2.Release()
		}
		t.Fatalf("expected ErrAlreadyRunning, got guard=%v err=%v", guard2, err)
	}

	select {
	case <-activated:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first instance activation wakeup")
	}

	// Releasing first guard allows clean re-acquisition.
	guard1.Release()

	// Simulate a stale lock from a dead PID and verify automatic reclamation.
	lockPath := filepath.Join(stateDir, instanceLockFileName)
	staleRaw, err := json.Marshal(instanceLockPayload{
		PID:        999999,
		NotifyAddr: "127.0.0.1:1",
		Token:      "stale-token",
	})
	if err != nil {
		t.Fatalf("marshal stale lock: %v", err)
	}
	if err := os.WriteFile(lockPath, staleRaw, 0o600); err != nil {
		t.Fatalf("write stale lock: %v", err)
	}

	guard3, err := AcquireInstanceGuard(ctx, stateDir, nil)
	if err != nil {
		t.Fatalf("AcquireInstanceGuard after stale lock: %v", err)
	}
	guard3.Release()

	if _, statErr := os.Stat(lockPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected lock file removed after Release, got err=%v", statErr)
	}

	// Simulate an in-flight write race (empty fresh app.lock written within grace window)
	// that becomes populated by an alive instance before grace expires.
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatalf("write empty fresh lock: %v", err)
	}
	populated := make(chan struct{})
	go func() {
		time.Sleep(40 * time.Millisecond)
		liveRaw, _ := json.Marshal(instanceLockPayload{
			PID:        os.Getpid(),
			NotifyAddr: "127.0.0.1:1",
			Token:      "live-in-flight",
		})
		_ = os.WriteFile(lockPath, liveRaw, 0o600)
		close(populated)
	}()

	guard4, err := AcquireInstanceGuard(ctx, stateDir, nil)
	<-populated
	if !errors.Is(err, ErrAlreadyRunning) {
		if guard4 != nil {
			guard4.Release()
		}
		t.Fatalf("expected ErrAlreadyRunning while fresh lock is populated, got guard=%v err=%v", guard4, err)
	}
	_ = os.Remove(lockPath)
}

func TestEmbeddedAssetsValid(t *testing.T) {
	distFS, err := frontendFS()
	if err != nil {
		t.Fatalf("frontendFS: %v", err)
	}
	indexBytes, err := fs.ReadFile(distFS, "index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	if !strings.Contains(string(indexBytes), "<div id=\"root\">") {
		t.Fatalf("unexpected embedded index.html contents")
	}

	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	icons := map[string][]byte{
		"app-icon":               appIconPNG,
		"tray-connected-44":      trayConnectedTemplatePNG,
		"tray-disconnected-44":   trayDisconnectedTemplatePNG,
		"tray-connected-32":      trayConnectedLightPNG,
		"tray-disconnected-32":   trayDisconnectedLightPNG,
		"tray-connected-dark-32": trayConnectedDarkPNG,
		"tray-disconnected-dark": trayDisconnectedDarkPNG,
	}
	for name, data := range icons {
		if !bytes.HasPrefix(data, pngMagic) {
			t.Fatalf("embedded icon %q does not have valid PNG header (len=%d)", name, len(data))
		}
	}
}

func TestTrayHelpers(t *testing.T) {
	snap := cgwruntime.Snapshot{
		IsConnected:     true,
		HasProfile:      true,
		ActiveProfileID: "profile_aabbccddeeff",
		Profiles: []cgwruntime.ProfileSummary{
			{
				ID:            "profile_aabbccddeeff",
				Name:          "aabbccddeeff",
				PlanType:      "claude_pro",
				DisplayEmail:  "aabbccddeeff@workspace.local",
				DisplayName:   "User",
				RateLimitTier: "",
			},
		},
	}
	if got := buildTrayTooltip(snap); !strings.Contains(got, "CGW Desktop") ||
		!strings.Contains(got, "已连接") ||
		!strings.Contains(got, "Claude Pro · aabbccddeeff") {
		t.Fatalf("unexpected masked tooltip: %q", got)
	}

	aliased := cgwruntime.ProfileSummary{
		ID:            "prof_1",
		Name:          "研发主力",
		LocalAlias:    "研发主力",
		PlanType:      "claude_max",
		RateLimitTier: "default_claude_max_5x",
	}
	if got := profileMenuLabel(aliased); got != "研发主力 (Max 5x)" {
		t.Fatalf("unexpected aliased label: %q", got)
	}

	if got := buildTrayStatusHeader(snap); !strings.Contains(got, "已连接") {
		t.Fatalf("unexpected status header: %q", got)
	}
	key1 := buildTrayMenuKey(snap)
	snap.RequestsTotal = 999
	key2 := buildTrayMenuKey(snap)
	if key1 != key2 {
		t.Fatalf("request counter change should not force tray menu rebuild: %q != %q", key1, key2)
	}
}

func newTestController(t *testing.T, controlURL string) *cgwruntime.Controller {
	t.Helper()
	tmp := t.TempDir()
	ctrl, err := cgwruntime.New(cgwruntime.Options{
		Mode:            claudecfg.ModeProxy,
		ControlURL:      controlURL,
		ClientVersion:   "test-1.0.0",
		ClaudeDir:       filepath.Join(tmp, "home", ".claude"),
		HomeDir:         filepath.Join(tmp, "home"),
		StateDir:        filepath.Join(tmp, "cgw"),
		KeySeed:         "test-app-seed",
		ListenAddr:      "127.0.0.1:0",
		CanFallbackPort: true,
		UseWatchdog:     false,
	})
	if err != nil {
		t.Fatalf("runtime.New: %v", err)
	}
	t.Cleanup(func() {
		_ = ctrl.Shutdown(context.Background())
	})
	return ctrl
}

func newMockEnrollServer(
	t *testing.T,
	rootPEM string,
	clientCertPEM string,
	clientKeyPEM string,
) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		var req enroll.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		profileID := "prof_alpha"
		displayName := "Alpha"
		email := "alpha@example.com"
		plan := "max"
		if strings.Contains(req.Code, "beta") {
			profileID = "prof_beta"
			displayName = "Beta"
			email = "beta@example.com"
			plan = "pro"
		}

		resp := enroll.Response{
			ProfileID:         profileID,
			GatewayHost:       "127.0.0.1",
			GatewayPort:       443,
			ClientCertPEM:     clientCertPEM,
			ClientKeyPEM:      clientKeyPEM,
			ClientChainPEM:    clientCertPEM,
			FleetRootCAPEM:    rootPEM,
			CertExpiresAt:     time.Now().UTC().Add(30 * 24 * time.Hour),
			DeviceUserID:      "user-" + profileID,
			DeviceMachineID:   "machine-" + profileID,
			DisplayEmail:      email,
			DisplayName:       displayName,
			PlanType:          plan,
			DummyAccessToken:  "sk-ant-oat01-dummy-test-access",
			DummyRefreshToken: "sk-ant-ort01-dummy-test-refresh",
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
}

func generateTestCertPair(t *testing.T) (rootPEM string, certPEM string, keyPEM string) {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Fleet Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create root cert: %v", err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "test-client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTmpl, rootTmpl, &clientKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	clientKeyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}

	rootPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}))
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: clientKeyDER}))
	return rootPEM, certPEM, keyPEM
}
