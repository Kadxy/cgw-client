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
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/runtime"
)

func makeTestCertPEMs(t *testing.T, cn string) (string, string, string) {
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
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, certPEM, keyPEM
}

func startCLIEnrollServer(t *testing.T) *httptest.Server {
	t.Helper()
	ca1, cert1, key1 := makeTestCertPEMs(t, "prof_work")
	ca2, cert2, key2 := makeTestCertPEMs(t, "prof_personal")

	responses := map[string]enroll.Response{
		"enroll_work01": {
			ProfileID:         "prof_work",
			GatewayHost:       "edge-hk.example.test",
			GatewayPort:       443,
			ClientCertPEM:     cert1,
			ClientKeyPEM:      key1,
			ClientChainPEM:    cert1,
			FleetRootCAPEM:    ca1,
			CertExpiresAt:     time.Now().UTC().Add(30 * 24 * time.Hour),
			DeviceUserID:      "uid-work",
			DeviceMachineID:   "mid-work",
			DisplayEmail:      "work@acme.test",
			DisplayName:       "Work Dev",
			PlanType:          "claude_max_20x",
			DummyAccessToken:  enroll.DefaultDummyAccessToken,
			DummyRefreshToken: enroll.DefaultDummyRefreshToken,
		},
		"enroll_pers02": {
			ProfileID:         "prof_personal",
			GatewayHost:       "edge-sg.example.test",
			GatewayPort:       8443,
			ClientCertPEM:     cert2,
			ClientKeyPEM:      key2,
			ClientChainPEM:    cert2,
			FleetRootCAPEM:    ca2,
			CertExpiresAt:     time.Now().UTC().Add(14 * 24 * time.Hour),
			DeviceUserID:      "uid-pers",
			DeviceMachineID:   "mid-pers",
			DisplayEmail:      "me@home.test",
			DisplayName:       "Personal Dev",
			PlanType:          "claude_pro",
			DummyAccessToken:  enroll.DefaultDummyAccessToken,
			DummyRefreshToken: enroll.DefaultDummyRefreshToken,
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
			http.NotFound(w, r)
			return
		}
		var req enroll.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		resp, ok := responses[req.Code]
		if !ok {
			http.Error(w, `{"error":"invalid enroll code"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCLIVersionHelpAndUnknownCommand(t *testing.T) {
	ctx := context.Background()
	var stdout, stderr bytes.Buffer

	if code := run(ctx, []string{"version"}, &stdout, &stderr, cliConfig{}); code != 0 {
		t.Fatalf("version exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "cgw-cli "+version) {
		t.Fatalf("unexpected version output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(ctx, []string{"--help"}, &stdout, &stderr, cliConfig{}); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(stdout.String(), "cgw-cli enroll") {
		t.Fatalf("unexpected help output: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(ctx, []string{"nope"}, &stdout, &stderr, cliConfig{}); code != 2 {
		t.Fatalf("expected exit 2 for unknown command, got %d", code)
	}
}

func TestCLIFullWorkflowAndEnvVars(t *testing.T) {
	ctx := context.Background()
	enrollSrv := startCLIEnrollServer(t)

	tmp := t.TempDir()
	claudeDir := filepath.Join(tmp, "custom-claude")
	stateDir := filepath.Join(tmp, "custom-cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	// Verify CGW_CONTROL_URL, CLAUDE_CONFIG_DIR, and CGW_HOME are honored.
	t.Setenv(runtime.EnvControlURL, enrollSrv.URL)
	t.Setenv("CLAUDE_CONFIG_DIR", claudeDir)
	t.Setenv("CGW_HOME", stateDir)

	cfg := defaultCLIConfig()
	cfg.keySeed = "cli-test-seed"

	execCLI := func(args ...string) (int, string, string) {
		var out, errBuf bytes.Buffer
		code := run(ctx, args, &out, &errBuf, cfg)
		return code, out.String(), errBuf.String()
	}

	// Enroll seat 1 with flags AFTER positional snippet.
	code, out, errOut := execCLI("enroll", "paste:", "enroll_work01", "--name", "main-work")
	if code != 0 {
		t.Fatalf("enroll work failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "main-work") || !strings.Contains(out, "work@acme.test") {
		t.Fatalf("unexpected enroll output: %q", out)
	}

	// Enroll seat 2 with explicit --url override.
	code, out, errOut = execCLI("enroll", "--url", enrollSrv.URL, "enroll_pers02")
	if code != 0 {
		t.Fatalf("enroll personal failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "me@home.test") || strings.Contains(out, "Personal Dev") {
		t.Fatalf("unexpected enroll seat2 output: %q", out)
	}

	// `cgw-cli use` with no args lists profiles with active marker on seat 2.
	code, out, errOut = execCLI("use")
	if code != 0 {
		t.Fatalf("use list failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "main-work") || !strings.Contains(out, "me@home.test") ||
		strings.Contains(out, "Personal Dev") || !strings.Contains(out, "*") {
		t.Fatalf("unexpected profile table:\n%s", out)
	}

	// `cgw-cli use main-work` switches back to work profile.
	code, out, errOut = execCLI("use", "main-work")
	if code != 0 {
		t.Fatalf("use main-work failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Switched active profile to main-work") {
		t.Fatalf("unexpected switch output: %q", out)
	}

	// `cgw-cli status --json` outputs valid runtime.Snapshot JSON.
	code, out, errOut = execCLI("status", "--json")
	if code != 0 {
		t.Fatalf("status --json failed: code=%d stderr=%q", code, errOut)
	}
	var snap runtime.Snapshot
	if err := json.Unmarshal([]byte(out), &snap); err != nil {
		t.Fatalf("decode status json: %v\nraw=%s", err, out)
	}
	if !snap.IsConnected || !snap.IsConfigPatched || snap.ActiveProfileID != "prof_work" || len(snap.Profiles) != 2 {
		t.Fatalf("unexpected status snapshot: %+v", snap)
	}
	if snap.ClaudeDir != claudeDir || snap.StateDir != stateDir {
		t.Fatalf("expected env dirs (%q, %q), got (%q, %q)", claudeDir, stateDir, snap.ClaudeDir, snap.StateDir)
	}

	// `cgw-cli status` text output.
	code, out, errOut = execCLI("status")
	if code != 0 {
		t.Fatalf("status text failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Status:      active") || !strings.Contains(out, "main-work") {
		t.Fatalf("unexpected text status:\n%s", out)
	}

	// `cgw-cli remove main-work` removes active profile and falls back to prof_personal.
	code, out, errOut = execCLI("remove", "main-work")
	if code != 0 {
		t.Fatalf("remove failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Removed profile main-work") || !strings.Contains(out, "me@home.test") {
		t.Fatalf("unexpected remove output:\n%s", out)
	}

	// `cgw-cli restore` unpatches ~/.claude without deleting stored profile.
	code, out, errOut = execCLI("restore")
	if code != 0 {
		t.Fatalf("restore failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "Restored Claude Code configuration") {
		t.Fatalf("unexpected restore output: %q", out)
	}

	// `cgw-cli restore --all` purges saved profiles too.
	code, out, errOut = execCLI("restore", "--all")
	if code != 0 {
		t.Fatalf("restore --all failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "purged") {
		t.Fatalf("unexpected restore --all output: %q", out)
	}

	code, out, errOut = execCLI("status", "--json")
	if code != 0 {
		t.Fatalf("final status --json failed: code=%d stderr=%q", code, errOut)
	}
	if err := json.Unmarshal([]byte(out), &snap); err != nil {
		t.Fatalf("decode final status json: %v", err)
	}
	if snap.HasProfile || snap.IsConfigPatched || len(snap.Profiles) != 0 {
		t.Fatalf("expected clean state after restore --all, got %+v", snap)
	}
}

func TestCLIEnrollMissingControlURLFriendlyError(t *testing.T) {
	origDefault := enroll.DefaultControlURL
	t.Cleanup(func() { enroll.DefaultControlURL = origDefault })
	enroll.DefaultControlURL = ""

	tmp := t.TempDir()
	t.Setenv(runtime.EnvControlURL, "")
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(tmp, "claude"))
	t.Setenv("CGW_HOME", filepath.Join(tmp, "cgw"))

	var stdout, stderr bytes.Buffer
	code := run(
		context.Background(),
		[]string{"enroll", "enroll_missingurl1"},
		&stdout,
		&stderr,
		defaultCLIConfig(),
	)
	if code == 0 {
		t.Fatal("expected non-zero exit when no control URL is configured")
	}
	if !strings.Contains(stderr.String(), "--url") || !strings.Contains(stderr.String(), "CGW_CONTROL_URL") {
		t.Fatalf("expected friendly control URL guidance in stderr, got %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--help"}, &stdout, &stderr, defaultCLIConfig()); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(stdout.String(), "required unless passed via --url") {
		t.Fatalf("expected required control URL hint in help when DefaultControlURL is empty, got:\n%s", stdout.String())
	}

	enroll.DefaultControlURL = "gateway.example.com/"
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"--help"}, &stdout, &stderr, defaultCLIConfig()); code != 0 {
		t.Fatalf("help with default url exit=%d", code)
	}
	if !strings.Contains(stdout.String(), "(default: https://gateway.example.com)") {
		t.Fatalf("expected normalized default control URL in help, got:\n%s", stdout.String())
	}
}
