package main

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/fileio"
	cgwruntime "github.com/Kadxy/cgw-client/internal/runtime"
)

type cliE2ECert struct {
	cert    *x509.Certificate
	key     crypto.Signer
	certPEM []byte
	keyPEM  []byte
}

func TestCLISubprocessE2EDirectMTLSAndRestore(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping compiled subprocess E2E test in short mode")
	}

	tmp := t.TempDir()
	binName := "cgw-cli"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	binPath := filepath.Join(tmp, binName)

	buildCmd := exec.Command("go", "build", "-ldflags", "-X main.version=0.9.0-e2e", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build cgw-cli binary: %v\n%s", err, out)
	}

	rootCA, clientCA, nodeTLS, nodeHost, nodePort, nodeHits := startRealDirectMTLSNode(t)
	alphaCert, alphaChain := issueCLIE2EClientCert(t, clientCA, "prof_e2e_alpha")
	betaCert, betaChain := issueCLIE2EClientCert(t, clientCA, "prof_e2e_beta")

	controlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
			http.NotFound(w, r)
			return
		}
		var req enroll.Request
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		switch req.Code {
		case "enroll_e2e_alpha":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(enroll.Response{
				ProfileID:         "prof_e2e_alpha",
				GatewayHost:       nodeHost,
				GatewayPort:       nodePort,
				ClientCertPEM:     string(alphaCert.certPEM),
				ClientKeyPEM:      string(alphaCert.keyPEM),
				ClientChainPEM:    alphaChain,
				FleetRootCAPEM:    string(rootCA.certPEM),
				CertExpiresAt:     time.Now().UTC().Add(30 * 24 * time.Hour),
				DeviceUserID:      "uid-alpha-001",
				DeviceMachineID:   "mid-alpha-001",
				DisplayEmail:      "alpha@e2e.test",
				DisplayName:       "Alpha Dev",
				PlanType:          "claude_max_20x",
				DummyAccessToken:  enroll.DefaultDummyAccessToken,
				DummyRefreshToken: enroll.DefaultDummyRefreshToken,
			})
		case "enroll_e2e_beta":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(enroll.Response{
				ProfileID:         "prof_e2e_beta",
				GatewayHost:       nodeHost,
				GatewayPort:       nodePort,
				ClientCertPEM:     string(betaCert.certPEM),
				ClientKeyPEM:      string(betaCert.keyPEM),
				ClientChainPEM:    betaChain,
				FleetRootCAPEM:    string(rootCA.certPEM),
				CertExpiresAt:     time.Now().UTC().Add(15 * 24 * time.Hour),
				DeviceUserID:      "uid-beta-002",
				DeviceMachineID:   "mid-beta-002",
				DisplayEmail:      "beta@e2e.test",
				DisplayName:       "Beta Dev",
				PlanType:          "claude_pro",
				DummyAccessToken:  enroll.DefaultDummyAccessToken,
				DummyRefreshToken: enroll.DefaultDummyRefreshToken,
			})
		case "enroll_expired_410":
			http.Error(w, `{"error":"enrollment code expired"}`, http.StatusGone)
		case "enroll_revoked_403":
			http.Error(w, `{"error":"profile suspended"}`, http.StatusForbidden)
		default:
			http.Error(w, `{"error":"unknown code"}`, http.StatusBadRequest)
		}
	}))
	defer controlSrv.Close()
	_ = nodeTLS

	cgwHome := filepath.Join(tmp, "cgw-home")
	claudeDir := filepath.Join(tmp, "claude-cfg")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	origSettings := []byte("{\n  \"env\": {\n    \"USER_CUSTOM_FLAG\": \"preserve-me\"\n  },\n  \"theme\": \"dark\"\n}\n")
	origCreds := []byte("{\n  \"mcpOAuth\": {\n    \"linear\": {\"token\": \"keep-mcp\"}\n  }\n}\n")
	origClaudeJSON := []byte("{\n  \"userID\": \"orig-user-id\",\n  \"machineID\": \"orig-machine-id\",\n  \"oauthAccount\": {\"emailAddress\": \"orig@personal.test\"}\n}\n")

	settingsPath := filepath.Join(claudeDir, "settings.json")
	credsPath := filepath.Join(claudeDir, ".credentials.json")
	claudeJSONPath := filepath.Join(claudeDir, ".claude.json")

	if err := os.WriteFile(settingsPath, origSettings, 0o600); err != nil {
		t.Fatalf("write orig settings: %v", err)
	}
	if err := os.WriteFile(credsPath, origCreds, 0o600); err != nil {
		t.Fatalf("write orig creds: %v", err)
	}
	if err := os.WriteFile(claudeJSONPath, origClaudeJSON, 0o600); err != nil {
		t.Fatalf("write orig .claude.json: %v", err)
	}

	runCLI := func(args ...string) (int, string, string) {
		t.Helper()
		cmd := exec.Command(binPath, args...)
		cmd.Env = append(
			os.Environ(),
			"CGW_HOME="+cgwHome,
			"CLAUDE_CONFIG_DIR="+claudeDir,
			"CGW_CONTROL_URL="+controlSrv.URL,
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		exitCode := 0
		if err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				exitCode = exitErr.ExitCode()
			} else {
				t.Fatalf("exec cgw-cli %v: %v", args, err)
			}
		}
		return exitCode, stdout.String(), stderr.String()
	}

	// 1. Version & clean status.
	code, out, errOut := runCLI("version")
	if code != 0 || !strings.Contains(out, "cgw-cli 0.9.0-e2e") {
		t.Fatalf("version failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI("status")
	if code != 0 || !strings.Contains(out, "Status:      inactive") {
		t.Fatalf("initial status failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Error paths return non-zero with friendly Chinese diagnostics.
	for _, tc := range []struct {
		name string
		arg  string
		want string
	}{
		{name: "missing prefix", arg: "not-a-code", want: "激活码"},
		{name: "expired 410", arg: "enroll_expired_410", want: "过期"},
		{name: "revoked 403", arg: "enroll_revoked_403", want: "停用"},
	} {
		t.Run("error "+tc.name, func(t *testing.T) {
			ec, _, se := runCLI("enroll", tc.arg)
			if ec == 0 {
				t.Fatalf("expected non-zero exit for %s", tc.name)
			}
			if !strings.Contains(se, tc.want) {
				t.Fatalf("expected stderr to contain %q, got %q", tc.want, se)
			}
		})
	}

	// 3. Enroll Alpha seat via real subprocess.
	code, out, errOut = runCLI("enroll", "enroll_e2e_alpha", "--name", "主力席位")
	if code != 0 {
		t.Fatalf("enroll alpha failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if !strings.Contains(out, "主力席位") || !strings.Contains(out, "alpha@e2e.test") {
		t.Fatalf("unexpected enroll alpha output: %q", out)
	}

	// 4. Verify settings.json env vars and actually complete a real TLS 1.3 mTLS CONNECT
	//    handshake to the mock Node using ONLY the materialized files from settings.json.
	settingsObj, exists, err := fileio.ReadJSONObject(settingsPath)
	if err != nil || !exists {
		t.Fatalf("read patched settings.json: exists=%v err=%v", exists, err)
	}
	envObj, hasEnv, err := settingsObj.Object("env")
	if err != nil || !hasEnv {
		t.Fatalf("read settings.json env: hasEnv=%v err=%v", hasEnv, err)
	}
	if customVal, ok := envObj.ScalarString("USER_CUSTOM_FLAG"); !ok || customVal != "preserve-me" {
		t.Fatalf("user custom env var was not preserved: ok=%v val=%q", ok, customVal)
	}

	proxyURLStr, _ := envObj.ScalarString("HTTPS_PROXY")
	caPath, _ := envObj.ScalarString("NODE_EXTRA_CA_CERTS")
	certPath, _ := envObj.ScalarString("CLAUDE_CODE_CLIENT_CERT")
	keyPath, _ := envObj.ScalarString("CLAUDE_CODE_CLIENT_KEY")
	verifyDirectMTLSConnect(t, proxyURLStr, caPath, certPath, keyPath, "prof_e2e_alpha", nodeHits)

	// 5. Enroll Beta seat, list via `use`, switch back to Alpha via alias, verify `status --json`.
	code, _, errOut = runCLI("enroll", "enroll_e2e_beta", "--name", "备用席位")
	if code != 0 {
		t.Fatalf("enroll beta failed: code=%d err=%q", code, errOut)
	}
	code, out, errOut = runCLI("use")
	if code != 0 || !strings.Contains(out, "主力席位") || !strings.Contains(out, "备用席位") {
		t.Fatalf("use list failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI("use", "主力席位")
	if code != 0 || !strings.Contains(out, "Switched active profile to 主力席位") {
		t.Fatalf("use switch failed: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runCLI("status", "--json")
	if code != 0 {
		t.Fatalf("status --json failed: code=%d err=%q", code, errOut)
	}
	var snap cgwruntime.Snapshot
	if err := json.Unmarshal([]byte(out), &snap); err != nil {
		t.Fatalf("decode status json: %v\nraw=%s", err, out)
	}
	if !snap.IsConnected || !snap.IsConfigPatched || snap.ActiveProfileID != "prof_e2e_alpha" || len(snap.Profiles) != 2 {
		t.Fatalf("unexpected status snapshot: %+v", snap)
	}

	// 6. Remove Beta, restore Claude config, and verify pre-enroll user data restored intact.
	code, _, errOut = runCLI("remove", "备用席位")
	if code != 0 {
		t.Fatalf("remove beta failed: code=%d err=%q", code, errOut)
	}
	code, out, errOut = runCLI("restore")
	if code != 0 || !strings.Contains(out, "Restored") {
		t.Fatalf("restore failed: code=%d out=%q err=%q", code, out, errOut)
	}

	restoredSettings, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read restored settings: %v", err)
	}
	if !strings.Contains(string(restoredSettings), "preserve-me") ||
		strings.Contains(string(restoredSettings), "CLAUDE_CODE_CLIENT_CERT") {
		t.Fatalf("settings.json not cleanly restored:\n%s", restoredSettings)
	}

	restoredCreds, err := os.ReadFile(credsPath)
	if err != nil {
		t.Fatalf("read restored creds: %v", err)
	}
	if !strings.Contains(string(restoredCreds), "keep-mcp") ||
		strings.Contains(string(restoredCreds), "claudeAiOauth") {
		t.Fatalf(".credentials.json not cleanly restored:\n%s", restoredCreds)
	}

	restoredClaudeJSON, err := os.ReadFile(claudeJSONPath)
	if err != nil {
		t.Fatalf("read restored .claude.json: %v", err)
	}
	if !strings.Contains(string(restoredClaudeJSON), "orig-user-id") ||
		!strings.Contains(string(restoredClaudeJSON), "orig@personal.test") {
		t.Fatalf(".claude.json not cleanly restored:\n%s", restoredClaudeJSON)
	}

	// 7. Purge everything with `restore --all`.
	code, _, errOut = runCLI("restore", "--all")
	if code != 0 {
		t.Fatalf("restore --all failed: code=%d err=%q", code, errOut)
	}
	code, out, _ = runCLI("status", "--json")
	if code != 0 {
		t.Fatalf("final status --json failed: code=%d", code)
	}
	var finalSnap cgwruntime.Snapshot
	if err := json.Unmarshal([]byte(out), &finalSnap); err != nil {
		t.Fatalf("decode final status: %v", err)
	}
	if finalSnap.HasProfile || finalSnap.IsConfigPatched || len(finalSnap.Profiles) != 0 {
		t.Fatalf("expected completely purged state, got %+v", finalSnap)
	}
}

func verifyDirectMTLSConnect(
	t *testing.T,
	proxyURLStr string,
	caPath string,
	certPath string,
	keyPath string,
	wantCN string,
	nodeHits *sync.Map,
) {
	t.Helper()
	parsed, err := url.Parse(proxyURLStr)
	if err != nil {
		t.Fatalf("parse HTTPS_PROXY %q: %v", proxyURLStr, err)
	}
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read NODE_EXTRA_CA_CERTS %q: %v", caPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatalf("invalid CA PEM at %q", caPath)
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load client keypair (%q, %q): %v", certPath, keyPath, err)
	}

	conn, err := tls.Dial("tcp", parsed.Host, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      pool,
		Certificates: []tls.Certificate{pair},
		ServerName:   parsed.Hostname(),
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("direct TLS 1.3 mTLS dial to %s failed: %v", parsed.Host, err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := io.WriteString(
		conn,
		"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n",
	); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if _, seen := nodeHits.Load(wantCN); !seen {
		t.Fatalf("mock Node did not record mTLS client CN %q", wantCN)
	}
}

func startRealDirectMTLSNode(
	t *testing.T,
) (*cliE2ECert, *cliE2ECert, *tls.Config, string, int, *sync.Map) {
	t.Helper()
	now := time.Now().UTC()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen root key: %v", err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "CLI E2E Fleet Root CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootCA := signCLIE2ECert(t, rootTmpl, rootTmpl, rootKey.Public(), rootKey, rootKey)

	clientCAKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen client ca key: %v", err)
	}
	clientCATmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "CLI E2E Fleet Client CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	clientCA := signCLIE2ECert(t, clientCATmpl, rootCA.cert, clientCAKey.Public(), rootCA.key, clientCAKey)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	srvCert := signCLIE2ECert(t, srvTmpl, rootCA.cert, srvKey.Public(), rootCA.key, srvKey)

	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(clientCA.certPEM)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{srvCert.cert.Raw},
				PrivateKey:  srvCert.key,
				Leaf:        srvCert.cert,
			},
		},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientPool,
		NextProtos: []string{"http/1.1"},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("tls.Listen mock node: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	hits := &sync.Map{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				tc, ok := c.(*tls.Conn)
				if !ok || tc.Handshake() != nil {
					return
				}
				state := tc.ConnectionState()
				if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 {
					return
				}
				hits.Store(state.PeerCertificates[0].Subject.CommonName, true)
				br := bufio.NewReader(tc)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				_, _ = io.WriteString(tc, "HTTP/1.1 200 Connection Established\r\n\r\n")
			}(conn)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse port: %v", err)
	}
	return rootCA, clientCA, tlsCfg, host, port, hits
}

func issueCLIE2EClientCert(t *testing.T, clientCA *cliE2ECert, profileID string) (*cliE2ECert, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen client key: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: profileID},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	leaf := signCLIE2ECert(t, tmpl, clientCA.cert, key.Public(), clientCA.key, key)
	return leaf, string(leaf.certPEM) + string(clientCA.certPEM)
}

func signCLIE2ECert(
	t *testing.T,
	tmpl *x509.Certificate,
	parent *x509.Certificate,
	pub crypto.PublicKey,
	signer crypto.Signer,
	subjectKey crypto.Signer,
) *cliE2ECert {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(subjectKey)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	return &cliE2ECert{
		cert:    cert,
		key:     subjectKey,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}
