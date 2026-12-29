package internal_test

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/claudecfg"
	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/fileio"
	"github.com/Kadxy/cgw-client/internal/proxy"
	"github.com/Kadxy/cgw-client/internal/runtime"
)

type e2eCertBundle struct {
	cert    *x509.Certificate
	key     crypto.Signer
	certPEM []byte
	keyPEM  []byte
	sha256  string
}

// e2eFleetPKI mirrors the CGW server fleet PKI hierarchy:
// fleet-root-ca -> fleet-client-ca (ClientAuth) + NameConstraints-restricted fleet-mitm-ca -> IP-SAN outer leaf cert.
type e2eFleetPKI struct {
	rootCA   *e2eCertBundle
	clientCA *e2eCertBundle
	mitmCA   *e2eCertBundle
	outerSrv *e2eCertBundle
}

func newE2EFleetPKI(t *testing.T) *e2eFleetPKI {
	t.Helper()
	now := time.Now().UTC()

	rootKey := genKey(t)
	rootTmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: "E2E Fleet Root CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootCA := signE2ECert(t, rootTmpl, rootTmpl, rootKey.Public(), rootKey, rootKey)

	clientCAKey := genKey(t)
	clientCATmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: "E2E Fleet Client CA", OrganizationalUnit: []string{"fleet-client-ca"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	clientCA := signE2ECert(t, clientCATmpl, rootCA.cert, clientCAKey.Public(), rootCA.key, clientCAKey)

	mitmCAKey := genKey(t)
	mitmCATmpl := &x509.Certificate{
		SerialNumber: randSerial(t),
		Subject: pkix.Name{
			CommonName:         "E2E Fleet MITM CA (node-1)",
			OrganizationalUnit: []string{"fleet-mitm-ca"},
		},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(48 * time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains: []string{
			"api.anthropic.com",
			"platform.claude.com",
			"mcp-proxy.anthropic.com",
		},
	}
	mitmCA := signE2ECert(t, mitmCATmpl, rootCA.cert, mitmCAKey.Public(), rootCA.key, mitmCAKey)

	outerKey := genKey(t)
	outerTmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	outerSrv := signE2ECert(t, outerTmpl, mitmCA.cert, outerKey.Public(), mitmCA.key, outerKey)

	return &e2eFleetPKI{
		rootCA:   rootCA,
		clientCA: clientCA,
		mitmCA:   mitmCA,
		outerSrv: outerSrv,
	}
}

func (p *e2eFleetPKI) issueClientCert(t *testing.T, profileID string) (*e2eCertBundle, string) {
	t.Helper()
	now := time.Now().UTC()
	key := genKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          randSerial(t),
		Subject:               pkix.Name{CommonName: profileID, OrganizationalUnit: []string{"fleet-client"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	leaf := signE2ECert(t, tmpl, p.clientCA.cert, key.Public(), p.clientCA.key, key)
	chainPEM := string(leaf.certPEM) + string(p.clientCA.certPEM)
	return leaf, chainPEM
}

func genKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return key
}

func randSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

func signE2ECert(
	t *testing.T,
	tmpl *x509.Certificate,
	parent *x509.Certificate,
	pub crypto.PublicKey,
	signer crypto.Signer,
	subjectKey crypto.Signer,
) *e2eCertBundle {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(subjectKey)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	sum := sha256.Sum256(cert.Raw)
	return &e2eCertBundle{
		cert:    cert,
		key:     subjectKey,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		sha256:  hex.EncodeToString(sum[:]),
	}
}

type e2eNodeObservation struct {
	tlsVersion   uint16
	alpn         string
	profileID    string
	target       string
	hostFP       string
	extraHeaders []string
}

type e2eMockNode struct {
	ln   net.Listener
	host string
	port int

	mu             sync.Mutex
	allowedByHash  map[string]string // certSHA256 -> profileID
	overrideStatus int
	overrideBody   string
	observations   []e2eNodeObservation
	connCount      atomic.Int64
}

func startE2EMockNode(t *testing.T, pki *e2eFleetPKI) *e2eMockNode {
	t.Helper()
	clientCAPool := x509.NewCertPool()
	clientCAPool.AppendCertsFromPEM(pki.clientCA.certPEM)

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{pki.outerSrv.cert.Raw, pki.mitmCA.cert.Raw},
				PrivateKey:  pki.outerSrv.key,
				Leaf:        pki.outerSrv.cert,
			},
		},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientCAPool,
		NextProtos: []string{"http/1.1"},
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen mock node: %v", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split node addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse node port: %v", err)
	}

	node := &e2eMockNode{
		ln:            ln,
		host:          host,
		port:          port,
		allowedByHash: map[string]string{},
		observations:  []e2eNodeObservation{},
	}

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			node.connCount.Add(1)
			go node.serveConn(conn)
		}
	}()

	t.Cleanup(func() { _ = ln.Close() })
	return node
}

func (n *e2eMockNode) allowProfile(certSHA256, profileID string) {
	n.mu.Lock()
	n.allowedByHash[strings.ToLower(certSHA256)] = profileID
	n.mu.Unlock()
}

func (n *e2eMockNode) revokeProfile(certSHA256 string) {
	n.mu.Lock()
	delete(n.allowedByHash, strings.ToLower(certSHA256))
	n.mu.Unlock()
}

func (n *e2eMockNode) setOverrideResponse(statusCode int, body string) {
	n.mu.Lock()
	n.overrideStatus = statusCode
	n.overrideBody = body
	n.mu.Unlock()
}

func (n *e2eMockNode) lastObservation() (e2eNodeObservation, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.observations) == 0 {
		return e2eNodeObservation{}, false
	}
	return n.observations[len(n.observations)-1], true
}

func (n *e2eMockNode) serveConn(raw net.Conn) {
	defer func() { _ = raw.Close() }()
	tc, ok := raw.(*tls.Conn)
	if !ok {
		return
	}
	if err := tc.Handshake(); err != nil {
		return
	}

	state := tc.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return
	}
	peer := state.PeerCertificates[0]
	sum := sha256.Sum256(peer.Raw)
	certHash := hex.EncodeToString(sum[:])

	br := bufio.NewReader(tc)
	reqLine, err := br.ReadString('\n')
	if err != nil {
		return
	}
	parts := strings.Fields(reqLine)
	if len(parts) < 2 {
		return
	}

	var hostFP string
	extraHeaders := []string{}
	for {
		line, readErr := br.ReadString('\n')
		if readErr != nil {
			return
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		k, v, hasColon := strings.Cut(trimmed, ":")
		if !hasColon {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch {
		case strings.EqualFold(key, "host"):
		case strings.EqualFold(key, proxy.HostFPHeader):
			hostFP = val
		default:
			extraHeaders = append(extraHeaders, key)
		}
	}

	if parts[0] != http.MethodConnect {
		_, _ = io.WriteString(tc, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	n.mu.Lock()
	allowedID, isAllowed := n.allowedByHash[certHash]
	overrideCode := n.overrideStatus
	overrideBody := n.overrideBody
	n.observations = append(n.observations, e2eNodeObservation{
		tlsVersion:   state.Version,
		alpn:         state.NegotiatedProtocol,
		profileID:    peer.Subject.CommonName,
		target:       parts[1],
		hostFP:       hostFP,
		extraHeaders: extraHeaders,
	})
	n.mu.Unlock()

	if !isAllowed || allowedID != peer.Subject.CommonName {
		_, _ = io.WriteString(tc, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if overrideCode != 0 {
		_, _ = fmt.Fprintf(
			tc,
			"HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			overrideCode,
			http.StatusText(overrideCode),
			len(overrideBody),
			overrideBody,
		)
		return
	}

	_, _ = io.WriteString(tc, "HTTP/1.1 200 Connection Established\r\n\r\n")
	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	_, _ = io.WriteString(tc, "NODE-OK:"+peer.Subject.CommonName+":"+line)
}

type e2eSeatSpec struct {
	code      string
	profileID string
	name      string
	email     string
	planType  string
	userID    string
	machineID string
	certHash  string
}

func startE2EEnrollServer(
	t *testing.T,
	pki *e2eFleetPKI,
	node *e2eMockNode,
	seats []*e2eSeatSpec,
) *httptest.Server {
	t.Helper()
	byCode := make(map[string]enroll.Response, len(seats))
	for _, s := range seats {
		leaf, chainPEM := pki.issueClientCert(t, s.profileID)
		s.certHash = leaf.sha256
		node.allowProfile(leaf.sha256, s.profileID)

		byCode[s.code] = enroll.Response{
			ProfileID:         s.profileID,
			GatewayHost:       node.host,
			GatewayPort:       node.port,
			ClientCertPEM:     string(leaf.certPEM),
			ClientKeyPEM:      string(leaf.keyPEM),
			ClientChainPEM:    chainPEM,
			FleetRootCAPEM:    string(pki.rootCA.certPEM),
			CertExpiresAt:     leaf.cert.NotAfter,
			DeviceUserID:      s.userID,
			DeviceMachineID:   s.machineID,
			DisplayEmail:      s.email,
			DisplayName:       s.name,
			DisplayOrgName:    "E2E Org",
			PlanType:          s.planType,
			RateLimitTier:     "default_claude_max_20x",
			DummyAccessToken:  enroll.DefaultDummyAccessToken,
			DummyRefreshToken: enroll.DefaultDummyRefreshToken,
		}
	}

	consumed := map[string]bool{}
	var mu sync.Mutex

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
		if req.ClientOS == "" {
			http.Error(w, `{"error":"missing clientOs"}`, http.StatusBadRequest)
			return
		}

		mu.Lock()
		defer mu.Unlock()
		resp, ok := byCode[req.Code]
		if !ok {
			http.Error(w, `{"error":"invalid enroll code"}`, http.StatusBadRequest)
			return
		}
		if consumed[req.Code] {
			http.Error(w, `{"error":"enroll code already used"}`, http.StatusConflict)
			return
		}
		consumed[req.Code] = true
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type preGatewayFixtures struct {
	homeDir      string
	claudeDir    string
	stateDir     string
	settingsPath string
	credsPath    string
	claudeJSON   string
}

func setupPreGatewayClaudeConfig(t *testing.T) preGatewayFixtures {
	t.Helper()
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	claudeDir := filepath.Join(homeDir, ".claude")
	stateDir := filepath.Join(homeDir, ".cgw")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatalf("mkdir claudeDir: %v", err)
	}

	settingsPath := filepath.Join(claudeDir, "settings.json")
	credsPath := filepath.Join(claudeDir, ".credentials.json")
	claudeJSON := filepath.Join(homeDir, ".claude.json")

	origSettings := `{
  "theme": "dark",
  "env": {
    "SSL_CERT_FILE": "/etc/ssl/corp-bundle.pem",
    "CUSTOM_USER_VAR": "keep-me"
  }
}
`
	origCreds := `{
  "claudeAiOauth": {
    "accessToken": "sk-ant-oat01-ORIGINAL-USER-TOKEN",
    "refreshToken": "sk-ant-ort01-ORIGINAL-REFRESH",
    "expiresAt": 1900000000000,
    "scopes": ["user:profile"]
  },
  "mcpOAuth": {
    "github": {"token": "gho_preserve_me"}
  }
}
`
	origClaudeJSON := `{
  "userID": "orig-user-id",
  "machineID": "orig-machine-id",
  "oauthAccount": {"emailAddress": "original@user.test"},
  "hasCompletedOnboarding": false,
  "projects": {"/work/demo": {"allowedTools": ["Read"]}}
}
`
	if err := os.WriteFile(settingsPath, []byte(origSettings), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	if err := os.WriteFile(credsPath, []byte(origCreds), 0o600); err != nil {
		t.Fatalf("write creds: %v", err)
	}
	if err := os.WriteFile(claudeJSON, []byte(origClaudeJSON), 0o600); err != nil {
		t.Fatalf("write claude.json: %v", err)
	}

	return preGatewayFixtures{
		homeDir:      homeDir,
		claudeDir:    claudeDir,
		stateDir:     stateDir,
		settingsPath: settingsPath,
		credsPath:    credsPath,
		claudeJSON:   claudeJSON,
	}
}

func assertPreGatewayRestored(t *testing.T, f preGatewayFixtures) {
	t.Helper()

	settingsObj, exists, err := fileio.ReadJSONObject(f.settingsPath)
	if err != nil || !exists {
		t.Fatalf("read restored settings: exists=%v err=%v", exists, err)
	}
	envObj, _, err := settingsObj.Object("env")
	if err != nil {
		t.Fatalf("parse restored settings env: %v", err)
	}
	if v, _ := envObj.String("SSL_CERT_FILE"); v != "/etc/ssl/corp-bundle.pem" {
		t.Fatalf("corporate SSL_CERT_FILE lost: got %q", v)
	}
	if v, _ := envObj.String("CUSTOM_USER_VAR"); v != "keep-me" {
		t.Fatalf("CUSTOM_USER_VAR lost: got %q", v)
	}
	if envObj.Has("HTTPS_PROXY") || envObj.Has("NODE_EXTRA_CA_CERTS") || envObj.Has("CLAUDE_CODE_CLIENT_CERT") {
		t.Fatalf("gateway env keys still present after restore: %v", envObj)
	}

	credsObj, exists, err := fileio.ReadJSONObject(f.credsPath)
	if err != nil || !exists {
		t.Fatalf("read restored creds: exists=%v err=%v", exists, err)
	}
	oauthObj, _, err := credsObj.Object("claudeAiOauth")
	if err != nil {
		t.Fatalf("parse restored claudeAiOauth: %v", err)
	}
	if tok, _ := oauthObj.String("accessToken"); tok != "sk-ant-oat01-ORIGINAL-USER-TOKEN" {
		t.Fatalf("original access token not restored: got %q", tok)
	}
	if !credsObj.Has("mcpOAuth") {
		t.Fatal("mcpOAuth was not preserved")
	}

	cjObj, exists, err := fileio.ReadJSONObject(f.claudeJSON)
	if err != nil || !exists {
		t.Fatalf("read restored .claude.json: exists=%v err=%v", exists, err)
	}
	if uid, _ := cjObj.String("userID"); uid != "orig-user-id" {
		t.Fatalf("original userID not restored: got %q", uid)
	}
	if mid, _ := cjObj.String("machineID"); mid != "orig-machine-id" {
		t.Fatalf("original machineID not restored: got %q", mid)
	}
	if !cjObj.Has("oauthAccount") {
		t.Fatal("original oauthAccount was not restored")
	}
	if !cjObj.Has("projects") {
		t.Fatal("original projects field was not preserved")
	}
	if _, err := os.Stat(filepath.Join(f.stateDir, "session.json")); !os.IsNotExist(err) {
		t.Fatalf("expected session.json removed after restore, stat err=%v", err)
	}
}

func TestE2EModeDirectEnrollSwitchMTLSAndRestore(t *testing.T) {
	ctx := context.Background()
	pki := newE2EFleetPKI(t)
	node := startE2EMockNode(t, pki)

	seat1 := &e2eSeatSpec{
		code:      "enroll_direct_seat1",
		profileID: "prof_direct_1",
		name:      "Direct Seat 1",
		email:     "seat1@e2e.test",
		planType:  "claude_max_20x",
		userID:    "seat1-user-id",
		machineID: "seat1-machine-id",
	}
	seat2 := &e2eSeatSpec{
		code:      "enroll_direct_seat2",
		profileID: "prof_direct_2",
		name:      "Direct Seat 2",
		email:     "seat2@e2e.test",
		planType:  "claude_pro",
		userID:    "seat2-user-id",
		machineID: "seat2-machine-id",
	}
	enrollSrv := startE2EEnrollServer(t, pki, node, []*e2eSeatSpec{seat1, seat2})
	fix := setupPreGatewayClaudeConfig(t)

	ctrl, err := runtime.New(runtime.Options{
		Mode:          claudecfg.ModeDirect,
		ControlURL:    enrollSrv.URL,
		ClientVersion: "3.0.0-test",
		ClaudeDir:     fix.claudeDir,
		HomeDir:       fix.homeDir,
		StateDir:      fix.stateDir,
		KeySeed:       "e2e-direct-seed",
	})
	if err != nil {
		t.Fatalf("new direct controller: %v", err)
	}

	// Enroll Seat 1.
	if _, err := ctrl.Enroll(ctx, runtime.EnrollOptions{Code: seat1.code, Alias: "alpha"}); err != nil {
		t.Fatalf("enroll seat1: %v", err)
	}

	// Verify corporate SSL_CERT_FILE preserved and ModeDirect certs materialized.
	settingsObj, _, err := fileio.ReadJSONObject(fix.settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	envObj, _, _ := settingsObj.Object("env")
	if ssl, _ := envObj.String("SSL_CERT_FILE"); ssl != "/etc/ssl/corp-bundle.pem" {
		t.Fatalf("expected corporate SSL_CERT_FILE preserved, got %q", ssl)
	}
	caPath, _ := envObj.String("NODE_EXTRA_CA_CERTS")
	certPath, _ := envObj.String("CLAUDE_CODE_CLIENT_CERT")
	keyPath, _ := envObj.String("CLAUDE_CODE_CLIENT_KEY")
	if caPath == "" || certPath == "" || keyPath == "" {
		t.Fatalf("missing ModeDirect cert env vars: ca=%q cert=%q key=%q", caPath, certPath, keyPath)
	}

	// Verify materialized certs actually establish a strict TLS 1.3 mTLS session with the mock Node.
	caBytes, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read materialized ca.crt: %v", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(caBytes) {
		t.Fatal("failed to load materialized ca.crt")
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load materialized client cert/key: %v", err)
	}
	directConn, err := tls.Dial("tcp", fmt.Sprintf("%s:%d", node.host, node.port), &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      rootPool,
		Certificates: []tls.Certificate{pair},
		ServerName:   node.host,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		t.Fatalf("direct mTLS dial with materialized certs failed: %v", err)
	}
	_, _ = io.WriteString(directConn, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
	br := bufio.NewReader(directConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("direct mTLS CONNECT failed: resp=%v err=%v", resp, err)
	}
	_, _ = io.WriteString(directConn, "direct-hello\n")
	reply, err := br.ReadString('\n')
	_ = directConn.Close()
	if err != nil || reply != "NODE-OK:prof_direct_1:direct-hello\n" {
		t.Fatalf("unexpected direct mTLS reply: %q err=%v", reply, err)
	}

	// Enroll Seat 2, verify .claude.json switches to Seat 2 IDs without losing original session.json.
	if _, err := ctrl.Enroll(ctx, runtime.EnrollOptions{Code: seat2.code, Alias: "beta"}); err != nil {
		t.Fatalf("enroll seat2: %v", err)
	}
	cjObj, _, _ := fileio.ReadJSONObject(fix.claudeJSON)
	if uid, _ := cjObj.String("userID"); uid != seat2.userID {
		t.Fatalf("expected seat2 userID %q, got %q", seat2.userID, uid)
	}
	if mid, _ := cjObj.String("machineID"); mid != seat2.machineID {
		t.Fatalf("expected seat2 machineID %q, got %q", seat2.machineID, mid)
	}

	// Switch back to Seat 1 via alias.
	if _, err := ctrl.UseProfile(ctx, "alpha"); err != nil {
		t.Fatalf("switch back to alpha: %v", err)
	}
	cjObj, _, _ = fileio.ReadJSONObject(fix.claudeJSON)
	if uid, _ := cjObj.String("userID"); uid != seat1.userID {
		t.Fatalf("expected seat1 userID %q after switch, got %q", seat1.userID, uid)
	}

	// Restore and verify original pre-gateway ~/.claude/* & ~/.claude.json are intact.
	restored, err := ctrl.Restore(ctx, false)
	if err != nil || !restored {
		t.Fatalf("restore = (%v, %v)", restored, err)
	}
	assertPreGatewayRestored(t, fix)
}

func TestE2EModeProxyTunnelErrorsHotSwitchAndShutdownRestore(t *testing.T) {
	ctx := context.Background()
	pki := newE2EFleetPKI(t)
	node := startE2EMockNode(t, pki)

	seat1 := &e2eSeatSpec{
		code:      "enroll_proxy_seat1",
		profileID: "prof_proxy_1",
		name:      "Proxy Seat 1",
		email:     "p1@e2e.test",
		planType:  "claude_max_20x",
		userID:    "proxy1-uid",
		machineID: "proxy1-mid",
	}
	seat2 := &e2eSeatSpec{
		code:      "enroll_proxy_seat2",
		profileID: "prof_proxy_2",
		name:      "Proxy Seat 2",
		email:     "p2@e2e.test",
		planType:  "claude_pro",
		userID:    "proxy2-uid",
		machineID: "proxy2-mid",
	}
	enrollSrv := startE2EEnrollServer(t, pki, node, []*e2eSeatSpec{seat1, seat2})
	fix := setupPreGatewayClaudeConfig(t)

	const testHostFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	ctrl, err := runtime.New(runtime.Options{
		Mode:            claudecfg.ModeProxy,
		ControlURL:      enrollSrv.URL,
		ClientVersion:   "3.0.0-test",
		ClaudeDir:       fix.claudeDir,
		HomeDir:         fix.homeDir,
		StateDir:        fix.stateDir,
		KeySeed:         "e2e-proxy-seed",
		ListenAddr:      "127.0.0.1:0",
		HostFingerprint: testHostFP,
	})
	if err != nil {
		t.Fatalf("new proxy controller: %v", err)
	}

	// Enroll Seat 1 -> auto-starts local proxy, patches ~/.claude/*, connects.
	if _, err := ctrl.Enroll(ctx, runtime.EnrollOptions{Code: seat1.code}); err != nil {
		t.Fatalf("enroll proxy seat1: %v", err)
	}
	listenAddr := ctrl.ListenAddr()
	if listenAddr == "" || listenAddr == "127.0.0.1:0" {
		t.Fatalf("expected bound listen addr, got %q", listenAddr)
	}

	// ModeProxy must NOT write CLAUDE_CODE_CLIENT_CERT / CLAUDE_CODE_CLIENT_KEY into settings.json.
	settingsObj, _, _ := fileio.ReadJSONObject(fix.settingsPath)
	envObj, _, _ := settingsObj.Object("env")
	if gotProxy, _ := envObj.String("HTTPS_PROXY"); gotProxy != "http://"+listenAddr {
		t.Fatalf("expected HTTPS_PROXY=http://%s, got %q", listenAddr, gotProxy)
	}
	if envObj.Has("CLAUDE_CODE_CLIENT_CERT") || envObj.Has("CLAUDE_CODE_CLIENT_KEY") {
		t.Fatal("ModeProxy must not set CLAUDE_CODE_CLIENT_CERT/KEY")
	}

	// 1. Real CONNECT tunnel through local proxy -> strict TLS 1.3 mTLS + X-CGW-Host-FP on mock Node.
	sendConnect := func(target, payload string) (int, string) {
		conn, dialErr := net.DialTimeout("tcp", listenAddr, 3*time.Second)
		if dialErr != nil {
			t.Fatalf("dial local proxy: %v", dialErr)
		}
		defer func() { _ = conn.Close() }()
		_, _ = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(conn)
		resp, readErr := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if readErr != nil {
			t.Fatalf("read CONNECT response: %v", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			return resp.StatusCode, ""
		}
		_, _ = io.WriteString(conn, payload+"\n")
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read tunnel echo: %v", err)
		}
		return resp.StatusCode, line
	}

	status, line := sendConnect("api.anthropic.com:443", "seat1-ping")
	if status != http.StatusOK || line != "NODE-OK:prof_proxy_1:seat1-ping\n" {
		t.Fatalf("unexpected tunnel result: status=%d line=%q", status, line)
	}
	obs, ok := node.lastObservation()
	if !ok {
		t.Fatal("mock node recorded no observation")
	}
	if obs.tlsVersion != tls.VersionTLS13 || obs.alpn != "http/1.1" {
		t.Fatalf("expected TLS 1.3 + http/1.1, got ver=0x%x alpn=%q", obs.tlsVersion, obs.alpn)
	}
	if obs.hostFP != testHostFP || len(obs.extraHeaders) != 0 {
		t.Fatalf(
			"expected X-CGW-Host-FP=%q and no extra headers, got fp=%q extra=%v",
			testHostFP,
			obs.hostFP,
			obs.extraHeaders,
		)
	}

	// 2. Non-CONNECT external plain HTTP must return 405 and not reach Node.
	prevNodeConns := node.connCount.Load()
	proxyURL, _ := url.Parse("http://" + listenAddr)
	httpClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 3 * time.Second}
	plainResp, err := httpClient.Get("http://api.anthropic.com/v1/messages")
	if err != nil {
		t.Fatalf("plain http request failed: %v", err)
	}
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for non-CONNECT external HTTP, got %d", plainResp.StatusCode)
	}
	if node.connCount.Load() != prevNodeConns {
		t.Fatal("non-CONNECT external request should never contact mock node")
	}

	// 3. Verify 429 IP lease conflict handling propagates friendly error into Snapshot.
	node.setOverrideResponse(http.StatusTooManyRequests, "")
	if st, _ := sendConnect("api.anthropic.com:443", ""); st != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", st)
	}
	snap, err := ctrl.Snapshot(ctx)
	if err != nil {
		t.Fatalf("snapshot after 429: %v", err)
	}
	if snap.LastError != enroll.FriendlyError(enroll.ErrIPLeaseConflict) || snap.ErrorsTotal == 0 {
		t.Fatalf("expected friendly IP lease error in snapshot, got err=%q count=%d", snap.LastError, snap.ErrorsTotal)
	}

	// 4. Verify 503 TLS fingerprint mismatch error handling.
	node.setOverrideResponse(http.StatusServiceUnavailable, `{"code":"tls_fingerprint_mismatch"}`)
	if st, _ := sendConnect("api.anthropic.com:443", ""); st != http.StatusServiceUnavailable {
		t.Fatalf("expected 503, got %d", st)
	}
	snap, _ = ctrl.Snapshot(ctx)
	if snap.LastError != enroll.FriendlyError(enroll.ErrTLSFingerprintMismatch) {
		t.Fatalf("expected friendly TLS FP error, got %q", snap.LastError)
	}

	// 5. Verify 403 revocation error handling.
	node.setOverrideResponse(0, "")
	node.revokeProfile(seat1.certHash)
	if st, _ := sendConnect("api.anthropic.com:443", ""); st != http.StatusForbidden {
		t.Fatalf("expected 403 for revoked seat1, got %d", st)
	}
	snap, _ = ctrl.Snapshot(ctx)
	if snap.LastError != enroll.FriendlyError(enroll.ErrProfileRevoked) {
		t.Fatalf("expected friendly revoked error, got %q", snap.LastError)
	}

	// 6. Enroll Seat 2 -> hot switch clears LastError, switches client cert to Seat 2,
	//    updates .claude.json userID/machineID while keeping original session.json intact.
	if _, err := ctrl.Enroll(ctx, runtime.EnrollOptions{Code: seat2.code}); err != nil {
		t.Fatalf("enroll seat2: %v", err)
	}
	status, line = sendConnect("api.anthropic.com:443", "seat2-ping")
	if status != http.StatusOK || line != "NODE-OK:prof_proxy_2:seat2-ping\n" {
		t.Fatalf("unexpected seat2 tunnel result: status=%d line=%q", status, line)
	}
	snap, _ = ctrl.Snapshot(ctx)
	if snap.LastError != "" || snap.ActiveProfileID != seat2.profileID {
		t.Fatalf("expected cleared LastError and active seat2, got %+v", snap)
	}
	cjObj, _, _ := fileio.ReadJSONObject(fix.claudeJSON)
	if uid, _ := cjObj.String("userID"); uid != seat2.userID {
		t.Fatalf("expected .claude.json userID %q, got %q", seat2.userID, uid)
	}

	// Re-allow seat1 and hot-switch back via SwitchProfile to verify explicit switch path too.
	node.allowProfile(seat1.certHash, seat1.profileID)
	if _, err := ctrl.SwitchProfile(ctx, seat1.profileID); err != nil {
		t.Fatalf("switch back to seat1: %v", err)
	}
	status, line = sendConnect("api.anthropic.com:443", "back-to-seat1")
	if status != http.StatusOK || line != "NODE-OK:prof_proxy_1:back-to-seat1\n" {
		t.Fatalf("unexpected switch-back tunnel result: status=%d line=%q", status, line)
	}

	// 7. Clean Shutdown must stop local proxy and restore original ~/.claude/* & ~/.claude.json byte-for-byte.
	if err := ctrl.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown controller: %v", err)
	}
	assertPreGatewayRestored(t, fix)
}
