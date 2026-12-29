package proxy

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/store"
)

type testCertBundle struct {
	cert    *x509.Certificate
	key     crypto.Signer
	certPEM []byte
	keyPEM  []byte
}

type testFleetPKI struct {
	rootCA   *testCertBundle
	clientCA *testCertBundle
	mitmCA   *testCertBundle
	nodeLeaf *testCertBundle
}

func newTestFleetPKI(t *testing.T) *testFleetPKI {
	t.Helper()
	now := time.Now().UTC()

	rootKey := mustGenECDSAKey(t)
	rootTmpl := &x509.Certificate{
		SerialNumber:          mustSerial(t),
		Subject:               pkix.Name{CommonName: "Test Fleet Root CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootCA := mustSignCert(t, rootTmpl, rootTmpl, rootKey.Public(), rootKey, rootKey)

	clientCAKey := mustGenECDSAKey(t)
	clientCATmpl := &x509.Certificate{
		SerialNumber:          mustSerial(t),
		Subject:               pkix.Name{CommonName: "Test Fleet Client CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	clientCA := mustSignCert(t, clientCATmpl, rootCA.cert, clientCAKey.Public(), rootCA.key, clientCAKey)

	mitmCAKey := mustGenECDSAKey(t)
	mitmCATmpl := &x509.Certificate{
		SerialNumber:                mustSerial(t),
		Subject:                     pkix.Name{CommonName: "Test Fleet MITM CA"},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(24 * time.Hour),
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
	mitmCA := mustSignCert(t, mitmCATmpl, rootCA.cert, mitmCAKey.Public(), rootCA.key, mitmCAKey)

	nodeKey := mustGenECDSAKey(t)
	nodeTmpl := &x509.Certificate{
		SerialNumber:          mustSerial(t),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	nodeLeaf := mustSignCert(t, nodeTmpl, mitmCA.cert, nodeKey.Public(), mitmCA.key, nodeKey)

	return &testFleetPKI{
		rootCA:   rootCA,
		clientCA: clientCA,
		mitmCA:   mitmCA,
		nodeLeaf: nodeLeaf,
	}
}

func (p *testFleetPKI) issueClientProfile(
	t *testing.T,
	profileID string,
	gatewayHost string,
	gatewayPort int,
) *store.Profile {
	t.Helper()
	now := time.Now().UTC()
	key := mustGenECDSAKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          mustSerial(t),
		Subject:               pkix.Name{CommonName: profileID},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	leaf := mustSignCert(t, tmpl, p.clientCA.cert, key.Public(), p.clientCA.key, key)
	chainPEM := string(leaf.certPEM) + string(p.clientCA.certPEM)

	return &store.Profile{
		Version:           1,
		ProfileID:         profileID,
		GatewayHost:       gatewayHost,
		GatewayPort:       gatewayPort,
		ClientCertPEM:     string(leaf.certPEM),
		ClientKeyPEM:      string(leaf.keyPEM),
		ClientChainPEM:    chainPEM,
		FleetRootCAPEM:    string(p.rootCA.certPEM),
		CertExpiresAt:     leaf.cert.NotAfter,
		DummyAccessToken:  enroll.DefaultDummyAccessToken,
		DummyRefreshToken: enroll.DefaultDummyRefreshToken,
		DirectHosts:       []string{},
		Scopes:            []string{},
	}
}

func (p *testFleetPKI) nodeTLSConfig() *tls.Config {
	clientPool := x509.NewCertPool()
	clientPool.AppendCertsFromPEM(p.clientCA.certPEM)

	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{p.nodeLeaf.cert.Raw, p.mitmCA.cert.Raw},
				PrivateKey:  p.nodeLeaf.key,
				Leaf:        p.nodeLeaf.cert,
			},
		},
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  clientPool,
		NextProtos: []string{"http/1.1"},
	}
}

func mustGenECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	return key
}

func mustSerial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatalf("generate serial: %v", err)
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n
}

func mustSignCert(
	t *testing.T,
	tmpl *x509.Certificate,
	parent *x509.Certificate,
	pub crypto.PublicKey,
	signer crypto.Signer,
	subjectKey crypto.Signer,
) *testCertBundle {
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
	return &testCertBundle{
		cert:    cert,
		key:     subjectKey,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

type observedConnect struct {
	tlsVersion   uint16
	alpn         string
	peerCN       string
	method       string
	target       string
	hostFP       string
	extraHeaders []string
}

type mockNode struct {
	ln   net.Listener
	host string
	port int

	mu           sync.Mutex
	responseCode int
	responseBody string
	observed     []observedConnect
	connCount    atomic.Int64
	isHoldTunnel bool
	holdRelease  chan struct{}
}

func startMockNode(t *testing.T, tlsCfg *tls.Config) *mockNode {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatalf("listen mock node: %v", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split mock node addr: %v", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse mock node port: %v", err)
	}

	mn := &mockNode{
		ln:           ln,
		host:         host,
		port:         port,
		responseCode: http.StatusOK,
		observed:     []observedConnect{},
		holdRelease:  make(chan struct{}),
	}

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			mn.connCount.Add(1)
			go mn.handleConn(conn)
		}
	}()

	t.Cleanup(func() {
		close(mn.holdRelease)
		_ = ln.Close()
	})
	return mn
}

func (m *mockNode) setResponse(code int, body string) {
	m.mu.Lock()
	m.responseCode = code
	m.responseBody = body
	m.mu.Unlock()
}

func (m *mockNode) setHoldTunnel(isHold bool) {
	m.mu.Lock()
	m.isHoldTunnel = isHold
	m.mu.Unlock()
}

func (m *mockNode) lastObserved() (observedConnect, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.observed) == 0 {
		return observedConnect{}, false
	}
	return m.observed[len(m.observed)-1], true
}

func (m *mockNode) handleConn(c net.Conn) {
	defer func() { _ = c.Close() }()
	tc, ok := c.(*tls.Conn)
	if !ok {
		return
	}
	if err := tc.Handshake(); err != nil {
		return
	}

	state := tc.ConnectionState()
	peerCN := ""
	if len(state.PeerCertificates) > 0 {
		peerCN = state.PeerCertificates[0].Subject.CommonName
	}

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
		case strings.EqualFold(key, HostFPHeader):
			hostFP = val
		default:
			extraHeaders = append(extraHeaders, key)
		}
	}

	m.mu.Lock()
	m.observed = append(m.observed, observedConnect{
		tlsVersion:   state.Version,
		alpn:         state.NegotiatedProtocol,
		peerCN:       peerCN,
		method:       parts[0],
		target:       parts[1],
		hostFP:       hostFP,
		extraHeaders: extraHeaders,
	})
	code := m.responseCode
	body := m.responseBody
	isHold := m.isHoldTunnel
	m.mu.Unlock()

	if code != http.StatusOK {
		_, _ = fmt.Fprintf(
			tc,
			"HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
			code,
			http.StatusText(code),
			len(body),
			body,
		)
		return
	}

	_, _ = io.WriteString(tc, "HTTP/1.1 200 Connection Established\r\n\r\n")
	if isHold {
		// Echo one ping, then keep connection open until client closes or server cleans up.
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		_, _ = io.WriteString(tc, "HELD:"+peerCN+":"+line)
		buf := make([]byte, 16)
		_, _ = br.Read(buf)
		return
	}

	line, err := br.ReadString('\n')
	if err != nil {
		return
	}
	_, _ = io.WriteString(tc, "ECHO:"+peerCN+":"+line)
}

func dialLocalConnect(t *testing.T, proxyAddr, target string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		t.Fatalf("write CONNECT: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	return conn, br, resp
}

func TestNetUtilHelpers(t *testing.T) {
	t.Run("split host port", func(t *testing.T) {
		host, port, err := SplitHostPortDefault("api.anthropic.com", "443")
		if err != nil || host != "api.anthropic.com" || port != "443" {
			t.Fatalf("got (%q,%q,%v)", host, port, err)
		}
		host, port, err = SplitHostPortDefault("[::1]:8443", "443")
		if err != nil || host != "::1" || port != "8443" {
			t.Fatalf("got (%q,%q,%v)", host, port, err)
		}
		if _, _, err := SplitHostPortDefault("bad/host:443", "443"); err == nil {
			t.Fatal("expected error for invalid host with slash")
		}
		if _, _, err := SplitHostPortDefault("example.com:99999", "443"); err == nil {
			t.Fatal("expected error for out-of-range port")
		}
	})

	t.Run("private or loopback host", func(t *testing.T) {
		for _, host := range []string{
			"localhost",
			"foo.localhost",
			"printer.local",
			"127.0.0.1",
			"10.1.2.3",
			"192.168.1.5",
			"100.64.0.1",
			"::1",
			"fe80::1%en0",
		} {
			if !IsPrivateOrLoopbackHost(host) {
				t.Errorf("expected %q to be private/loopback", host)
			}
		}
		for _, host := range []string{"api.anthropic.com", "1.1.1.1", "8.8.8.8"} {
			if IsPrivateOrLoopbackHost(host) {
				t.Errorf("expected %q to be public", host)
			}
		}
	})

	t.Run("matches host patterns", func(t *testing.T) {
		patterns := []string{"*.corp.example", ".internal.net", "exact.test", "198.51.100.0/24"}
		if !MatchesHostPatterns("git.corp.example", patterns) {
			t.Error("expected wildcard subdomain match")
		}
		if MatchesHostPatterns("corp.example", patterns) {
			t.Error("did not expect apex match for *.corp.example")
		}
		if !MatchesHostPatterns("internal.net", patterns) {
			t.Error("expected dot-prefix apex match")
		}
		if !MatchesHostPatterns("198.51.100.42", patterns) {
			t.Error("expected CIDR match")
		}
	})

	t.Run("copy headers filtered", func(t *testing.T) {
		src := http.Header{
			"Connection":    {"keep-alive, X-Custom-Hop"},
			"X-Custom-Hop":  {"drop"},
			"X-Cgw-Host-Fp": {"spoof"},
			"Content-Type":  {"application/json"},
		}
		dst := http.Header{}
		CopyHeadersFiltered(dst, src)
		if dst.Get("Content-Type") != "application/json" {
			t.Fatalf("missing Content-Type header: %v", dst)
		}
		if dst.Get("X-Custom-Hop") != "" || dst.Get("X-Cgw-Host-Fp") != "" || dst.Get("Connection") != "" {
			t.Fatalf("expected filtered headers to be stripped: %v", dst)
		}
	})
}

func TestServerMTLSConnectAndHostFP(t *testing.T) {
	pki := newTestFleetPKI(t)
	node := startMockNode(t, pki.nodeTLSConfig())
	prof := pki.issueClientProfile(t, "prof-alpha", node.host, node.port)

	const expectedFP = "deadbeef0123456789abcdef"
	srv := New(Options{
		ListenAddr:      "127.0.0.1:0",
		HostFingerprint: expectedFP,
	})
	if err := srv.ApplyProfile(prof); err != nil {
		t.Fatalf("apply profile: %v", err)
	}
	srv.SetConnected(true)

	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	t.Cleanup(func() {
		_ = srv.Shutdown(context.Background())
	})

	conn, br, resp := dialLocalConnect(t, addr, "api.anthropic.com:443")
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 Connection Established, got %d", resp.StatusCode)
	}

	if _, err := io.WriteString(conn, "ping\n"); err != nil {
		t.Fatalf("write tunnel payload: %v", err)
	}
	reply, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read tunnel reply: %v", err)
	}
	if reply != "ECHO:prof-alpha:ping\n" {
		t.Fatalf("unexpected tunnel reply %q", reply)
	}

	obs, ok := node.lastObserved()
	if !ok {
		t.Fatal("mock node did not observe CONNECT")
	}
	if obs.tlsVersion != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3, got 0x%x", obs.tlsVersion)
	}
	if obs.alpn != "http/1.1" {
		t.Fatalf("expected ALPN http/1.1, got %q", obs.alpn)
	}
	if obs.peerCN != "prof-alpha" {
		t.Fatalf("expected client cert CN prof-alpha, got %q", obs.peerCN)
	}
	if obs.method != http.MethodConnect || obs.target != "api.anthropic.com:443" {
		t.Fatalf("unexpected CONNECT line: %s %s", obs.method, obs.target)
	}
	if obs.hostFP != expectedFP {
		t.Fatalf("expected %s=%q, got %q", HostFPHeader, expectedFP, obs.hostFP)
	}
	if len(obs.extraHeaders) != 0 {
		t.Fatalf("unexpected extra CONNECT headers sent to node: %v", obs.extraHeaders)
	}

	stats := srv.Stats()
	if stats.RequestsTotal != 1 || stats.ConnectTunnels != 1 || stats.ErrorsTotal != 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestServerEnforcesTLS13(t *testing.T) {
	pki := newTestFleetPKI(t)
	tls12Cfg := pki.nodeTLSConfig()
	tls12Cfg.MinVersion = tls.VersionTLS12
	tls12Cfg.MaxVersion = tls.VersionTLS12
	node := startMockNode(t, tls12Cfg)
	prof := pki.issueClientProfile(t, "prof-tls12", node.host, node.port)

	var gotErr error
	var errMu sync.Mutex
	srv := New(Options{
		ListenAddr: "127.0.0.1:0",
		OnError: func(err error) {
			errMu.Lock()
			gotErr = err
			errMu.Unlock()
		},
	})
	if err := srv.ApplyProfile(prof); err != nil {
		t.Fatalf("apply profile: %v", err)
	}
	srv.SetConnected(true)

	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	conn, _, resp := dialLocalConnect(t, addr, "api.anthropic.com:443")
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 when node offers only TLS 1.2, got %d", resp.StatusCode)
	}

	errMu.Lock()
	defer errMu.Unlock()
	if gotErr == nil {
		t.Fatal("expected OnError to fire on TLS 1.2 rejection")
	}
}

func TestServerNonConnectReturns405AndPrivateBypasses(t *testing.T) {
	pki := newTestFleetPKI(t)
	node := startMockNode(t, pki.nodeTLSConfig())
	prof := pki.issueClientProfile(t, "prof-bypass", node.host, node.port)

	localBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "local-ok")
	}))
	defer localBackend.Close()

	srv := New(Options{ListenAddr: "127.0.0.1:0"})
	if err := srv.ApplyProfile(prof); err != nil {
		t.Fatalf("apply profile: %v", err)
	}
	srv.SetConnected(true)

	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	t.Cleanup(func() { _ = srv.Shutdown(context.Background()) })

	proxyURL, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// External plain HTTP must return 405 and NEVER touch mock Node.
	extResp, err := client.Get("http://api.anthropic.com/v1/messages")
	if err != nil {
		t.Fatalf("external plain http request: %v", err)
	}
	_ = extResp.Body.Close()
	if extResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for external plain HTTP, got %d", extResp.StatusCode)
	}

	// Origin-form request directly to proxy must also return 405 (CONNECT proxy only).
	directClient := &http.Client{Timeout: 5 * time.Second}
	originResp, err := directClient.Get("http://" + addr + "/healthz")
	if err != nil {
		t.Fatalf("origin-form request: %v", err)
	}
	_ = originResp.Body.Close()
	if originResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for origin-form request, got %d", originResp.StatusCode)
	}

	// Loopback plain HTTP must bypass Node directly.
	localResp, err := client.Get(localBackend.URL + "/ping")
	if err != nil {
		t.Fatalf("loopback bypass request: %v", err)
	}
	body, _ := io.ReadAll(localResp.Body)
	_ = localResp.Body.Close()
	if localResp.StatusCode != http.StatusOK || string(body) != "local-ok" {
		t.Fatalf("unexpected loopback bypass response: %d %q", localResp.StatusCode, string(body))
	}

	if node.connCount.Load() != 0 {
		t.Fatalf("expected mock node to receive 0 connections, got %d", node.connCount.Load())
	}
	if srv.Stats().DirectBypassReqs != 1 {
		t.Fatalf("expected 1 direct bypass request, got %d", srv.Stats().DirectBypassReqs)
	}
}

func TestServerUpstreamProxyChaining(t *testing.T) {
	pki := newTestFleetPKI(t)
	node := startMockNode(t, pki.nodeTLSConfig())

	var gotAuth string
	var gotTarget string
	var mu sync.Mutex

	corpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen corp proxy: %v", err)
	}
	defer func() { _ = corpLn.Close() }()

	corpSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodConnect {
				http.Error(w, "only CONNECT", http.StatusMethodNotAllowed)
				return
			}
			mu.Lock()
			gotAuth = r.Header.Get("Proxy-Authorization")
			gotTarget = r.Host
			mu.Unlock()

			upConn, dialErr := net.DialTimeout("tcp", r.Host, 3*time.Second)
			if dialErr != nil {
				http.Error(w, dialErr.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upConn.Close()
				return
			}
			cc, rw, hjErr := hj.Hijack()
			if hjErr != nil {
				_ = upConn.Close()
				return
			}
			_, _ = io.WriteString(cc, "HTTP/1.1 200 Connection Established\r\n\r\n")
			PipeBidirectional(WrapBufferedConn(cc, rw.Reader), upConn)
		}),
	}
	go func() { _ = corpSrv.Serve(corpLn) }()
	defer func() { _ = corpSrv.Close() }()

	prof := pki.issueClientProfile(t, "prof-corp", node.host, node.port)
	prof.UpstreamProxy = "http://alice:secret@" + corpLn.Addr().String()

	srv := New(Options{ListenAddr: "127.0.0.1:0", HostFingerprint: "corp-fp"})
	if err := srv.ApplyProfile(prof); err != nil {
		t.Fatalf("apply profile: %v", err)
	}
	srv.SetConnected(true)

	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	conn, br, resp := dialLocalConnect(t, addr, "api.anthropic.com:443")
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 via upstream proxy, got %d", resp.StatusCode)
	}
	_, _ = io.WriteString(conn, "via-corp\n")
	reply, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if reply != "ECHO:prof-corp:via-corp\n" {
		t.Fatalf("unexpected reply %q", reply)
	}

	mu.Lock()
	defer mu.Unlock()
	expectedAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:secret"))
	if gotAuth != expectedAuth {
		t.Fatalf("expected Proxy-Authorization %q, got %q", expectedAuth, gotAuth)
	}
	if gotTarget != prof.GatewayAddr() {
		t.Fatalf("expected upstream CONNECT target %q, got %q", prof.GatewayAddr(), gotTarget)
	}
}

func TestServerPortFallback(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy port: %v", err)
	}
	defer func() { _ = occupied.Close() }()

	srv := New(Options{
		ListenAddr:      occupied.Addr().String(),
		CanFallbackPort: true,
	})
	bound, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("expected fallback listen to succeed, got %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	if bound == occupied.Addr().String() {
		t.Fatalf("expected distinct fallback address, got %q", bound)
	}
}

func TestServerErrorClassificationAndCallback(t *testing.T) {
	pki := newTestFleetPKI(t)
	node := startMockNode(t, pki.nodeTLSConfig())
	prof := pki.issueClientProfile(t, "prof-err", node.host, node.port)

	var errMu sync.Mutex
	var lastErr error
	srv := New(Options{
		ListenAddr: "127.0.0.1:0",
		OnError: func(err error) {
			errMu.Lock()
			lastErr = err
			errMu.Unlock()
		},
	})
	if err := srv.ApplyProfile(prof); err != nil {
		t.Fatalf("apply profile: %v", err)
	}
	srv.SetConnected(true)
	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	cases := []struct {
		name         string
		statusCode   int
		body         string
		wantSentinel error
	}{
		{
			name:         "403 profile revoked",
			statusCode:   http.StatusForbidden,
			body:         "",
			wantSentinel: enroll.ErrProfileRevoked,
		},
		{
			name:         "429 empty body ip lease",
			statusCode:   http.StatusTooManyRequests,
			body:         "",
			wantSentinel: enroll.ErrIPLeaseConflict,
		},
		{
			name:         "429 json ip lease",
			statusCode:   http.StatusTooManyRequests,
			body:         `{"code":"ip_lease_active","message":"held by another ip"}`,
			wantSentinel: enroll.ErrIPLeaseConflict,
		},
		{
			name:         "503 tls fingerprint mismatch",
			statusCode:   http.StatusServiceUnavailable,
			body:         `{"code":"tls_fingerprint_mismatch","message":"untrusted tls fingerprint"}`,
			wantSentinel: enroll.ErrTLSFingerprintMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node.setResponse(tc.statusCode, tc.body)
			errMu.Lock()
			lastErr = nil
			errMu.Unlock()

			conn, _, resp := dialLocalConnect(t, addr, "api.anthropic.com:443")
			_ = conn.Close()
			if resp.StatusCode != tc.statusCode {
				t.Fatalf("expected status %d, got %d", tc.statusCode, resp.StatusCode)
			}

			errMu.Lock()
			got := lastErr
			errMu.Unlock()
			if !errors.Is(got, tc.wantSentinel) {
				t.Fatalf("expected sentinel %v, got %v", tc.wantSentinel, got)
			}
			if enroll.FriendlyError(got) == "" {
				t.Fatalf("expected non-empty friendly error for %v", got)
			}
		})
	}
}

func TestServerHotSwapAndTunnelTeardown(t *testing.T) {
	pki := newTestFleetPKI(t)
	node := startMockNode(t, pki.nodeTLSConfig())
	node.setHoldTunnel(true)

	prof1 := pki.issueClientProfile(t, "prof-1", node.host, node.port)
	prof2 := pki.issueClientProfile(t, "prof-2", node.host, node.port)

	srv := New(Options{ListenAddr: "127.0.0.1:0", HostFingerprint: "swap-fp"})
	if err := srv.ApplyProfile(prof1); err != nil {
		t.Fatalf("apply prof1: %v", err)
	}
	srv.SetConnected(true)
	addr, err := srv.Start(context.Background())
	if err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Establish active held tunnel under prof-1.
	c1, br1, resp1 := dialLocalConnect(t, addr, "api.anthropic.com:443")
	defer func() { _ = c1.Close() }()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp1.StatusCode)
	}
	_, _ = io.WriteString(c1, "hello\n")
	line1, err := br1.ReadString('\n')
	if err != nil || line1 != "HELD:prof-1:hello\n" {
		t.Fatalf("unexpected held line: %q, err=%v", line1, err)
	}

	// Hot-swap to prof-2 -> active prof-1 tunnel must be severed promptly.
	if err := srv.ApplyProfile(prof2); err != nil {
		t.Fatalf("apply prof2: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, readErr := br1.Read(buf); readErr == nil {
		t.Fatal("expected prof-1 tunnel to be closed on ApplyProfile")
	}

	// Next CONNECT must use prof-2 cert.
	node.setHoldTunnel(false)
	c2, br2, resp2 := dialLocalConnect(t, addr, "api.anthropic.com:443")
	defer func() { _ = c2.Close() }()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 under prof-2, got %d", resp2.StatusCode)
	}
	_, _ = io.WriteString(c2, "after-swap\n")
	line2, err := br2.ReadString('\n')
	if err != nil || line2 != "ECHO:prof-2:after-swap\n" {
		t.Fatalf("unexpected post-swap reply: %q, err=%v", line2, err)
	}

	// Disconnect must return 503 on subsequent CONNECT.
	srv.SetConnected(false)
	c3, _, resp3 := dialLocalConnect(t, addr, "api.anthropic.com:443")
	_ = c3.Close()
	if resp3.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when disconnected, got %d", resp3.StatusCode)
	}
}
