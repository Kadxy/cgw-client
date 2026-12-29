// Package proxy implements the local loopback HTTP CONNECT data-plane proxy
// that forwards tunnels over strict TLS 1.3 mTLS with X-CGW-Host-FP to the CGW node.
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/hostid"
	"github.com/Kadxy/cgw-client/internal/store"
)

const (
	// DefaultListenAddr is the default loopback address for the local HTTP CONNECT proxy.
	DefaultListenAddr = "127.0.0.1:18897"

	// HostFPHeader is the CONNECT header carrying the host hardware fingerprint.
	HostFPHeader = "X-CGW-Host-FP"

	fallbackListenAddr   = "127.0.0.1:0"
	defaultDialTimeout   = 20 * time.Second
	connectHandshakeWait = 20 * time.Second
	errorBodyReadTimeout = 5 * time.Second
	maxErrorBodyBytes    = 4096
)

// Sentinel errors returned by proxy operations.
var (
	ErrDisconnected   = errors.New("proxy: gateway proxy is disconnected")
	ErrNoProfile      = errors.New("proxy: no profile configured")
	ErrAlreadyStarted = errors.New("proxy: server already started")
)

// Options configures a local HTTP CONNECT proxy Server.
type Options struct {
	ListenAddr      string
	CanFallbackPort bool
	IsDirectPrivate *bool
	HostFingerprint string
	DialTimeout     time.Duration
	Logger          *slog.Logger
	OnError         func(err error)
	OnSuccess       func()
}

// Stats holds point-in-time atomic traffic counters for the proxy Server.
type Stats struct {
	RequestsTotal    int64
	ConnectTunnels   int64
	DirectBypassReqs int64
	ErrorsTotal      int64
}

// Server serves local HTTP CONNECT requests on loopback and tunnels non-bypass traffic
// to the CGW gateway node over strict TLS 1.3 mTLS.
type Server struct {
	listenAddr      string
	canFallbackPort bool
	isDirectPrivate bool
	hostFP          string
	dialer          *net.Dialer
	directTransport *http.Transport
	logger          *slog.Logger
	onError         func(err error)
	onSuccess       func()

	mu          sync.RWMutex
	profile     *store.Profile
	tlsCfg      *tls.Config
	profileGen  uint64
	isConnected bool
	ln          net.Listener
	httpSrv     *http.Server

	tunnelMu      sync.Mutex
	activeTunnels map[net.Conn]struct{}

	requestsTotal    atomic.Int64
	connectTunnels   atomic.Int64
	directBypassReqs atomic.Int64
	errorsTotal      atomic.Int64
}

// New constructs a configured local proxy Server.
func New(opts Options) *Server {
	listenAddr := strings.TrimSpace(opts.ListenAddr)
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	isDirectPrivate := true
	if opts.IsDirectPrivate != nil {
		isDirectPrivate = *opts.IsDirectPrivate
	}
	hostFP := strings.ToLower(strings.TrimSpace(opts.HostFingerprint))
	if hostFP == "" {
		fp, _ := hostid.Fingerprint()
		hostFP = fp
	}
	dialTimeout := opts.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	directTransport := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialer.DialContext,
		DisableCompression:    true,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}

	return &Server{
		listenAddr:      listenAddr,
		canFallbackPort: opts.CanFallbackPort,
		isDirectPrivate: isDirectPrivate,
		hostFP:          hostFP,
		dialer:          dialer,
		directTransport: directTransport,
		logger:          logger,
		onError:         opts.OnError,
		onSuccess:       opts.OnSuccess,
		activeTunnels:   map[net.Conn]struct{}{},
	}
}

// Start binds the local HTTP CONNECT listener and begins serving in the background.
// Calling Start on an already-started server returns the existing bound address.
func (s *Server) Start(ctx context.Context) (string, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	s.mu.Lock()
	if s.ln != nil {
		addr := s.ln.Addr().String()
		s.mu.Unlock()
		return addr, nil
	}
	targetAddr := s.listenAddr
	canFallback := s.canFallbackPort
	s.mu.Unlock()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", targetAddr)
	if err != nil && canFallback && targetAddr != fallbackListenAddr {
		s.logger.Warn(
			"proxy primary listen address unavailable; falling back to ephemeral port",
			"addr", targetAddr,
			"err", err,
		)
		ln, err = lc.Listen(ctx, "tcp", fallbackListenAddr)
	}
	if err != nil {
		return "", fmt.Errorf("proxy: listen on %q: %w", targetAddr, err)
	}

	httpSrv := &http.Server{
		Handler:           http.HandlerFunc(s.serveHTTP),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		TLSNextProto:      map[string]func(*http.Server, *tls.Conn, http.Handler){},
	}

	s.mu.Lock()
	if s.ln != nil {
		existing := s.ln.Addr().String()
		s.mu.Unlock()
		_ = ln.Close()
		return existing, nil
	}
	s.ln = ln
	s.httpSrv = httpSrv
	boundAddr := ln.Addr().String()
	s.mu.Unlock()

	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			s.logger.Error("proxy listener exited unexpectedly", "addr", boundAddr, "err", serveErr)
			s.emitError(fmt.Errorf("proxy: serve %q: %w", boundAddr, serveErr))
		}
	}()
	return boundAddr, nil
}

// ListenAddr returns the bound listener address, or the configured address before Start.
func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.ln != nil {
		return s.ln.Addr().String()
	}
	return s.listenAddr
}

// ApplyProfile validates p, atomically installs its TLS 1.3 mTLS configuration,
// and closes any active tunnels from a previously active profile.
func (s *Server) ApplyProfile(p *store.Profile) error {
	if p == nil {
		return errors.New("proxy: profile is required")
	}
	tlsCfg, err := buildOuterTLSConfig(p)
	if err != nil {
		return err
	}

	cp := *p
	cp.Scopes = append([]string{}, p.Scopes...)
	cp.DirectHosts = append([]string{}, p.DirectHosts...)

	s.mu.Lock()
	prevID := ""
	if s.profile != nil {
		prevID = s.profile.ProfileID
	}
	s.profile = &cp
	s.tlsCfg = tlsCfg
	s.profileGen++
	shouldClose := prevID != ""
	s.mu.Unlock()

	if shouldClose {
		s.CloseActiveTunnels()
	}
	return nil
}

// ClearProfile removes the active profile and closes all active tunnels.
func (s *Server) ClearProfile() {
	s.mu.Lock()
	s.profile = nil
	s.tlsCfg = nil
	s.isConnected = false
	s.profileGen++
	s.mu.Unlock()

	s.CloseActiveTunnels()
}

// SetConnected toggles forwarding state. Disconnecting immediately severs all active tunnels.
func (s *Server) SetConnected(isConnected bool) {
	s.mu.Lock()
	s.isConnected = isConnected
	s.mu.Unlock()

	if !isConnected {
		s.CloseActiveTunnels()
	}
}

// IsConnected reports whether the proxy is currently accepting forwarded tunnels.
func (s *Server) IsConnected() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.isConnected
}

// Stats returns a snapshot of the proxy's atomic traffic counters.
func (s *Server) Stats() Stats {
	return Stats{
		RequestsTotal:    s.requestsTotal.Load(),
		ConnectTunnels:   s.connectTunnels.Load(),
		DirectBypassReqs: s.directBypassReqs.Load(),
		ErrorsTotal:      s.errorsTotal.Load(),
	}
}

// ResetStats resets all atomic traffic counters to zero.
func (s *Server) ResetStats() {
	s.requestsTotal.Store(0)
	s.connectTunnels.Store(0)
	s.directBypassReqs.Store(0)
	s.errorsTotal.Store(0)
}

// CloseActiveTunnels immediately closes every active hijacked tunnel connection.
func (s *Server) CloseActiveTunnels() {
	s.tunnelMu.Lock()
	conns := make([]net.Conn, 0, len(s.activeTunnels))
	for c := range s.activeTunnels {
		conns = append(conns, c)
	}
	s.activeTunnels = map[net.Conn]struct{}{}
	s.tunnelMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

// Shutdown disconnects the proxy, closes active tunnels, and stops the HTTP listener.
func (s *Server) Shutdown(ctx context.Context) error {
	if ctx == nil {
		ctx = context.TODO()
	}
	s.SetConnected(false)
	s.directTransport.CloseIdleConnections()

	s.mu.Lock()
	srv := s.httpSrv
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()

	if srv == nil {
		return nil
	}
	if err := srv.Shutdown(ctx); err != nil {
		return fmt.Errorf("proxy: shutdown server: %w", err)
	}
	return nil
}

func buildOuterTLSConfig(p *store.Profile) (*tls.Config, error) {
	gatewayHost := strings.TrimSpace(p.GatewayHost)
	if gatewayHost == "" {
		return nil, errors.New("proxy: missing gateway host")
	}
	if p.GatewayPort < 1 || p.GatewayPort > 65535 {
		return nil, fmt.Errorf("proxy: invalid gateway port %d", p.GatewayPort)
	}

	fleetRootPool := x509.NewCertPool()
	if !fleetRootPool.AppendCertsFromPEM([]byte(p.FleetRootCAPEM)) {
		return nil, errors.New("proxy: invalid fleet root ca pem")
	}

	chainPEM := p.EffectiveClientChainPEM()
	clientChainPair, err := tls.X509KeyPair([]byte(chainPEM), []byte(p.ClientKeyPEM))
	if err != nil {
		return nil, fmt.Errorf("proxy: load client certificate keypair: %w", err)
	}

	serverName := strings.Trim(gatewayHost, "[]")
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		RootCAs:      fleetRootPool,
		Certificates: []tls.Certificate{clientChainPair},
		ServerName:   serverName,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	s.handleNonConnect(w, r)
}

func (s *Server) handleNonConnect(w http.ResponseWriter, r *http.Request) {
	s.requestsTotal.Add(1)

	if r.URL.Host == "" {
		w.Header().Set("Allow", http.MethodConnect)
		http.Error(w, "method not allowed; use HTTP CONNECT", http.StatusMethodNotAllowed)
		return
	}

	s.mu.RLock()
	prof := s.profile
	isConnected := s.isConnected
	s.mu.RUnlock()

	targetHost := r.URL.Hostname()
	if !s.shouldGoDirect(targetHost, prof) {
		w.Header().Set("Allow", http.MethodConnect)
		http.Error(w, "plain HTTP forwarding is not allowed; use HTTP CONNECT", http.StatusMethodNotAllowed)
		return
	}

	if !isConnected || prof == nil {
		s.errorsTotal.Add(1)
		http.Error(w, ErrDisconnected.Error(), http.StatusServiceUnavailable)
		return
	}

	s.directBypassReqs.Add(1)
	outURL := *r.URL
	if outURL.Scheme == "" {
		outURL.Scheme = "http"
	}

	var body io.Reader = r.Body
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		body = nil
	}
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, outURL.String(), body)
	if err != nil {
		s.errorsTotal.Add(1)
		http.Error(w, "invalid direct HTTP proxy request", http.StatusBadRequest)
		return
	}
	outReq.ContentLength = r.ContentLength
	outReq.TransferEncoding = r.TransferEncoding
	outReq.Host = r.Host
	if outReq.Host == "" {
		outReq.Host = outURL.Host
	}
	CopyHeadersFiltered(outReq.Header, r.Header)

	resp, err := s.directTransport.RoundTrip(outReq)
	if err != nil {
		if errors.Is(err, context.Canceled) || r.Context().Err() != nil {
			return
		}
		s.errorsTotal.Add(1)
		http.Error(w, fmt.Sprintf("direct HTTP upstream error: %v", err), http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	CopyHeadersFiltered(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	s.requestsTotal.Add(1)

	target := strings.TrimSpace(r.Host)
	if target == "" {
		target = strings.TrimSpace(r.URL.Host)
	}
	if target == "" || strings.ContainsAny(target, "\r\n \t") {
		s.errorsTotal.Add(1)
		http.Error(w, "invalid CONNECT target", http.StatusBadRequest)
		return
	}

	host, port, err := SplitHostPortDefault(target, "443")
	if err != nil {
		s.errorsTotal.Add(1)
		http.Error(w, "invalid CONNECT host:port", http.StatusBadRequest)
		return
	}
	targetAddr := net.JoinHostPort(host, port)

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		s.errorsTotal.Add(1)
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	s.mu.RLock()
	prof := s.profile
	tlsCfg := s.tlsCfg
	gen := s.profileGen
	isConnected := s.isConnected
	s.mu.RUnlock()

	if !isConnected || prof == nil || tlsCfg == nil {
		s.errorsTotal.Add(1)
		http.Error(w, ErrDisconnected.Error(), http.StatusServiceUnavailable)
		return
	}

	if s.shouldGoDirect(host, prof) {
		s.handleDirectConnect(
			r.Context(),
			w,
			hijacker,
			targetAddr,
			gen,
		)
		return
	}

	s.handleNodeConnect(
		r.Context(),
		w,
		hijacker,
		prof,
		tlsCfg,
		targetAddr,
		gen,
	)
}

func (s *Server) handleDirectConnect(
	ctx context.Context,
	w http.ResponseWriter,
	hijacker http.Hijacker,
	targetAddr string,
	gen uint64,
) {
	s.directBypassReqs.Add(1)

	upConn, err := s.dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.errorsTotal.Add(1)
		http.Error(w, fmt.Sprintf("direct connect failed: %v", err), http.StatusBadGateway)
		return
	}

	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = clientConn.Close()
		_ = upConn.Close()
		return
	}

	if !s.trackConnsIfActive(gen, clientConn, upConn) {
		_ = clientConn.Close()
		_ = upConn.Close()
		return
	}
	defer s.untrackConn(clientConn)
	defer s.untrackConn(upConn)

	PipeBidirectional(WrapBufferedConn(clientConn, clientRW.Reader), upConn)
}

func (s *Server) handleNodeConnect(
	ctx context.Context,
	w http.ResponseWriter,
	hijacker http.Hijacker,
	prof *store.Profile,
	tlsCfg *tls.Config,
	targetAddr string,
	gen uint64,
) {
	s.connectTunnels.Add(1)

	nodeConn, err := s.dialNodeMTLS(ctx, prof, tlsCfg)
	if err != nil {
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.errorsTotal.Add(1)
		s.emitError(err)
		http.Error(w, fmt.Sprintf("gateway mTLS connect failed: %v", err), http.StatusBadGateway)
		return
	}

	connectReq := buildNodeConnectRequest(targetAddr, s.hostFP)
	deadline := time.Now().Add(connectHandshakeWait)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = nodeConn.SetDeadline(deadline)

	stopCancel := context.AfterFunc(ctx, func() { _ = nodeConn.Close() })
	defer stopCancel()

	if _, err := io.WriteString(nodeConn, connectReq); err != nil {
		_ = nodeConn.Close()
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.errorsTotal.Add(1)
		s.emitError(fmt.Errorf("proxy: write node connect: %w", err))
		http.Error(w, "gateway CONNECT write failed", http.StatusBadGateway)
		return
	}

	nodeReader := bufio.NewReaderSize(nodeConn, 32*1024)
	resp, err := http.ReadResponse(nodeReader, &http.Request{Method: http.MethodConnect})
	stopCancel()
	if err != nil {
		_ = nodeConn.Close()
		if errors.Is(err, context.Canceled) || ctx.Err() != nil {
			return
		}
		s.errorsTotal.Add(1)
		s.emitError(fmt.Errorf("proxy: read node connect response: %w", err))
		http.Error(w, "gateway CONNECT read failed", http.StatusBadGateway)
		return
	}
	_ = nodeConn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusOK {
		errBody := readBoundedErrorBody(nodeConn, resp.Body)
		_ = nodeConn.Close()
		s.errorsTotal.Add(1)
		s.emitError(classifyNodeConnectError(resp.StatusCode, errBody))

		clientConn, _, hijackErr := hijacker.Hijack()
		if hijackErr != nil {
			return
		}
		if writeErr := WriteConnectResponse(clientConn, resp); writeErr == nil && len(errBody) > 0 {
			_, _ = clientConn.Write(errBody)
		}
		_ = clientConn.Close()
		return
	}

	s.emitSuccess()
	clientConn, clientRW, err := hijacker.Hijack()
	if err != nil {
		_ = resp.Body.Close()
		_ = nodeConn.Close()
		return
	}

	if err := WriteConnectResponse(clientConn, resp); err != nil {
		_ = resp.Body.Close()
		_ = clientConn.Close()
		_ = nodeConn.Close()
		return
	}

	if !s.trackConnsIfActive(gen, clientConn, nodeConn) {
		_ = clientConn.Close()
		_ = nodeConn.Close()
		return
	}
	defer s.untrackConn(clientConn)
	defer s.untrackConn(nodeConn)

	PipeBidirectional(
		WrapBufferedConn(clientConn, clientRW.Reader),
		WrapBufferedConn(nodeConn, nodeReader),
	)
}

func buildNodeConnectRequest(targetAddr, hostFP string) string {
	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(targetAddr)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(targetAddr)
	sb.WriteString("\r\n")
	if hostFP != "" {
		sb.WriteString(HostFPHeader)
		sb.WriteString(": ")
		sb.WriteString(hostFP)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")
	return sb.String()
}

func (s *Server) dialNodeMTLS(
	ctx context.Context,
	prof *store.Profile,
	tlsCfg *tls.Config,
) (net.Conn, error) {
	rawConn, err := s.dialTCPToNode(ctx, prof)
	if err != nil {
		return nil, err
	}

	tlsConn := tls.Client(rawConn, tlsCfg.Clone())
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("proxy: tls 1.3 mtls handshake to %s: %w", prof.GatewayAddr(), err)
	}
	return tlsConn, nil
}

func (s *Server) dialTCPToNode(ctx context.Context, prof *store.Profile) (net.Conn, error) {
	gatewayAddr := prof.GatewayAddr()
	upstreamRaw := strings.TrimSpace(prof.UpstreamProxy)
	if upstreamRaw == "" {
		conn, err := s.dialer.DialContext(ctx, "tcp", gatewayAddr)
		if err != nil {
			return nil, fmt.Errorf("proxy: dial gateway %s: %w", gatewayAddr, err)
		}
		return conn, nil
	}

	return s.dialViaUpstreamProxy(ctx, upstreamRaw, gatewayAddr)
}

func (s *Server) dialViaUpstreamProxy(
	ctx context.Context,
	upstreamRaw string,
	targetAddr string,
) (net.Conn, error) {
	upURL, err := url.Parse(upstreamRaw)
	if err != nil {
		return nil, fmt.Errorf("proxy: parse upstream proxy url: %w", err)
	}
	upHost := upURL.Hostname()
	if upHost == "" {
		return nil, errors.New("proxy: missing upstream proxy host")
	}
	upPort := upURL.Port()
	if upPort == "" {
		if strings.EqualFold(upURL.Scheme, "https") {
			upPort = "443"
		} else {
			upPort = "80"
		}
	}
	upAddr := net.JoinHostPort(upHost, upPort)

	conn, err := s.dialer.DialContext(ctx, "tcp", upAddr)
	if err != nil {
		return nil, fmt.Errorf("proxy: dial upstream proxy %s: %w", upAddr, err)
	}

	if strings.EqualFold(upURL.Scheme, "https") {
		tlsConn := tls.Client(conn, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: upHost,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy: upstream proxy tls handshake %s: %w", upAddr, err)
		}
		conn = tlsConn
	}

	var sb strings.Builder
	sb.WriteString("CONNECT ")
	sb.WriteString(targetAddr)
	sb.WriteString(" HTTP/1.1\r\nHost: ")
	sb.WriteString(targetAddr)
	sb.WriteString("\r\n")
	if upURL.User != nil {
		pw, _ := upURL.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(upURL.User.Username() + ":" + pw))
		sb.WriteString("Proxy-Authorization: Basic ")
		sb.WriteString(cred)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	deadline := time.Now().Add(connectHandshakeWait)
	if ctxDeadline, hasDeadline := ctx.Deadline(); hasDeadline && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	if _, err := io.WriteString(conn, sb.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: write upstream connect: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: read upstream connect response: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("proxy: upstream proxy rejected connect with status %d", resp.StatusCode)
	}
	return WrapBufferedConn(conn, br), nil
}

func (s *Server) shouldGoDirect(host string, prof *store.Profile) bool {
	if s.isDirectPrivate && IsPrivateOrLoopbackHost(host) {
		return true
	}
	if prof != nil && MatchesHostPatterns(host, prof.DirectHosts) {
		return true
	}
	return false
}

// trackConnsIfActive atomically verifies connected state and profile generation under lock order
// (s.mu -> s.tunnelMu) so a hijacked tunnel can never escape SetConnected(false) or ApplyProfile().
func (s *Server) trackConnsIfActive(expectedGen uint64, conns ...net.Conn) bool {
	s.mu.RLock()
	if !s.isConnected || s.profileGen != expectedGen {
		s.mu.RUnlock()
		return false
	}
	s.tunnelMu.Lock()
	for _, c := range conns {
		if c != nil {
			s.activeTunnels[c] = struct{}{}
		}
	}
	s.tunnelMu.Unlock()
	s.mu.RUnlock()
	return true
}

func (s *Server) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	s.tunnelMu.Lock()
	delete(s.activeTunnels, c)
	s.tunnelMu.Unlock()
}

func (s *Server) emitError(err error) {
	if err != nil && s.onError != nil {
		s.onError(err)
	}
}

func (s *Server) emitSuccess() {
	if s.onSuccess != nil {
		s.onSuccess()
	}
}

func readBoundedErrorBody(conn net.Conn, body io.ReadCloser) []byte {
	if body == nil {
		return nil
	}
	defer func() { _ = body.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(errorBodyReadTimeout))
	data, _ := io.ReadAll(io.LimitReader(body, maxErrorBodyBytes))
	_ = conn.SetReadDeadline(time.Time{})
	return data
}

type nodeErrorBody struct {
	Code    string `json:"code"`
	Error   string `json:"error"`
	Message string `json:"message"`
}

func classifyNodeConnectError(statusCode int, body []byte) error {
	var parsed nodeErrorBody
	var code, msg string
	if len(body) > 0 && json.Unmarshal(body, &parsed) == nil {
		code = strings.TrimSpace(parsed.Code)
		if code == "" {
			code = strings.TrimSpace(parsed.Error)
		}
		msg = strings.TrimSpace(parsed.Message)
		if msg == "" {
			msg = strings.TrimSpace(parsed.Error)
		}
	}
	if msg == "" {
		msg = strings.TrimSpace(string(body))
	}
	lower := strings.ToLower(code + " " + msg)

	var sentinel error
	switch statusCode {
	case http.StatusForbidden:
		isSpecificPolicy := strings.Contains(lower, "bound_os") || strings.Contains(lower, "device_id")
		if !isSpecificPolicy {
			sentinel = enroll.ErrProfileRevoked
		}
	case http.StatusTooManyRequests:
		switch {
		case strings.Contains(lower, "concurrency"):
			sentinel = nil
		case strings.TrimSpace(lower) == "" ||
			strings.Contains(lower, "ip_lease") ||
			strings.Contains(lower, "ip lease"):
			sentinel = enroll.ErrIPLeaseConflict
		default:
			sentinel = enroll.ErrRateLimited
		}
	case http.StatusServiceUnavailable:
		if strings.Contains(lower, "tls_fingerprint") || strings.Contains(lower, "fingerprint") {
			sentinel = enroll.ErrTLSFingerprintMismatch
		} else {
			sentinel = enroll.ErrGatewayUnavailable
		}
	default:
		if statusCode >= http.StatusInternalServerError {
			sentinel = enroll.ErrGatewayUnavailable
		}
	}

	return &enroll.APIError{
		StatusCode: statusCode,
		Code:       code,
		Message:    msg,
		Sentinel:   sentinel,
	}
}
