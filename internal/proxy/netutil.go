package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

const halfCloseReadTimeout = 30 * time.Second

var (
	cgnatPrefix         = netip.MustParsePrefix("100.64.0.0/10")
	ipv4ThisNetPrefix   = netip.MustParsePrefix("0.0.0.0/8")
	ipv4BenchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	ipv4IETFProtoPrefix = netip.MustParsePrefix("192.0.0.0/24")
	ipv4ReservedPrefix  = netip.MustParsePrefix("240.0.0.0/4")
	nat64WellKnown      = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalPrefix    = netip.MustParsePrefix("64:ff9b:1::/48")
	ipv6SiteLocal       = netip.MustParsePrefix("fec0::/10")
	ipv6To4Prefix       = netip.MustParsePrefix("2002::/16")
	ipv6TeredoPrefix    = netip.MustParsePrefix("2001::/32")

	hopByHopHeaders = map[string]bool{
		"Connection":          true,
		"Proxy-Connection":    true,
		"Keep-Alive":          true,
		"Proxy-Authenticate":  true,
		"Proxy-Authorization": true,
		"Te":                  true,
		"Trailer":             true,
		"Transfer-Encoding":   true,
		"Upgrade":             true,
	}
)

// SplitHostPortDefault parses host[:port] (including bracketed IPv6 literals) and
// applies defaultPort when the port is omitted.
func SplitHostPortDefault(raw, defaultPort string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", errors.New("proxy: empty host")
	}

	var host, port string
	switch {
	case strings.HasPrefix(trimmed, "["):
		end := strings.IndexByte(trimmed, ']')
		if end == -1 {
			return "", "", fmt.Errorf("proxy: malformed ipv6 address %q", raw)
		}
		host = trimmed[1:end]
		if addr, ok := parseAddrUnmapped(host); !ok || !addr.Is6() {
			return "", "", fmt.Errorf("proxy: invalid bracketed ipv6 address %q", raw)
		}
		rest := trimmed[end+1:]
		if rest == "" {
			port = defaultPort
		} else {
			if !strings.HasPrefix(rest, ":") || len(rest) == 1 {
				return "", "", fmt.Errorf("proxy: malformed port in %q", raw)
			}
			port = rest[1:]
		}
	case strings.Count(trimmed, ":") == 1:
		h, p, err := net.SplitHostPort(trimmed)
		if err != nil {
			return "", "", fmt.Errorf("proxy: split host port %q: %w", raw, err)
		}
		host = h
		port = p
		if port == "" {
			port = defaultPort
		}
	default:
		host = trimmed
		port = defaultPort
	}

	if err := validateHostAndPort(host, port); err != nil {
		return "", "", err
	}
	return host, port, nil
}

func validateHostAndPort(host, port string) error {
	if host == "" || strings.ContainsAny(host, "/?#@\\ \t\r\n") {
		return fmt.Errorf("proxy: invalid host %q", host)
	}
	for i := range len(host) {
		if host[i] <= 0x20 || host[i] >= 0x7f {
			return fmt.Errorf("proxy: invalid character in host %q", host)
		}
	}
	if strings.Contains(host, ":") {
		if addr, ok := parseAddrUnmapped(host); !ok || !addr.Is6() {
			return fmt.Errorf("proxy: invalid ipv6 host %q", host)
		}
	}
	p, err := strconv.Atoi(port)
	if err != nil || p <= 0 || p > 65535 {
		return fmt.Errorf("proxy: invalid port %q", port)
	}
	return nil
}

// NormalizeHost strips brackets, trailing dots, and lowercases a hostname or IP literal.
func NormalizeHost(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimPrefix(h, "[")
	h = strings.TrimSuffix(h, "]")
	h = strings.TrimSuffix(h, ".")
	return strings.ToLower(h)
}

// IsPrivateOrLoopbackHost reports whether host is localhost, *.local, or a private/loopback/reserved IP literal.
// It deliberately performs no DNS lookup to prevent client-side DNS leaks.
func IsPrivateOrLoopbackHost(host string) bool {
	h := NormalizeHost(host)
	if h == "" {
		return false
	}
	isLocalDomain := h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		strings.HasSuffix(h, ".local")
	if isLocalDomain {
		return true
	}

	addr, ok := parseAddrUnmapped(h)
	if !ok {
		return false
	}
	isSpecialAddr := addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified()
	if isSpecialAddr {
		return true
	}
	if addr.Is4() {
		return cgnatPrefix.Contains(addr) ||
			ipv4ThisNetPrefix.Contains(addr) ||
			ipv4BenchmarkPrefix.Contains(addr) ||
			ipv4IETFProtoPrefix.Contains(addr) ||
			ipv4ReservedPrefix.Contains(addr)
	}
	if addr.Is6() {
		return nat64WellKnown.Contains(addr) ||
			nat64LocalPrefix.Contains(addr) ||
			ipv6SiteLocal.Contains(addr) ||
			ipv6To4Prefix.Contains(addr) ||
			ipv6TeredoPrefix.Contains(addr)
	}
	return false
}

// MatchesHostPatterns checks whether host matches any rule in patterns.
// Supported rules: "*", exact host, "*.suffix", ".suffix", IP literal, or CIDR prefix.
func MatchesHostPatterns(host string, patterns []string) bool {
	h := NormalizeHost(host)
	if h == "" || len(patterns) == 0 {
		return false
	}
	addr, isIP := parseAddrUnmapped(h)
	for _, raw := range patterns {
		p := NormalizeHost(raw)
		if p == "" {
			continue
		}
		if p == "*" {
			return true
		}
		if strings.Contains(p, "/") {
			if isIP {
				if pref, err := netip.ParsePrefix(p); err == nil && pref.Contains(addr) {
					return true
				}
			}
			continue
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:]
			if strings.HasSuffix(h, suffix) && len(h) > len(suffix) {
				return true
			}
			continue
		}
		if strings.HasPrefix(p, ".") {
			if strings.HasSuffix(h, p) || h == p[1:] {
				return true
			}
			continue
		}
		if h == p {
			return true
		}
	}
	return false
}

func parseAddrUnmapped(host string) (netip.Addr, bool) {
	h := host
	if idx := strings.IndexByte(h, '%'); idx != -1 {
		h = h[:idx]
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// CopyHeadersFiltered copies HTTP headers from src to dst, dropping RFC 9110 hop-by-hop headers
// (including headers nominated by Connection) and internal X-CGW-* headers.
func CopyHeadersFiltered(dst, src http.Header) {
	extraHop := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if name := http.CanonicalHeaderKey(strings.TrimSpace(tok)); name != "" {
				extraHop[name] = true
			}
		}
	}
	for k, vals := range src {
		ck := http.CanonicalHeaderKey(k)
		if hopByHopHeaders[ck] || extraHop[ck] {
			continue
		}
		if strings.HasPrefix(strings.ToLower(ck), "x-cgw-") {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// WriteConnectResponse writes an HTTP response status line and headers (without body) to w.
func WriteConnectResponse(w io.Writer, resp *http.Response) error {
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	status := resp.Status
	if status == "" {
		status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	var sb strings.Builder
	sb.WriteString(proto)
	sb.WriteByte(' ')
	sb.WriteString(status)
	sb.WriteString("\r\n")
	for k, vals := range resp.Header {
		for _, v := range vals {
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(v)
			sb.WriteString("\r\n")
		}
	}
	sb.WriteString("\r\n")
	_, err := io.WriteString(w, sb.String())
	return err
}

// BufferedConn wraps a net.Conn whose initial bytes may already reside in a *bufio.Reader.
type BufferedConn struct {
	net.Conn
	r *bufio.Reader
}

// WrapBufferedConn returns a net.Conn that drains buffered bytes from r before reading directly from c.
func WrapBufferedConn(c net.Conn, r *bufio.Reader) net.Conn {
	if r == nil || r.Buffered() == 0 {
		return c
	}
	return &BufferedConn{Conn: c, r: r}
}

// Read drains any buffered bytes before delegating to the underlying connection.
func (b *BufferedConn) Read(p []byte) (int, error) {
	if b.r != nil {
		if b.r.Buffered() > 0 {
			return b.r.Read(p)
		}
		b.r = nil
	}
	return b.Conn.Read(p)
}

func closeHalfWriteOrFull(c net.Conn) {
	if bc, ok := c.(*BufferedConn); ok {
		c = bc.Conn
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		_ = c.SetReadDeadline(time.Now().Add(halfCloseReadTimeout))
		return
	}
	_ = c.Close()
}

// PipeBidirectional splices two connections in both directions until both terminate.
func PipeBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if err != nil {
			_ = dst.Close()
			_ = src.Close()
			return
		}
		closeHalfWriteOrFull(dst)
	}

	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
