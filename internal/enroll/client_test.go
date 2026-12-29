package enroll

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
	"strings"
	"testing"
	"time"
)

func TestExtractCode(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		expected    string
		expectError bool
	}{
		{
			name:     "bare code",
			input:    "enroll_a1b2c3d4e5f6",
			expected: "enroll_a1b2c3d4e5f6",
		},
		{
			name:     "quoted with whitespace",
			input:    `  "enroll_deadbeef0123"  `,
			expected: "enroll_deadbeef0123",
		},
		{
			name:     "pasted cli snippet",
			input:    "npx cgw-cli enroll enroll_99887766aabb --name work",
			expected: "enroll_99887766aabb",
		},
		{
			name:     "pasted curl json",
			input:    `curl -d '{"code":"enroll_cafe1234"}' https://gateway.example.com/v1/enroll`,
			expected: "enroll_cafe1234",
		},
		{
			name:        "empty input",
			input:       "   ",
			expectError: true,
		},
		{
			name:        "missing prefix",
			input:       "not-an-enroll-code",
			expectError: true,
		},
		{
			name:        "too short",
			input:       "enroll_12",
			expectError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtractCode(tc.input)
			if tc.expectError {
				if !errors.Is(err, ErrInvalidCode) {
					t.Fatalf("ExtractCode(%q) error = %v, expected ErrInvalidCode", tc.input, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ExtractCode(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.expected {
				t.Fatalf("ExtractCode(%q) = %q, expected %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestClientEnroll_SuccessAndRedaction(t *testing.T) {
	certPEM, keyPEM := generateTestPEMPair(t)
	expiresAt := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)

	var gotReq Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&gotReq); err != nil {
			t.Errorf("decode request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp := Response{
			ProfileID:        "profile_01",
			GatewayHost:      "203.0.113.10",
			GatewayPort:      443,
			ClientCertPEM:    certPEM,
			ClientKeyPEM:     keyPEM,
			ClientChainPEM:   certPEM,
			FleetRootCAPEM:   certPEM,
			CertExpiresAt:    expiresAt,
			DeviceUserID:     "uid-001",
			DeviceMachineID:  "mid-001",
			DisplayEmail:     "01@workspace.local",
			DisplayName:      "User",
			DisplayOrgName:   "Workspace",
			PlanType:         "claude_max",
			RateLimitTier:    "default_claude_max_5x",
			Scopes:           []string{"user:profile", "user:inference"},
			DummyAccessToken: DefaultDummyAccessToken,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	client := New(Options{
		BaseURL:       srv.URL + "/",
		HTTPClient:    srv.Client(),
		ClientVersion: "1.2.3",
		ClientOS:      "macos",
	})
	if client.BaseURL() != srv.URL {
		t.Fatalf("BaseURL() = %q, expected %q", client.BaseURL(), srv.URL)
	}

	resp, err := client.Enroll(context.Background(), `npx cgw-cli enroll "enroll_abc12345"`)
	if err != nil {
		t.Fatalf("Enroll failed: %v", err)
	}

	if gotReq.Code != "enroll_abc12345" || gotReq.ClientOS != "darwin" || gotReq.ClientVersion != "1.2.3" {
		t.Fatalf("unexpected wire request: %+v", gotReq)
	}
	if resp.ProfileID != "profile_01" || resp.GatewayHost != "203.0.113.10" || resp.GatewayPort != 443 {
		t.Fatalf("unexpected response fields: %+v", resp)
	}
	if resp.DummyRefreshToken != DefaultDummyRefreshToken {
		t.Fatalf("expected default dummy refresh token, got %q", resp.DummyRefreshToken)
	}
	if strings.Contains(resp.String(), "PRIVATE KEY") {
		t.Fatalf("Response.String() must redact private key, got %q", resp.String())
	}
	if strings.Contains(resp.LogValue().String(), "PRIVATE KEY") {
		t.Fatalf("Response.LogValue() must redact private key, got %q", resp.LogValue().String())
	}
}

func TestClientEnroll_HTTPErrorMapping(t *testing.T) {
	cases := []struct {
		name             string
		status           int
		body             string
		expectedSentinel error
		expectedSubstr   string
	}{
		{
			name:             "400 bad request",
			status:           http.StatusBadRequest,
			body:             `{"error":"code is required"}`,
			expectedSentinel: ErrInvalidCode,
			expectedSubstr:   "激活码无效",
		},
		{
			name:             "401 invalid code",
			status:           http.StatusUnauthorized,
			body:             `{"error":"invalid enroll code"}`,
			expectedSentinel: ErrInvalidCode,
			expectedSubstr:   "激活码无效",
		},
		{
			name:             "403 revoked profile",
			status:           http.StatusForbidden,
			body:             `{"error":"profile is suspended or revoked"}`,
			expectedSentinel: ErrProfileRevoked,
			expectedSubstr:   "停用或撤销",
		},
		{
			name:             "409 already used",
			status:           http.StatusConflict,
			body:             `{"error":"enroll code already used or revoked"}`,
			expectedSentinel: ErrCodeConsumed,
			expectedSubstr:   "已被使用",
		},
		{
			name:             "409 credential not ready",
			status:           http.StatusConflict,
			body:             `{"error":"assigned oauth credential is not active"}`,
			expectedSentinel: ErrCredentialNotReady,
			expectedSubstr:   "上游账号",
		},
		{
			name:             "409 node not ready",
			status:           http.StatusConflict,
			body:             `{"error":"assigned node does not have a public ipv4 yet"}`,
			expectedSentinel: ErrNodeNotReady,
			expectedSubstr:   "节点尚未就绪",
		},
		{
			name:             "410 code expired",
			status:           http.StatusGone,
			body:             `{"error":"enroll code expired"}`,
			expectedSentinel: ErrCodeExpired,
			expectedSubstr:   "激活码已过期",
		},
		{
			name:             "410 profile expired",
			status:           http.StatusGone,
			body:             `{"error":"profile has expired"}`,
			expectedSentinel: ErrProfileExpired,
			expectedSubstr:   "席位已到期",
		},
		{
			name:             "429 rate limited",
			status:           http.StatusTooManyRequests,
			body:             `{"error":"too many enrollment attempts; try again later"}`,
			expectedSentinel: ErrRateLimited,
			expectedSubstr:   "过于频繁",
		},
		{
			name:             "503 unavailable",
			status:           http.StatusServiceUnavailable,
			body:             `{"error":"service unavailable"}`,
			expectedSentinel: ErrGatewayUnavailable,
			expectedSubstr:   "暂时不可用",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			client := New(Options{BaseURL: srv.URL, HTTPClient: srv.Client()})
			_, err := client.Enroll(context.Background(), "enroll_deadbeef")
			if err == nil {
				t.Fatal("expected error, got nil")
			}
			if !errors.Is(err, tc.expectedSentinel) {
				t.Fatalf("error %v does not match sentinel %v", err, tc.expectedSentinel)
			}
			apiErr, ok := errors.AsType[*APIError](err)
			if !ok || apiErr.StatusCode != tc.status {
				t.Fatalf("expected *APIError with status %d, got %T (%v)", tc.status, err, err)
			}
			friendly := FriendlyError(err)
			if !strings.Contains(friendly, tc.expectedSubstr) {
				t.Fatalf("FriendlyError(%v) = %q, expected substring %q", err, friendly, tc.expectedSubstr)
			}
		})
	}
}

func TestFriendlyError_ProxyAndRuntimeCases(t *testing.T) {
	cases := []struct {
		name           string
		err            error
		expectedSubstr string
	}{
		{
			name:           "proxy 429 ip lease api error",
			err:            &APIError{StatusCode: http.StatusTooManyRequests, Code: "ip_lease_active", Message: "profile ip lease active"},
			expectedSubstr: "其他网络",
		},
		{
			name:           "proxy 503 tls fingerprint api error",
			err:            &APIError{StatusCode: http.StatusServiceUnavailable, Code: "tls_fingerprint_mismatch", Message: "tls fp mismatch"},
			expectedSubstr: "TLS 指纹",
		},
		{
			name:           "proxy 403 bound os mismatch",
			err:            &APIError{StatusCode: http.StatusForbidden, Code: "bound_os_mismatch"},
			expectedSubstr: "操作系统",
		},
		{
			name:           "raw ip lease text",
			err:            errors.New("upstream proxy returned 429 ip_lease_exceeded"),
			expectedSubstr: "其他网络",
		},
		{
			name:           "raw tls fingerprint text",
			err:            errors.New("http 503: tls_fingerprint_mismatch"),
			expectedSubstr: "TLS 指纹",
		},
		{
			name:           "raw revoked cert text",
			err:            errors.New("remote error: tls: bad certificate"),
			expectedSubstr: "失效",
		},
		{
			name:           "sealed profile wrong host",
			err:            errors.New("store: cannot decrypt profile sealed to another host or corrupted"),
			expectedSubstr: "其他设备",
		},
		{
			name:           "connection refused",
			err:            errors.New("dial tcp 203.0.113.10:443: connection refused"),
			expectedSubstr: "无法连接网关服务器",
		},
		{
			name:           "permission denied",
			err:            errors.New("open ~/.claude/settings.json: permission denied"),
			expectedSubstr: "无读写权限",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FriendlyError(tc.err)
			if !strings.Contains(got, tc.expectedSubstr) {
				t.Fatalf("FriendlyError(%v) = %q, expected substring %q", tc.err, got, tc.expectedSubstr)
			}
		})
	}
}

func generateTestPEMPair(t *testing.T) (certPEM string, keyPEM string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-profile"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	certBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return string(certBlock), string(keyBlock)
}

func TestClientEnroll_DefaultControlURLBehavior(t *testing.T) {
	origDefault := DefaultControlURL
	t.Cleanup(func() { DefaultControlURL = origDefault })

	// 1. Empty DefaultControlURL with no/malformed BaseURL must fail gracefully without making invalid requests.
	DefaultControlURL = ""
	for _, rawBase := range []string{
		"",
		"   ",
		"///",
		"https://",
		":443",
		"https://:443",
		"ftp://gateway.example.com",
		"https://gateway.example.com?foo=bar",
		"https://gateway.example.com#frag",
		"mailto:user@example.com",
	} {
		client := New(Options{BaseURL: rawBase})
		if client.BaseURL() != "" {
			t.Fatalf("New(BaseURL=%q).BaseURL() = %q, want empty", rawBase, client.BaseURL())
		}
		_, err := client.Enroll(context.Background(), "enroll_valid1234")
		if !errors.Is(err, ErrMissingControlURL) {
			t.Fatalf("Enroll(BaseURL=%q) err = %v, want ErrMissingControlURL", rawBase, err)
		}
		friendly := FriendlyError(err)
		if !strings.Contains(friendly, "--url") || !strings.Contains(friendly, "CGW_CONTROL_URL") {
			t.Fatalf("FriendlyError(ErrMissingControlURL) = %q, expected --url and CGW_CONTROL_URL guidance", friendly)
		}
	}

	// Bare host and subpath prefixes normalize cleanly to HTTPS.
	if got := New(Options{BaseURL: "gateway.example.com/"}).BaseURL(); got != "https://gateway.example.com" {
		t.Fatalf("bare host BaseURL() = %q, want https://gateway.example.com", got)
	}
	if got := New(Options{BaseURL: "https://gateway.example.com/sub/"}).BaseURL(); got != "https://gateway.example.com/sub" {
		t.Fatalf("subpath BaseURL() = %q, want https://gateway.example.com/sub", got)
	}

	// 2. Overridden DefaultControlURL (as injected via -ldflags) is normalized and used automatically.
	certPEM, keyPEM := generateTestPEMPair(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Response{
			ProfileID:        "profile_default_url",
			GatewayHost:      "203.0.113.55",
			GatewayPort:      443,
			ClientCertPEM:    certPEM,
			ClientKeyPEM:     keyPEM,
			ClientChainPEM:   certPEM,
			FleetRootCAPEM:   certPEM,
			CertExpiresAt:    time.Now().UTC().Add(24 * time.Hour),
			DummyAccessToken: DefaultDummyAccessToken,
		})
	}))
	defer srv.Close()

	DefaultControlURL = srv.URL + "/"
	client := New(Options{HTTPClient: srv.Client()})
	if client.BaseURL() != srv.URL {
		t.Fatalf("BaseURL() with overridden DefaultControlURL = %q, want %q", client.BaseURL(), srv.URL)
	}
	resp, err := client.Enroll(context.Background(), "enroll_default99")
	if err != nil {
		t.Fatalf("Enroll with overridden DefaultControlURL failed: %v", err)
	}
	if resp.ProfileID != "profile_default_url" {
		t.Fatalf("ProfileID = %q, want profile_default_url", resp.ProfileID)
	}
}

func TestClientEnroll_IgnoresLegacyProfileNameJSON(t *testing.T) {
	certPEM, keyPEM := generateTestPEMPair(t)
	expiresAt := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Second)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/enroll" {
			http.NotFound(w, r)
			return
		}
		rawPayload := map[string]any{
			"profileId":        "profile_legacy01",
			"profileName":      "Legacy-Secret-Backend-Label",
			"gatewayHost":      "203.0.113.77",
			"gatewayPort":      443,
			"clientCertPem":    certPEM,
			"clientKeyPem":     keyPEM,
			"clientChainPem":   certPEM,
			"fleetRootCaPem":   certPEM,
			"certExpiresAt":    expiresAt.Format(time.RFC3339),
			"deviceUserId":     "uid-legacy",
			"deviceMachineId":  "mid-legacy",
			"displayEmail":     "legacy01@workspace.local",
			"displayName":      "Display Label",
			"displayOrgName":   "Workspace",
			"accountUuid":      "acct-uuid-1",
			"organizationUuid": "org-uuid-1",
			"planType":         "claude_pro",
			"dummyAccessToken": DefaultDummyAccessToken,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rawPayload)
	}))
	defer srv.Close()

	client := New(Options{BaseURL: srv.URL, HTTPClient: srv.Client()})
	resp, err := client.Enroll(context.Background(), "enroll_legacy01")
	if err != nil {
		t.Fatalf("Enroll with legacy profileName field failed: %v", err)
	}
	if resp.ProfileID != "profile_legacy01" ||
		resp.DisplayName != "Display Label" ||
		resp.AccountUUID != "acct-uuid-1" ||
		resp.OrganizationUUID != "org-uuid-1" {
		t.Fatalf("unexpected decoded response fields: %+v", resp)
	}

	marshaled, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	for _, out := range []string{string(marshaled), resp.String(), resp.LogValue().String()} {
		if strings.Contains(out, "Legacy-Secret-Backend-Label") || strings.Contains(out, "profileName") {
			t.Fatalf("legacy profileName leaked into output: %q", out)
		}
	}
}
