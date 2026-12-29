// Package enroll implements the CGW control-plane POST /v1/enroll wire protocol,
// enrollment code extraction, typed API errors, and concise Chinese friendly errors.
package enroll

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Kadxy/cgw-client/internal/hostid"
)

// DefaultControlURL is the optional build-time default HTTPS control-plane endpoint.
// Override at link time via:
//
//	-ldflags "-X github.com/Kadxy/cgw-client/internal/enroll.DefaultControlURL=https://gateway.example.com"
var DefaultControlURL = ""

const (
	// CodePrefix is the wire prefix for one-time CGW enrollment codes.
	CodePrefix = "enroll_"

	// DefaultDummyAccessToken is the fixed placeholder OAuth access token expected by the gateway node.
	DefaultDummyAccessToken = "sk-ant-oat01-LOCAL-PROXY-PLACEHOLDER"

	// DefaultDummyRefreshToken is the fixed placeholder OAuth refresh token expected by the gateway node.
	DefaultDummyRefreshToken = "sk-ant-ort01-LOCAL-PROXY-REFRESH-DISABLED"

	defaultHTTPTimeout    = 20 * time.Second
	maxEnrollResponseSize = 4 << 20
)

var enrollCodePattern = regexp.MustCompile(`enroll_[A-Za-z0-9_-]{4,}`)

// Request is the wire payload submitted to POST /v1/enroll on the CGW control plane.
type Request struct {
	Code          string `json:"code"`
	ClientOS      string `json:"clientOs,omitempty"`
	ClientVersion string `json:"clientVersion,omitempty"`
}

// Response is the wire payload returned by POST /v1/enroll on the CGW control plane.
// It implements slog.LogValuer and fmt.Stringer so private key PEMs and tokens
// are never accidentally emitted to logs.
type Response struct {
	ProfileID         string    `json:"profileId"`
	GatewayHost       string    `json:"gatewayHost"`
	GatewayPort       int       `json:"gatewayPort"`
	ClientCertPEM     string    `json:"clientCertPem"`
	ClientKeyPEM      string    `json:"clientKeyPem"`
	ClientChainPEM    string    `json:"clientChainPem"`
	FleetRootCAPEM    string    `json:"fleetRootCaPem"`
	CertExpiresAt     time.Time `json:"certExpiresAt"`
	DeviceUserID      string    `json:"deviceUserId"`
	DeviceMachineID   string    `json:"deviceMachineId"`
	DisplayEmail      string    `json:"displayEmail"`
	DisplayName       string    `json:"displayName"`
	DisplayOrgName    string    `json:"displayOrgName"`
	AccountUUID       string    `json:"accountUuid,omitempty"`
	OrganizationUUID  string    `json:"organizationUuid,omitempty"`
	PlanType          string    `json:"planType,omitempty"`
	RateLimitTier     string    `json:"rateLimitTier,omitempty"`
	Scopes            []string  `json:"scopes,omitempty"`
	DummyAccessToken  string    `json:"dummyAccessToken"`
	DummyRefreshToken string    `json:"dummyRefreshToken"`
}

// LogValue redacts key material and OAuth placeholders when Response is logged via slog.
func (r Response) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("profileId", r.ProfileID),
		slog.String("gatewayHost", r.GatewayHost),
		slog.Int("gatewayPort", r.GatewayPort),
		slog.String("clientKeyPem", "[REDACTED]"),
	)
}

// String redacts sensitive PEM material when formatted via fmt.
func (r Response) String() string {
	return fmt.Sprintf(
		"enroll.Response{profileId=%q, gateway=%s:%d, key=[REDACTED]}",
		r.ProfileID,
		r.GatewayHost,
		r.GatewayPort,
	)
}

// Options configures an enrollment Client.
type Options struct {
	BaseURL       string
	HTTPClient    *http.Client
	ClientVersion string
	ClientOS      string
}

// Client submits one-time enrollment codes to POST <controlURL>/v1/enroll.
type Client struct {
	baseURL       string
	httpClient    *http.Client
	clientVersion string
	clientOS      string
}

// New constructs an enrollment Client with sensible defaults.
func New(opts Options) *Client {
	baseURL := normalizeControlURL(opts.BaseURL)
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: defaultHTTPTimeout}
	}
	clientOS := hostid.NormalizeOS(opts.ClientOS)
	if clientOS == "" {
		clientOS = hostid.NormalizedOS()
	}
	return &Client{
		baseURL:       baseURL,
		httpClient:    httpClient,
		clientVersion: strings.TrimSpace(opts.ClientVersion),
		clientOS:      clientOS,
	}
}

// BaseURL returns the normalized control-plane base URL.
func (c *Client) BaseURL() string {
	if c == nil {
		return normalizeControlURL("")
	}
	return c.baseURL
}

// ExtractCode extracts an enroll_<code> token from a bare code, quoted string,
// JSON payload, or copied CLI command snippet.
func ExtractCode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty input", ErrInvalidCode)
	}
	match := enrollCodePattern.FindString(trimmed)
	if match == "" {
		return "", fmt.Errorf("%w: missing %s prefix", ErrInvalidCode, CodePrefix)
	}
	return match, nil
}

// Enroll redeems a one-time enrollment code against POST <baseURL>/v1/enroll.
func (c *Client) Enroll(ctx context.Context, rawCode string) (*Response, error) {
	if ctx == nil {
		ctx = context.TODO()
	}
	code, err := ExtractCode(rawCode)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(c.baseURL) == "" {
		return nil, ErrMissingControlURL
	}

	reqBody := Request{
		Code:          code,
		ClientOS:      c.clientOS,
		ClientVersion: c.clientVersion,
	}
	encoded, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("enroll: marshal request: %w", err)
	}

	endpoint := c.baseURL + "/v1/enroll"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, fmt.Errorf("enroll: build request for %q: %w", endpoint, err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	if c.clientVersion != "" {
		httpReq.Header.Set("User-Agent", "cgw-client/"+c.clientVersion)
	} else {
		httpReq.Header.Set("User-Agent", "cgw-client/dev")
	}

	httpResp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("enroll: post %q: %w", endpoint, err)
	}
	defer func() { _ = httpResp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(httpResp.Body, maxEnrollResponseSize))
	if err != nil {
		return nil, fmt.Errorf("enroll: read response: %w", err)
	}

	if httpResp.StatusCode != http.StatusOK {
		return nil, mapEnrollHTTPError(httpResp.StatusCode, parseServerErrorMessage(body))
	}

	var resp Response
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("%w: decode json: %w", ErrInvalidResponse, err)
	}
	if err := validateResponse(&resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

type errorEnvelope struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func parseServerErrorMessage(body []byte) string {
	var env errorEnvelope
	if err := json.Unmarshal(body, &env); err == nil {
		if msg := strings.TrimSpace(env.Error); msg != "" {
			return msg
		}
		if msg := strings.TrimSpace(env.Message); msg != "" {
			return msg
		}
	}
	text := strings.TrimSpace(string(body))
	if len(text) > 256 {
		return text[:256]
	}
	return text
}

func validateResponse(resp *Response) error {
	resp.ProfileID = strings.TrimSpace(resp.ProfileID)
	resp.GatewayHost = strings.TrimSpace(resp.GatewayHost)
	resp.ClientCertPEM = strings.TrimSpace(resp.ClientCertPEM)
	resp.ClientKeyPEM = strings.TrimSpace(resp.ClientKeyPEM)
	resp.ClientChainPEM = strings.TrimSpace(resp.ClientChainPEM)
	resp.FleetRootCAPEM = strings.TrimSpace(resp.FleetRootCAPEM)

	if resp.ProfileID == "" {
		return fmt.Errorf("%w: missing profileId", ErrInvalidResponse)
	}
	if resp.GatewayHost == "" {
		return fmt.Errorf("%w: missing gatewayHost", ErrInvalidResponse)
	}
	if resp.GatewayPort < 1 || resp.GatewayPort > 65535 {
		return fmt.Errorf("%w: invalid gatewayPort %d", ErrInvalidResponse, resp.GatewayPort)
	}
	if !hasValidPEM(resp.FleetRootCAPEM) {
		return fmt.Errorf("%w: invalid fleetRootCaPem", ErrInvalidResponse)
	}
	if !hasValidPEM(resp.ClientKeyPEM) {
		return fmt.Errorf("%w: invalid clientKeyPem", ErrInvalidResponse)
	}
	effectiveChain := resp.ClientChainPEM
	if effectiveChain == "" {
		effectiveChain = resp.ClientCertPEM
	}
	if !hasValidPEM(effectiveChain) {
		return fmt.Errorf("%w: invalid client certificate pem", ErrInvalidResponse)
	}

	if strings.TrimSpace(resp.DummyAccessToken) == "" {
		resp.DummyAccessToken = DefaultDummyAccessToken
	}
	if strings.TrimSpace(resp.DummyRefreshToken) == "" {
		resp.DummyRefreshToken = DefaultDummyRefreshToken
	}
	if resp.Scopes == nil {
		resp.Scopes = []string{}
	}
	return nil
}

func hasValidPEM(raw string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	block, _ := pem.Decode([]byte(raw))
	return block != nil && len(block.Bytes) > 0
}

func normalizeControlURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = strings.TrimSpace(DefaultControlURL)
	}
	if trimmed == "" {
		return ""
	}

	candidate := trimmed
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	if parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return ""
	}
	return strings.TrimRight(candidate, "/")
}
