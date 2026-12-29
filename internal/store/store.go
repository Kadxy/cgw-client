// Package store manages the shared ~/.cgw multi-profile state directory,
// HKDF + AES-256-GCM host-sealed profiles, active session pointer, and materialized cert files.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/fileio"
	"github.com/Kadxy/cgw-client/internal/hostid"
)

const (
	// DefaultDirName is the unified client state directory under the user's home directory.
	DefaultDirName = ".cgw"

	// EnvHomeVar overrides the default ~/.cgw directory location.
	EnvHomeVar = "CGW_HOME"

	profilesSubdir = "profiles"
	certsSubdir    = "certs"
	activeFileName = "active.json"
	sessionFile    = "session.json"
	lockFile       = "session.lock"
	bashEnvFile    = "bash-env.sh"

	caCertFileName     = "ca.crt"
	clientCertFileName = "client.crt"
	clientKeyFileName  = "client.key"

	profileSchemaVersion = 1
)

// Sentinel errors returned by Store operations.
var (
	ErrNotFound         = errors.New("store: profile not found")
	ErrAmbiguousProfile = errors.New("store: multiple profiles match query")
	ErrSealDecrypt      = errors.New("store: cannot decrypt profile sealed to another host or corrupted")
	ErrInvalidProfile   = errors.New("store: invalid profile")
)

var (
	validProfileIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

	defaultOAuthScopes = []string{
		"user:profile",
		"user:inference",
		"user:sessions:claude_code",
		"user:mcp_servers",
		"user:file_upload",
		"user:plugins",
	}
)

// Profile holds an enrolled gateway profile sealed at rest in ~/.cgw/profiles/<id>.json.
// It implements slog.LogValuer and fmt.Stringer so private keys never leak to logs.
type Profile struct {
	Version           int       `json:"version"`
	ProfileID         string    `json:"profileId"`
	LocalAlias        string    `json:"localAlias,omitempty"`
	ControlURL        string    `json:"controlUrl,omitempty"`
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
	DirectHosts       []string  `json:"directHosts,omitempty"`
	UpstreamProxy     string    `json:"upstreamProxy,omitempty"`
	EnrolledAt        time.Time `json:"enrolledAt"`
}

// ProfileFromEnroll builds a Profile from a validated POST /v1/enroll response.
func ProfileFromEnroll(resp *enroll.Response, controlURL, alias string) (*Profile, error) {
	if resp == nil {
		return nil, fmt.Errorf("%w: nil enroll response", ErrInvalidProfile)
	}
	scopes := make([]string, 0, len(resp.Scopes))
	scopes = append(scopes, resp.Scopes...)

	p := &Profile{
		Version:           profileSchemaVersion,
		ProfileID:         strings.TrimSpace(resp.ProfileID),
		LocalAlias:        strings.TrimSpace(alias),
		ControlURL:        strings.TrimSpace(controlURL),
		GatewayHost:       strings.TrimSpace(resp.GatewayHost),
		GatewayPort:       resp.GatewayPort,
		ClientCertPEM:     strings.TrimSpace(resp.ClientCertPEM),
		ClientKeyPEM:      strings.TrimSpace(resp.ClientKeyPEM),
		ClientChainPEM:    strings.TrimSpace(resp.ClientChainPEM),
		FleetRootCAPEM:    strings.TrimSpace(resp.FleetRootCAPEM),
		CertExpiresAt:     resp.CertExpiresAt.UTC(),
		DeviceUserID:      strings.TrimSpace(resp.DeviceUserID),
		DeviceMachineID:   strings.TrimSpace(resp.DeviceMachineID),
		DisplayEmail:      strings.TrimSpace(resp.DisplayEmail),
		DisplayName:       strings.TrimSpace(resp.DisplayName),
		DisplayOrgName:    strings.TrimSpace(resp.DisplayOrgName),
		AccountUUID:       strings.TrimSpace(resp.AccountUUID),
		OrganizationUUID:  strings.TrimSpace(resp.OrganizationUUID),
		PlanType:          strings.TrimSpace(resp.PlanType),
		RateLimitTier:     strings.TrimSpace(resp.RateLimitTier),
		Scopes:            scopes,
		DummyAccessToken:  strings.TrimSpace(resp.DummyAccessToken),
		DummyRefreshToken: strings.TrimSpace(resp.DummyRefreshToken),
		DirectHosts:       []string{},
		EnrolledAt:        time.Now().UTC(),
	}
	if err := validateProfile(p); err != nil {
		return nil, err
	}
	return p, nil
}

// LogValue redacts private keys and OAuth tokens when Profile is passed to slog.
func (p Profile) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("profileId", p.ProfileID),
		slog.String("label", p.DisplayLabel()),
		slog.String("gateway", p.GatewayAddr()),
		slog.String("clientKeyPem", "[REDACTED]"),
	)
}

// String redacts private key material when Profile is formatted.
func (p Profile) String() string {
	return fmt.Sprintf(
		"store.Profile{id=%q, label=%q, gateway=%q, key=[REDACTED]}",
		p.ProfileID,
		p.DisplayLabel(),
		p.GatewayAddr(),
	)
}

// IsMaskedEmail reports whether email is a synthetic masked workspace address
// generated by the control plane when real emails are not exposed.
func IsMaskedEmail(email string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(email)), "@workspace.local")
}

// ShortID returns a compact customer-facing profile identifier without the "profile_" prefix.
func (p *Profile) ShortID() string {
	if p == nil {
		return ""
	}
	id := strings.TrimSpace(p.ProfileID)
	return strings.TrimPrefix(id, "profile_")
}

// DisplayLabel returns a customer-safe label: local alias, non-masked email (when the
// server explicitly exposed it), or compact profile ID.
func (p *Profile) DisplayLabel() string {
	if p == nil {
		return ""
	}
	if alias := strings.TrimSpace(p.LocalAlias); alias != "" {
		return alias
	}
	if email := strings.TrimSpace(p.DisplayEmail); email != "" && !IsMaskedEmail(email) {
		return email
	}
	return p.ShortID()
}

// GatewayAddr returns host:port for the direct mTLS Node endpoint.
func (p *Profile) GatewayAddr() string {
	if p == nil {
		return ""
	}
	port := p.GatewayPort
	if port <= 0 {
		port = 443
	}
	return net.JoinHostPort(strings.TrimSpace(p.GatewayHost), strconv.Itoa(port))
}

// DirectProxyURL returns https://<gatewayHost>:<gatewayPort> for ModeDirect activation.
func (p *Profile) DirectProxyURL() string {
	if p == nil || strings.TrimSpace(p.GatewayHost) == "" {
		return ""
	}
	return "https://" + p.GatewayAddr()
}

// EffectiveClientChainPEM returns ClientChainPEM when present, falling back to ClientCertPEM.
func (p *Profile) EffectiveClientChainPEM() string {
	if p == nil {
		return ""
	}
	if chain := strings.TrimSpace(p.ClientChainPEM); chain != "" {
		return chain
	}
	return strings.TrimSpace(p.ClientCertPEM)
}

// EffectiveScopes returns the profile's OAuth scopes or the default Claude Code base scopes.
func (p *Profile) EffectiveScopes() []string {
	if p != nil && len(p.Scopes) > 0 {
		return slices.Clone(p.Scopes)
	}
	return slices.Clone(defaultOAuthScopes)
}

// EffectiveDummyAccessToken returns the profile's dummy access token or the protocol default.
func (p *Profile) EffectiveDummyAccessToken() string {
	if p != nil {
		if tok := strings.TrimSpace(p.DummyAccessToken); tok != "" {
			return tok
		}
	}
	return enroll.DefaultDummyAccessToken
}

// EffectiveDummyRefreshToken returns the profile's dummy refresh token or the protocol default.
func (p *Profile) EffectiveDummyRefreshToken() string {
	if p != nil {
		if tok := strings.TrimSpace(p.DummyRefreshToken); tok != "" {
			return tok
		}
	}
	return enroll.DefaultDummyRefreshToken
}

// SubscriptionType maps the server plan type into Claude Code's subscriptionType value.
func (p *Profile) SubscriptionType() string {
	if p == nil {
		return ""
	}
	return MapPlanTypeToSubscriptionType(p.PlanType)
}

// IsCertExpired reports whether the profile's client certificate is expired at now.
func (p *Profile) IsCertExpired(now time.Time) bool {
	if p == nil || p.CertExpiresAt.IsZero() {
		return false
	}
	return !p.CertExpiresAt.After(now)
}

// MapPlanTypeToSubscriptionType maps CGW server plan type / organization type
// values into official Claude Code .credentials.json subscriptionType values.
func MapPlanTypeToSubscriptionType(planType string) string {
	lower := strings.ToLower(strings.TrimSpace(planType))
	switch lower {
	case "":
		return ""
	case "claude_max", "max", "claude_max_5x", "max_5x",
		"claude_max_20x", "max_20x", "claude_ultra", "ultra":
		return "max"
	case "claude_pro", "pro":
		return "pro"
	case "claude_team", "team":
		return "team"
	case "claude_enterprise", "enterprise":
		return "enterprise"
	case "claude_free", "free":
		return "free"
	default:
		switch {
		case strings.Contains(lower, "max") || strings.Contains(lower, "ultra"):
			return "max"
		case strings.Contains(lower, "enterprise"):
			return "enterprise"
		case strings.Contains(lower, "team"):
			return "team"
		case strings.Contains(lower, "pro"):
			return "pro"
		case strings.Contains(lower, "free"):
			return "free"
		default:
			return ""
		}
	}
}

// ActiveState records the currently selected profile and mode in ~/.cgw/active.json.
type ActiveState struct {
	ActiveProfileID string    `json:"activeProfileId"`
	Mode            string    `json:"mode"`
	UpdatedAt       time.Time `json:"updatedAt"`
}

// CertPaths holds the filesystem paths materialized under ~/.cgw/certs/.
type CertPaths struct {
	CAPath         string
	ClientCertPath string
	ClientKeyPath  string
}

// Options configures a Store instance.
type Options struct {
	BaseDir string
	KeySeed string
}

// Store manages host-sealed profiles, active state, and materialized certificates in ~/.cgw/.
type Store struct {
	baseDir string
	keySeed string
}

// ResolveBaseDir resolves the ~/.cgw directory from an explicit override, CGW_HOME, or user home.
func ResolveBaseDir(override string) (string, error) {
	dir := strings.TrimSpace(override)
	if dir == "" {
		dir = strings.TrimSpace(os.Getenv(EnvHomeVar))
	}
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(home) == "" {
			return "", errors.New("store: cannot resolve user home directory")
		}
		dir = filepath.Join(home, DefaultDirName)
	}
	absDir, err := filepath.Abs(fileio.ExpandHome(dir))
	if err != nil {
		return "", fmt.Errorf("store: resolve base dir %q: %w", dir, err)
	}
	return absDir, nil
}

// New constructs a Store rooted at BaseDir (default ~/.cgw) and bound to KeySeed (default hostid.Fingerprint).
func New(opts Options) (*Store, error) {
	baseDir, err := ResolveBaseDir(opts.BaseDir)
	if err != nil {
		return nil, err
	}
	keySeed := strings.TrimSpace(opts.KeySeed)
	if keySeed == "" {
		fp, _ := hostid.Fingerprint()
		keySeed = fp
	}
	return &Store{
		baseDir: baseDir,
		keySeed: keySeed,
	}, nil
}

// BaseDir returns the root directory of the store (~/.cgw).
func (s *Store) BaseDir() string { return s.baseDir }

// ProfilesDir returns ~/.cgw/profiles.
func (s *Store) ProfilesDir() string { return filepath.Join(s.baseDir, profilesSubdir) }

// CertsDir returns ~/.cgw/certs.
func (s *Store) CertsDir() string { return filepath.Join(s.baseDir, certsSubdir) }

// ActivePath returns ~/.cgw/active.json.
func (s *Store) ActivePath() string { return filepath.Join(s.baseDir, activeFileName) }

// SessionPath returns ~/.cgw/session.json.
func (s *Store) SessionPath() string { return filepath.Join(s.baseDir, sessionFile) }

// LockPath returns ~/.cgw/session.lock.
func (s *Store) LockPath() string { return filepath.Join(s.baseDir, lockFile) }

// BashEnvPath returns ~/.cgw/bash-env.sh.
func (s *Store) BashEnvPath() string { return filepath.Join(s.baseDir, bashEnvFile) }

// SaveProfile validates, seals, and atomically writes p to ~/.cgw/profiles/<id>.json (0600).
func (s *Store) SaveProfile(p *Profile) error {
	if err := validateProfile(p); err != nil {
		return err
	}
	copyProf := *p
	if copyProf.Version == 0 {
		copyProf.Version = profileSchemaVersion
	}
	if copyProf.EnrolledAt.IsZero() {
		copyProf.EnrolledAt = time.Now().UTC()
	}
	if copyProf.Scopes == nil {
		copyProf.Scopes = []string{}
	}
	if copyProf.DirectHosts == nil {
		copyProf.DirectHosts = []string{}
	}

	plain, err := json.Marshal(&copyProf)
	if err != nil {
		return fmt.Errorf("store: marshal profile %q: %w", copyProf.ProfileID, err)
	}
	fileName := copyProf.ProfileID + ".json"
	sealed, err := sealProfileBytes(plain, s.keySeed, fileName)
	if err != nil {
		return fmt.Errorf("store: seal profile %q: %w", copyProf.ProfileID, err)
	}
	path := filepath.Join(s.ProfilesDir(), fileName)
	if err := fileio.WriteBytesAtomic(path, sealed, 0o600); err != nil {
		return fmt.Errorf("store: write profile %q: %w", copyProf.ProfileID, err)
	}
	return nil
}

// GetProfile reads and unseals a profile by exact ProfileID.
func (s *Store) GetProfile(id string) (*Profile, error) {
	cleanID := strings.TrimSpace(id)
	if !isValidProfileID(cleanID) {
		return nil, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	fileName := cleanID + ".json"
	path := filepath.Join(s.ProfilesDir(), fileName)
	return s.readProfileFile(path, fileName)
}

// ListProfiles returns all stored profiles sorted deterministically by display label and ID.
func (s *Store) ListProfiles() ([]*Profile, error) {
	entries, err := os.ReadDir(s.ProfilesDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []*Profile{}, nil
		}
		return nil, fmt.Errorf("store: read profiles dir: %w", err)
	}

	profiles := make([]*Profile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.ProfilesDir(), entry.Name())
		prof, err := s.readProfileFile(path, entry.Name())
		if err != nil {
			return nil, err
		}
		profiles = append(profiles, prof)
	}

	slices.SortFunc(profiles, func(a, b *Profile) int {
		la := strings.ToLower(a.DisplayLabel())
		lb := strings.ToLower(b.DisplayLabel())
		if la != lb {
			return strings.Compare(la, lb)
		}
		return strings.Compare(a.ProfileID, b.ProfileID)
	})
	return profiles, nil
}

// FindProfile locates a profile by exact ID, short ID, local alias, or non-masked email
// (case-insensitive), or by unique prefix match on those customer-visible identifiers.
func (s *Store) FindProfile(query string) (*Profile, error) {
	needle := strings.TrimSpace(query)
	if needle == "" {
		return nil, fmt.Errorf("%w: empty query", ErrNotFound)
	}

	if isValidProfileID(needle) {
		prof, err := s.GetProfile(needle)
		if err == nil {
			return prof, nil
		}
		if !errors.Is(err, ErrNotFound) {
			return nil, err
		}
	}

	profiles, err := s.ListProfiles()
	if err != nil {
		return nil, err
	}

	lowerNeedle := strings.ToLower(needle)
	exactMatches := make([]*Profile, 0, 1)
	prefixMatches := make([]*Profile, 0, 2)

	for _, p := range profiles {
		idLower := strings.ToLower(p.ProfileID)
		shortLower := strings.ToLower(p.ShortID())
		aliasLower := strings.ToLower(strings.TrimSpace(p.LocalAlias))
		emailLower := ""
		if !IsMaskedEmail(p.DisplayEmail) {
			emailLower = strings.ToLower(strings.TrimSpace(p.DisplayEmail))
		}

		isExact := idLower == lowerNeedle ||
			(shortLower != "" && shortLower == lowerNeedle) ||
			(aliasLower != "" && aliasLower == lowerNeedle) ||
			(emailLower != "" && emailLower == lowerNeedle)
		if isExact {
			exactMatches = append(exactMatches, p)
			continue
		}

		isPrefix := strings.HasPrefix(idLower, lowerNeedle) ||
			(shortLower != "" && strings.HasPrefix(shortLower, lowerNeedle)) ||
			(aliasLower != "" && strings.HasPrefix(aliasLower, lowerNeedle)) ||
			(emailLower != "" && strings.HasPrefix(emailLower, lowerNeedle))
		if isPrefix {
			prefixMatches = append(prefixMatches, p)
		}
	}

	if len(exactMatches) == 1 {
		return exactMatches[0], nil
	}
	if len(exactMatches) > 1 {
		return nil, fmt.Errorf("%w: %q", ErrAmbiguousProfile, query)
	}
	if len(prefixMatches) == 1 {
		return prefixMatches[0], nil
	}
	if len(prefixMatches) > 1 {
		return nil, fmt.Errorf("%w: %q", ErrAmbiguousProfile, query)
	}
	return nil, fmt.Errorf("%w: %q", ErrNotFound, query)
}

// DeleteProfile deletes a profile by exact ID and clears active.json if it referenced that ID.
func (s *Store) DeleteProfile(id string) error {
	cleanID := strings.TrimSpace(id)
	if !isValidProfileID(cleanID) {
		return fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	path := filepath.Join(s.ProfilesDir(), cleanID+".json")
	if err := os.Remove(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrNotFound, id)
		}
		return fmt.Errorf("store: remove profile %q: %w", cleanID, err)
	}

	active, exists, err := s.ActiveState()
	if err == nil && exists && active.ActiveProfileID == cleanID {
		return s.ClearActiveState()
	}
	return nil
}

// ActiveState loads ~/.cgw/active.json.
func (s *Store) ActiveState() (*ActiveState, bool, error) {
	raw, err := os.ReadFile(s.ActivePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("store: read active state: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, false, nil
	}
	var st ActiveState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, true, fmt.Errorf("store: parse active state: %w", err)
	}
	return &st, true, nil
}

// SetActiveState atomically persists ~/.cgw/active.json (0600).
func (s *Store) SetActiveState(state ActiveState) error {
	state.ActiveProfileID = strings.TrimSpace(state.ActiveProfileID)
	state.Mode = strings.TrimSpace(state.Mode)
	if state.UpdatedAt.IsZero() {
		state.UpdatedAt = time.Now().UTC()
	}
	if err := fileio.WriteJSONAtomic(s.ActivePath(), state, 0o600); err != nil {
		return fmt.Errorf("store: write active state: %w", err)
	}
	return nil
}

// ClearActiveState removes ~/.cgw/active.json if present.
func (s *Store) ClearActiveState() error {
	if err := os.Remove(s.ActivePath()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("store: clear active state: %w", err)
	}
	return nil
}

// MaterializeCerts writes ~/.cgw/certs/ca.crt (0644) and, when includeClientKeyPair is true
// (ModeDirect), writes client.crt (0644, full chain) and client.key (0600).
// When includeClientKeyPair is false (ModeProxy), any stale client.crt/client.key files are removed.
func (s *Store) MaterializeCerts(p *Profile, includeClientKeyPair bool) (CertPaths, error) {
	if err := validateProfile(p); err != nil {
		return CertPaths{}, err
	}
	certsDir := s.CertsDir()
	paths := CertPaths{
		CAPath: filepath.Join(certsDir, caCertFileName),
	}

	caData := ensureTrailingNewline(p.FleetRootCAPEM)
	if err := fileio.WriteBytesAtomic(paths.CAPath, caData, 0o644); err != nil {
		return CertPaths{}, fmt.Errorf("store: write ca cert: %w", err)
	}

	certPath := filepath.Join(certsDir, clientCertFileName)
	keyPath := filepath.Join(certsDir, clientKeyFileName)

	if !includeClientKeyPair {
		_ = removeIfExists(certPath)
		_ = removeIfExists(keyPath)
		return paths, nil
	}

	chainData := ensureTrailingNewline(p.EffectiveClientChainPEM())
	keyData := ensureTrailingNewline(p.ClientKeyPEM)
	if err := fileio.WriteBytesAtomic(certPath, chainData, 0o644); err != nil {
		return CertPaths{}, fmt.Errorf("store: write client cert: %w", err)
	}
	if err := fileio.WriteBytesAtomic(keyPath, keyData, 0o600); err != nil {
		_ = removeIfExists(certPath)
		return CertPaths{}, fmt.Errorf("store: write client key: %w", err)
	}

	paths.ClientCertPath = certPath
	paths.ClientKeyPath = keyPath
	return paths, nil
}

// CleanupCerts removes materialized certificate and key files under ~/.cgw/certs/.
func (s *Store) CleanupCerts() error {
	certsDir := s.CertsDir()
	var errs []error
	for _, name := range []string{caCertFileName, clientCertFileName, clientKeyFileName} {
		if err := removeIfExists(filepath.Join(certsDir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	_ = os.Remove(certsDir) // best-effort remove if empty
	if len(errs) > 0 {
		return fmt.Errorf("store: cleanup certs: %w", errors.Join(errs...))
	}
	return nil
}

// PurgeAll removes all profiles, materialized certificates, and runtime state under ~/.cgw/.
func (s *Store) PurgeAll() error {
	var errs []error
	for _, dir := range []string{s.ProfilesDir(), s.CertsDir()} {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, err)
		}
	}
	for _, file := range []string{s.ActivePath(), s.SessionPath(), s.BashEnvPath(), s.LockPath()} {
		if err := removeIfExists(file); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("store: purge state: %w", errors.Join(errs...))
	}
	return nil
}

func (s *Store) readProfileFile(path, fileName string) (*Profile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %q", ErrNotFound, strings.TrimSuffix(fileName, ".json"))
		}
		return nil, fmt.Errorf("store: read profile %q: %w", fileName, err)
	}

	isSealed, parseErr := isSealedEnvelope(raw)
	if parseErr != nil {
		return nil, fmt.Errorf("%w: decode %q: %w", ErrInvalidProfile, fileName, parseErr)
	}

	plain := raw
	if isSealed {
		plain, err = unsealProfileBytes(raw, s.keySeed, fileName)
		if err != nil {
			return nil, fmt.Errorf("store: unseal %q: %w", fileName, err)
		}
	}

	var prof Profile
	if err := json.Unmarshal(plain, &prof); err != nil {
		return nil, fmt.Errorf("%w: decode %q: %w", ErrInvalidProfile, fileName, err)
	}
	normalizeLoadedProfile(&prof)
	if err := validateProfile(&prof); err != nil {
		return nil, err
	}
	return &prof, nil
}

func normalizeLoadedProfile(p *Profile) {
	if p == nil {
		return
	}
	if p.Version == 0 {
		p.Version = profileSchemaVersion
	}
	if p.Scopes == nil {
		p.Scopes = []string{}
	}
	if p.DirectHosts == nil {
		p.DirectHosts = []string{}
	}
	if strings.TrimSpace(p.DummyAccessToken) == "" {
		p.DummyAccessToken = enroll.DefaultDummyAccessToken
	}
	if strings.TrimSpace(p.DummyRefreshToken) == "" {
		p.DummyRefreshToken = enroll.DefaultDummyRefreshToken
	}
}

func validateProfile(p *Profile) error {
	if p == nil {
		return fmt.Errorf("%w: nil profile", ErrInvalidProfile)
	}
	if !isValidProfileID(strings.TrimSpace(p.ProfileID)) {
		return fmt.Errorf("%w: invalid profileId %q", ErrInvalidProfile, p.ProfileID)
	}
	if strings.TrimSpace(p.GatewayHost) == "" {
		return fmt.Errorf("%w: missing gatewayHost", ErrInvalidProfile)
	}
	if p.GatewayPort < 1 || p.GatewayPort > 65535 {
		return fmt.Errorf("%w: invalid gatewayPort %d", ErrInvalidProfile, p.GatewayPort)
	}
	if strings.TrimSpace(p.FleetRootCAPEM) == "" {
		return fmt.Errorf("%w: missing fleetRootCaPem", ErrInvalidProfile)
	}
	if strings.TrimSpace(p.ClientKeyPEM) == "" {
		return fmt.Errorf("%w: missing clientKeyPem", ErrInvalidProfile)
	}
	if strings.TrimSpace(p.EffectiveClientChainPEM()) == "" {
		return fmt.Errorf("%w: missing client cert pem", ErrInvalidProfile)
	}
	return nil
}

func isValidProfileID(id string) bool {
	if id == "" || id == "." || id == ".." {
		return false
	}
	return validProfileIDPattern.MatchString(id)
}

func ensureTrailingNewline(pemText string) []byte {
	trimmed := strings.TrimSpace(pemText)
	return []byte(trimmed + "\n")
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
