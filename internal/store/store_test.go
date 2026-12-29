package store

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
)

func sampleProfile(id, displayName, alias string) *Profile {
	return &Profile{
		Version:           1,
		ProfileID:         id,
		LocalAlias:        alias,
		ControlURL:        "https://gateway.example.com",
		GatewayHost:       "203.0.113.20",
		GatewayPort:       443,
		ClientCertPEM:     "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----",
		ClientKeyPEM:      "-----BEGIN EC PRIVATE KEY-----\nSECRET-KEY\n-----END EC PRIVATE KEY-----",
		ClientChainPEM:    "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
		FleetRootCAPEM:    "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
		CertExpiresAt:     time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second),
		DeviceUserID:      "uid-" + id,
		DeviceMachineID:   "mid-" + id,
		DisplayEmail:      id + "@workspace.local",
		DisplayName:       displayName,
		DisplayOrgName:    "Workspace",
		PlanType:          "claude_max",
		RateLimitTier:     "default_claude_max_5x",
		Scopes:            []string{"user:profile", "user:inference"},
		DummyAccessToken:  enroll.DefaultDummyAccessToken,
		DummyRefreshToken: enroll.DefaultDummyRefreshToken,
		EnrolledAt:        time.Now().UTC().Truncate(time.Second),
	}
}

func TestSealRoundTripTamperCrossHostAndRenameRejection(t *testing.T) {
	baseDir := t.TempDir()
	st, err := New(Options{BaseDir: baseDir, KeySeed: "host-fingerprint-alpha"})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	orig := sampleProfile("prof_alpha", "Alpha Seat", "work")
	if err := st.SaveProfile(orig); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	onDiskPath := filepath.Join(st.ProfilesDir(), "prof_alpha.json")
	rawOnDisk, err := os.ReadFile(onDiskPath)
	if err != nil {
		t.Fatalf("read sealed profile file: %v", err)
	}
	if strings.Contains(string(rawOnDisk), "SECRET-KEY") || strings.Contains(string(rawOnDisk), enroll.DefaultDummyAccessToken) {
		t.Fatalf("profile file must be encrypted at rest, got: %s", string(rawOnDisk))
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(onDiskPath)
		if err != nil {
			t.Fatalf("stat sealed file: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("sealed profile perm = %o, expected 0600", info.Mode().Perm())
		}
	}

	// 1. Round-trip decrypt on same host succeeds.
	got, err := st.GetProfile("prof_alpha")
	if err != nil {
		t.Fatalf("GetProfile: %v", err)
	}
	if got.ProfileID != orig.ProfileID || got.ClientKeyPEM != orig.ClientKeyPEM || got.LocalAlias != "work" {
		t.Fatalf("unsealed profile mismatch: got %+v", got)
	}

	// 2. Decryption on a different host fails with ErrSealDecrypt.
	otherHost, err := New(Options{BaseDir: baseDir, KeySeed: "host-fingerprint-beta"})
	if err != nil {
		t.Fatalf("open second host store: %v", err)
	}
	if _, err := otherHost.GetProfile("prof_alpha"); !errors.Is(err, ErrSealDecrypt) {
		t.Fatalf("expected ErrSealDecrypt on different host, got %v", err)
	}

	// 3. Copying sealed file to another filename fails AAD binding check.
	renamedPath := filepath.Join(st.ProfilesDir(), "prof_swapped.json")
	if err := os.WriteFile(renamedPath, rawOnDisk, 0o600); err != nil {
		t.Fatalf("write swapped file: %v", err)
	}
	if _, err := st.GetProfile("prof_swapped"); !errors.Is(err, ErrSealDecrypt) {
		t.Fatalf("expected ErrSealDecrypt for renamed profile file, got %v", err)
	}
	_ = os.Remove(renamedPath)

	// 4. Tampering with authenticated ciphertext/tag bytes fails GCM authentication deterministically.
	var env sealedEnvelope
	if err := json.Unmarshal(rawOnDisk, &env); err != nil {
		t.Fatalf("parse sealed envelope: %v", err)
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(env.Cipher)
	if err != nil {
		t.Fatalf("decode sealed cipher payload: %v", err)
	}
	payload[len(payload)-1] ^= 0xff
	env.Cipher = base64.RawURLEncoding.EncodeToString(payload)
	tamperedBytes, _ := json.Marshal(env)
	if err := os.WriteFile(onDiskPath, tamperedBytes, 0o600); err != nil {
		t.Fatalf("write tampered file: %v", err)
	}
	if _, err := st.GetProfile("prof_alpha"); !errors.Is(err, ErrSealDecrypt) {
		t.Fatalf("expected ErrSealDecrypt for tampered ciphertext, got %v", err)
	}
}

func TestReadPlaintextMode1EnrollResponseCoexistsWithSealedProfiles(t *testing.T) {
	st, err := New(Options{BaseDir: t.TempDir(), KeySeed: "host-fingerprint-mode1"})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	// Save one sealed profile via Store (Mode 2 / Mode 3).
	sealedProf := sampleProfile("prof_sealed", "Sealed Seat", "sealed")
	if err := st.SaveProfile(sealedProf); err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}

	// Write one unsealed Mode 1 EnrollResponse JSON directly to ~/.cgw/profiles/<id>.json,
	// including a legacy "profileName" field to verify backward-compatible decoding.
	rawMode1Map := map[string]any{
		"profileId":         "prof_mode1",
		"profileName":       "Legacy-Internal-Seat",
		"gatewayHost":       "203.0.113.88",
		"gatewayPort":       443,
		"clientCertPem":     "-----BEGIN CERTIFICATE-----\nM1-LEAF\n-----END CERTIFICATE-----",
		"clientKeyPem":      "-----BEGIN EC PRIVATE KEY-----\nM1-KEY\n-----END EC PRIVATE KEY-----",
		"clientChainPem":    "-----BEGIN CERTIFICATE-----\nM1-CHAIN\n-----END CERTIFICATE-----",
		"fleetRootCaPem":    "-----BEGIN CERTIFICATE-----\nM1-ROOT\n-----END CERTIFICATE-----",
		"certExpiresAt":     time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second),
		"deviceUserId":      "uid-m1",
		"deviceMachineId":   "mid-m1",
		"displayEmail":      "m1@workspace.local",
		"displayName":       "User",
		"displayOrgName":    "Workspace",
		"accountUuid":       "acct-m1",
		"organizationUuid":  "org-m1",
		"planType":          "claude_max",
		"rateLimitTier":     "default_claude_max_5x",
		"scopes":            []string{"user:profile", "user:inference"},
		"dummyAccessToken":  enroll.DefaultDummyAccessToken,
		"dummyRefreshToken": enroll.DefaultDummyRefreshToken,
	}
	rawMode1, err := json.MarshalIndent(rawMode1Map, "", "  ")
	if err != nil {
		t.Fatalf("marshal mode1 response: %v", err)
	}
	if err := os.WriteFile(filepath.Join(st.ProfilesDir(), "prof_mode1.json"), rawMode1, 0o600); err != nil {
		t.Fatalf("write mode1 plaintext profile: %v", err)
	}

	// GetProfile, FindProfile, and ListProfiles must read BOTH plaintext Mode 1 and sealed profiles.
	gotM1, err := st.GetProfile("prof_mode1")
	if err != nil {
		t.Fatalf("GetProfile(prof_mode1): %v", err)
	}
	if gotM1.GatewayHost != "203.0.113.88" || gotM1.SubscriptionType() != "max" ||
		gotM1.DeviceUserID != "uid-m1" || gotM1.AccountUUID != "acct-m1" || gotM1.OrganizationUUID != "org-m1" {
		t.Fatalf("unexpected mode1 profile fields: %+v", gotM1)
	}

	if gotM1.DisplayLabel() != "prof_mode1" {
		t.Fatalf("expected masked profile DisplayLabel to ignore legacy profileName, got %q", gotM1.DisplayLabel())
	}

	marshaledM1, err := json.Marshal(gotM1)
	if err != nil {
		t.Fatalf("marshal loaded mode1 profile: %v", err)
	}
	if strings.Contains(string(marshaledM1), "Legacy-Internal-Seat") || strings.Contains(string(marshaledM1), "profileName") {
		t.Fatalf("legacy profileName must not survive re-marshaling: %s", string(marshaledM1))
	}

	found, err := st.FindProfile("prof_mode")
	if err != nil || found.ProfileID != "prof_mode1" {
		t.Fatalf("FindProfile(prof_mode) = (%v, %v)", found, err)
	}
	if _, err := st.FindProfile("legacy-internal"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected legacy profileName not to match FindProfile, got %v", err)
	}

	listed, err := st.ListProfiles()
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListProfiles = (%d, %v), expected 2", len(listed), err)
	}

	// Partial/corrupted sealed envelope with version field MUST still fail with ErrSealDecrypt.
	badEnvPath := filepath.Join(st.ProfilesDir(), "prof_bad_env.json")
	if err := os.WriteFile(badEnvPath, []byte(`{"v":1,"salt":"bad"}`), 0o600); err != nil {
		t.Fatalf("write bad envelope: %v", err)
	}
	if _, err := st.GetProfile("prof_bad_env"); !errors.Is(err, ErrSealDecrypt) {
		t.Fatalf("expected ErrSealDecrypt for malformed sealed envelope, got %v", err)
	}
	_ = os.Remove(badEnvPath)

	// Invalid plaintext JSON missing required fields fails with ErrInvalidProfile.
	badPlainPath := filepath.Join(st.ProfilesDir(), "prof_bad_plain.json")
	if err := os.WriteFile(badPlainPath, []byte(`{"profileId":"prof_bad_plain"}`), 0o600); err != nil {
		t.Fatalf("write bad plaintext: %v", err)
	}
	if _, err := st.GetProfile("prof_bad_plain"); !errors.Is(err, ErrInvalidProfile) {
		t.Fatalf("expected ErrInvalidProfile for incomplete plaintext profile, got %v", err)
	}
}

func TestMultiProfileCRUDAndFindProfile(t *testing.T) {
	st, err := New(Options{BaseDir: t.TempDir(), KeySeed: "host-seed"})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	profiles := []*Profile{
		sampleProfile("prof_01", "Personal Max", "home"),
		sampleProfile("prof_02", "Work Team", "work-a"),
		sampleProfile("prof_03", "Work Backup", "work-b"),
	}
	for _, p := range profiles {
		if err := st.SaveProfile(p); err != nil {
			t.Fatalf("save %s: %v", p.ProfileID, err)
		}
	}

	listed, err := st.ListProfiles()
	if err != nil || len(listed) != 3 {
		t.Fatalf("ListProfiles = (%d, %v), expected 3", len(listed), err)
	}

	// Exact ID match.
	if p, err := st.FindProfile("prof_02"); err != nil || p.ProfileID != "prof_02" {
		t.Fatalf("FindProfile exact id = (%v, %v)", p, err)
	}
	// Exact case-insensitive alias match.
	if p, err := st.FindProfile("HOME"); err != nil || p.ProfileID != "prof_01" {
		t.Fatalf("FindProfile alias = (%v, %v)", p, err)
	}
	// DisplayName must not be matched when local alias is absent.
	if _, err := st.FindProfile("work backup"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for non-alias DisplayName, got %v", err)
	}
	// Short ID match strips "profile_" prefix.
	prefixed := sampleProfile("profile_aabbccddeeff", "Internal-Test-Seat", "")
	if err := st.SaveProfile(prefixed); err != nil {
		t.Fatalf("save prefixed: %v", err)
	}
	if prefixed.DisplayLabel() != "aabbccddeeff" {
		t.Fatalf("DisplayLabel() = %q, expected neutral short ID", prefixed.DisplayLabel())
	}
	if p, err := st.FindProfile("aabbccdd"); err != nil || p.ProfileID != "profile_aabbccddeeff" {
		t.Fatalf("FindProfile short id prefix = (%v, %v)", p, err)
	}
	if err := st.DeleteProfile("profile_aabbccddeeff"); err != nil {
		t.Fatalf("cleanup prefixed: %v", err)
	}
	// Unique prefix match.
	if p, err := st.FindProfile("ho"); err != nil || p.ProfileID != "prof_01" {
		t.Fatalf("FindProfile unique prefix = (%v, %v)", p, err)
	}
	// Ambiguous prefix match.
	if _, err := st.FindProfile("work-"); !errors.Is(err, ErrAmbiguousProfile) {
		t.Fatalf("expected ErrAmbiguousProfile, got %v", err)
	}
	// Path traversal rejected safely.
	if _, err := st.GetProfile("../escape"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for traversal id, got %v", err)
	}

	// Active state + DeleteProfile clears active.json when deleting active profile.
	if err := st.SetActiveState(ActiveState{ActiveProfileID: "prof_02", Mode: "direct"}); err != nil {
		t.Fatalf("SetActiveState: %v", err)
	}
	if err := st.DeleteProfile("prof_02"); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	if _, exists, err := st.ActiveState(); err != nil || exists {
		t.Fatalf("expected active state cleared after deleting active profile, exists=%v err=%v", exists, err)
	}
}

func TestMaterializeAndCleanupCerts(t *testing.T) {
	st, err := New(Options{BaseDir: t.TempDir(), KeySeed: "host-seed"})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	prof := sampleProfile("prof_cert", "Cert Seat", "")

	// Direct mode materializes ca.crt, client.crt (full chain), client.key (0600).
	directPaths, err := st.MaterializeCerts(prof, true)
	if err != nil {
		t.Fatalf("MaterializeCerts(direct): %v", err)
	}
	chainBytes, err := os.ReadFile(directPaths.ClientCertPath)
	if err != nil || !strings.Contains(string(chainBytes), "CA") {
		t.Fatalf("expected full chain in client.crt, got %q err=%v", string(chainBytes), err)
	}
	if runtime.GOOS != "windows" {
		keyInfo, err := os.Stat(directPaths.ClientKeyPath)
		if err != nil || keyInfo.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on client.key, err=%v", err)
		}
	}

	// Proxy mode keeps ca.crt and cleans up stale client.crt & client.key.
	proxyPaths, err := st.MaterializeCerts(prof, false)
	if err != nil {
		t.Fatalf("MaterializeCerts(proxy): %v", err)
	}
	if proxyPaths.ClientCertPath != "" || proxyPaths.ClientKeyPath != "" {
		t.Fatalf("proxy mode should not return client keypair paths: %+v", proxyPaths)
	}
	if _, err := os.Stat(directPaths.ClientKeyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected client.key removed in proxy mode, stat err=%v", err)
	}
	if _, err := os.Stat(proxyPaths.CAPath); err != nil {
		t.Fatalf("expected ca.crt present in proxy mode: %v", err)
	}

	if err := st.CleanupCerts(); err != nil {
		t.Fatalf("CleanupCerts: %v", err)
	}
	if _, err := os.Stat(proxyPaths.CAPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ca.crt removed after CleanupCerts, stat err=%v", err)
	}
}

func TestMapPlanTypeToSubscriptionType(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{name: "claude max", input: "claude_max", expected: "max"},
		{name: "claude ultra", input: "claude_ultra", expected: "max"},
		{name: "claude max 20x", input: "claude_max_20x", expected: "max"},
		{name: "claude pro", input: "claude_pro", expected: "pro"},
		{name: "claude team", input: "claude_team", expected: "team"},
		{name: "claude enterprise", input: "claude_enterprise", expected: "enterprise"},
		{name: "claude free", input: "claude_free", expected: "free"},
		{name: "already normalized max", input: "max", expected: "max"},
		{name: "empty", input: "", expected: ""},
		{name: "unknown", input: "custom_other", expected: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := MapPlanTypeToSubscriptionType(tc.input); got != tc.expected {
				t.Fatalf("MapPlanTypeToSubscriptionType(%q) = %q, expected %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestSealedLegacyProfileWithProfileNameLoadsCleanly(t *testing.T) {
	st, err := New(Options{BaseDir: t.TempDir(), KeySeed: "host-legacy-sealed"})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if err := os.MkdirAll(st.ProfilesDir(), 0o700); err != nil {
		t.Fatalf("mkdir profiles dir: %v", err)
	}

	legacyPlain, err := json.Marshal(map[string]any{
		"version":           1,
		"profileId":         "profile_legacysealed",
		"profileName":       "Legacy-Internal-Sealed",
		"gatewayHost":       "203.0.113.42",
		"gatewayPort":       443,
		"clientCertPem":     "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----",
		"clientKeyPem":      "-----BEGIN EC PRIVATE KEY-----\nKEY\n-----END EC PRIVATE KEY-----",
		"clientChainPem":    "-----BEGIN CERTIFICATE-----\nCHAIN\n-----END CERTIFICATE-----",
		"fleetRootCaPem":    "-----BEGIN CERTIFICATE-----\nROOT\n-----END CERTIFICATE-----",
		"displayEmail":      "legacysealed@workspace.local",
		"displayName":       "User",
		"dummyAccessToken":  enroll.DefaultDummyAccessToken,
		"dummyRefreshToken": enroll.DefaultDummyRefreshToken,
	})
	if err != nil {
		t.Fatalf("marshal legacy plain: %v", err)
	}
	sealedBytes, err := sealProfileBytes(legacyPlain, "host-legacy-sealed", "profile_legacysealed.json")
	if err != nil {
		t.Fatalf("seal legacy bytes: %v", err)
	}
	if err := os.WriteFile(filepath.Join(st.ProfilesDir(), "profile_legacysealed.json"), sealedBytes, 0o600); err != nil {
		t.Fatalf("write sealed legacy profile: %v", err)
	}

	got, err := st.GetProfile("profile_legacysealed")
	if err != nil {
		t.Fatalf("GetProfile(profile_legacysealed): %v", err)
	}
	if got.DisplayLabel() != "legacysealed" {
		t.Fatalf("DisplayLabel() = %q, want legacysealed", got.DisplayLabel())
	}
	if _, err := st.FindProfile("Legacy-Internal-Sealed"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for legacy sealed profileName, got %v", err)
	}
}
