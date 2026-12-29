//go:build darwin

package claudecfg

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/Kadxy/cgw-client/internal/enroll"
)

func TestMacKeychainServiceNameAndClassification(t *testing.T) {
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", "")
	t.Setenv("CLAUDE_CONFIG_DIR", "")

	// When CLAUDE_SECURESTORAGE_CONFIG_DIR is set to empty string, Claude Code uses the default service name.
	if got := macKeychainServiceName("/custom/ignored", "-credentials"); got != "Claude Code-credentials" {
		t.Fatalf("expected default service name when CLAUDE_SECURESTORAGE_CONFIG_DIR='', got %q", got)
	}

	customDir := "/tmp/custom-claude-profile"
	t.Setenv("CLAUDE_SECURESTORAGE_CONFIG_DIR", customDir)
	sum := sha256.Sum256([]byte(customDir))
	expected := "Claude Code-credentials-" + hex.EncodeToString(sum[:])[:8]
	if got := macKeychainServiceName("", "-credentials"); got != expected {
		t.Fatalf("macKeychainServiceName = %q, expected %q", got, expected)
	}

	dummy := enroll.DefaultDummyAccessToken

	cases := []struct {
		name     string
		payload  string
		expected keychainClass
	}{
		{
			name:     "empty secret",
			payload:  "",
			expected: keychainClassGateway,
		},
		{
			name:     "gateway placeholder token",
			payload:  `{"claudeAiOauth":{"accessToken":"` + dummy + `"}}`,
			expected: keychainClassGateway,
		},
		{
			name:     "mcpOAuth only shadow entry",
			payload:  `{"mcpOAuth":{"serverA":{"accessToken":"mcp-tok"}}}`,
			expected: keychainClassShadowNoOAuth,
		},
		{
			name:     "empty oauth access token shadow entry",
			payload:  `{"claudeAiOauth":{"accessToken":""}}`,
			expected: keychainClassShadowNoOAuth,
		},
		{
			name:     "real personal oauth token",
			payload:  `{"claudeAiOauth":{"accessToken":"sk-ant-oat01-REAL-PERSONAL"}}`,
			expected: keychainClassRealLogin,
		},
		{
			name:     "malformed secret",
			payload:  `not-json`,
			expected: keychainClassRealLogin,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := classifyMacKeychainSecret(tc.payload, dummy); got != tc.expected {
				t.Fatalf("classifyMacKeychainSecret(%q) = %v, expected %v", tc.payload, got, tc.expected)
			}
		})
	}

	mcpOnlyJSON := `{"mcpOAuth":{"serverA":{"accessToken":"mcp-tok"}}}`
	hexPayload := hex.EncodeToString([]byte(mcpOnlyJSON))
	if decoded := decodeSecurityOutput(hexPayload); decoded != mcpOnlyJSON {
		t.Fatalf("decodeSecurityOutput(hex) = %q, expected %q", decoded, mcpOnlyJSON)
	}
	if plain := decodeSecurityOutput(mcpOnlyJSON); plain != mcpOnlyJSON {
		t.Fatalf("decodeSecurityOutput(plain) = %q, expected %q", plain, mcpOnlyJSON)
	}
}
