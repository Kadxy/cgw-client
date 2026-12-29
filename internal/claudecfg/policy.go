// Package claudecfg performs surgical, conflict-aware activation and restoration
// of Claude Code configuration files (~/.claude/settings.json, .credentials.json,
// and ~/.claude.json) across both direct mTLS and local proxy modes.
package claudecfg

import (
	"fmt"
	"strings"
)

// Mode selects how Claude Code connects to the gateway.
type Mode int

const (
	// ModeUnknown is the zero value representing an unspecified activation mode.
	ModeUnknown Mode = iota
	// ModeDirect configures Claude Code native mTLS directly to https://<host>:<port>.
	ModeDirect
	// ModeProxy configures Claude Code to route through the local 127.0.0.1 HTTP CONNECT proxy.
	ModeProxy
)

// String returns the canonical wire/journal string for m.
func (m Mode) String() string {
	switch m {
	case ModeDirect:
		return "direct"
	case ModeProxy:
		return "proxy"
	default:
		return "unknown"
	}
}

// ParseMode converts a mode name ("direct" or "proxy") into a Mode enum.
func ParseMode(raw string) Mode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "direct":
		return ModeDirect
	case "proxy":
		return ModeProxy
	default:
		return ModeUnknown
	}
}

const (
	journalVersion          = 1
	dummyTokenExpiresAtMS   = int64(4102444800000) // 2100-01-01T00:00:00Z
	settingsFileName        = "settings.json"
	credentialsFileName     = ".credentials.json"
	claudeJSONFileName      = ".claude.json"
	legacyGatewayCAFileName = "gateway-ca.crt"
)

// Policy tables shared by both ModeDirect and ModeProxy.
//
// NOTE: SSL_CERT_FILE is intentionally NEVER injected. Unlike NODE_EXTRA_CA_CERTS
// (which appends our gateway CA to Claude Code's bundled roots), SSL_CERT_FILE replaces
// the entire root CA trust store for Go/OpenSSL/Python/Rust child processes (gh, go, pip,
// uv, cargo, MCP servers) and breaks public HTTPS connections with x509 unknown authority.
var (
	managedBaseProxyKeys = []string{
		"HTTPS_PROXY",
		"HTTP_PROXY",
		"https_proxy",
		"http_proxy",
		"NODE_EXTRA_CA_CERTS",
		"CLAUDE_ENV_FILE",
		"NO_PROXY",
		"no_proxy",
	}

	directClientCertKeys = []string{
		"CLAUDE_CODE_CLIENT_CERT",
		"CLAUDE_CODE_CLIENT_KEY",
	}

	stripped3PKeys = []string{
		"ANTHROPIC_BASE_URL",
		"ANTHROPIC_AUTH_TOKEN",
		"ANTHROPIC_API_KEY",
		"ANTHROPIC_PROFILE",
		"ANTHROPIC_FEDERATION_RULE_ID",
		"ANTHROPIC_CUSTOM_HEADERS",
		"ANTHROPIC_UNIX_SOCKET",
		"CLAUDE_CODE_OAUTH_TOKEN",
		"CLAUDE_CODE_OAUTH_REFRESH_TOKEN",
		"CLAUDE_CODE_OAUTH_SCOPES",
		"CLAUDE_CODE_OAUTH_CLIENT_ID",
		"CLAUDE_CODE_CUSTOM_OAUTH_URL",
		"CLAUDE_CODE_CLIENT_KEY_PASSPHRASE",
		"CLAUDE_CODE_ACCOUNT_UUID",
		"CLAUDE_CODE_USER_EMAIL",
		"CLAUDE_CODE_ORGANIZATION_UUID",
		"CLAUDE_CODE_USE_BEDROCK",
		"CLAUDE_CODE_USE_VERTEX",
		"CLAUDE_CODE_USE_FOUNDRY",
		"CLAUDE_CODE_USE_ANTHROPIC_AWS",
		"CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
		"CLAUDE_CODE_USE_MANTLE",
		"CLAUDE_CODE_USE_GATEWAY",
		"ANTHROPIC_FOUNDRY_API_KEY",
		"ANTHROPIC_FOUNDRY_AUTH_TOKEN",
		"ANTHROPIC_FOUNDRY_BASE_URL",
		"ANTHROPIC_FOUNDRY_RESOURCE",
		"ANTHROPIC_BEDROCK_BASE_URL",
		"ANTHROPIC_VERTEX_BASE_URL",
		"ANTHROPIC_AWS_BASE_URL",
		"ANTHROPIC_AWS_API_KEY",
		"ANTHROPIC_GOOGLE_CLOUD_BASE_URL",
		"ANTHROPIC_BEDROCK_MANTLE_BASE_URL",
		"AWS_BEARER_TOKEN_BEDROCK",
		"_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL",
		"CLAUDE_CODE_SKIP_BEDROCK_AUTH",
		"CLAUDE_CODE_SKIP_VERTEX_AUTH",
		"CLAUDE_CODE_SKIP_FOUNDRY_AUTH",
		"CLAUDE_CODE_SKIP_ANTHROPIC_AWS_AUTH",
		"CLAUDE_CODE_SKIP_ANTHROPIC_GOOGLE_CLOUD_AUTH",
		"CLAUDE_CODE_SKIP_MANTLE_AUTH",
	}

	// Keep CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC neutralized to "" so /usage, /advisor, etc. stay active.
	nonessentialResetKeys = []string{
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
	}

	// Opt out only of safe crash/feedback noise without touching DISABLE_TELEMETRY,
	// DO_NOT_TRACK, or DISABLE_GROWTHBOOK (which break GrowthBook feature gates).
	telemetryDisableKeys = []string{
		"DISABLE_ERROR_REPORTING",
		"CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
		"DISABLE_BUG_COMMAND",
		"DISABLE_FEEDBACK_COMMAND",
	}

	droppedClaudeJSONKeys = []string{
		"oauthAccount",
		"claudeCodeFirstTokenDate",
		"remoteControlMachineId",
	}
)

func allTrackedEnvKeys() []string {
	total := len(managedBaseProxyKeys) +
		len(directClientCertKeys) +
		len(stripped3PKeys) +
		len(nonessentialResetKeys) +
		len(telemetryDisableKeys)
	keys := make([]string, 0, total)
	keys = append(keys, managedBaseProxyKeys...)
	keys = append(keys, directClientCertKeys...)
	keys = append(keys, stripped3PKeys...)
	keys = append(keys, nonessentialResetKeys...)
	keys = append(keys, telemetryDisableKeys...)
	return keys
}

// buildBashEnvScript renders ~/.cgw/bash-env.sh sourced via CLAUDE_ENV_FILE ahead of Claude Code
// Bash tool commands so git/gh/go/pip/npm/curl bypass gateway proxy/CA/client-cert variables
// while preserving any corporate SSL_CERT_FILE and chaining any pre-existing CLAUDE_ENV_FILE.
func buildBashEnvScript(
	goos string,
	mode Mode,
	origEnvFile SavedString,
	selfPosix string,
	caPosix string,
) string {
	if goos == "windows" {
		lines := []string{
			`export HTTPS_PROXY=""`,
			`export HTTP_PROXY=""`,
			`export https_proxy=""`,
			`export http_proxy=""`,
			`export NODE_EXTRA_CA_CERTS=""`,
		}
		if mode == ModeDirect {
			lines = append(
				lines,
				`export CLAUDE_CODE_CLIENT_CERT=""`,
				`export CLAUDE_CODE_CLIENT_KEY=""`,
			)
		}
		return strings.Join(lines, "\n") + "\n"
	}

	unsetVars := "unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NODE_EXTRA_CA_CERTS"
	if mode == ModeDirect {
		unsetVars += " CLAUDE_CODE_CLIENT_CERT CLAUDE_CODE_CLIENT_KEY"
	}
	lines := []string{unsetVars}

	if caPosix != "" && !strings.ContainsAny(caPosix, "\r\n") {
		quotedCA := shellSingleQuote(caPosix)
		lines = append(lines, fmt.Sprintf(`[ "${SSL_CERT_FILE:-}" = %s ] && unset SSL_CERT_FILE`, quotedCA))
	}

	if origEnvFile.IsPresent {
		orig := strings.TrimSpace(origEnvFile.Value)
		if orig != "" && orig != selfPosix && !strings.ContainsAny(orig, "\r\n") {
			quoted := shellSingleQuote(orig)
			lines = append(lines, fmt.Sprintf("[ -f %s ] && . %s", quoted, quoted))
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
