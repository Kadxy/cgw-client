//go:build darwin

package claudecfg

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Kadxy/cgw-client/internal/enroll"
	"github.com/Kadxy/cgw-client/internal/fileio"
)

type keychainClass int

const (
	keychainClassUnknown keychainClass = iota
	keychainClassGateway
	keychainClassShadowNoOAuth
	keychainClassRealLogin
)

const (
	macKeychainDefaultTTL = 30 * time.Second
	macKeychainDeniedTTL  = 10 * time.Minute
	macKeychainCmdTimeout = 2 * time.Second
)

var (
	macKeychainCacheMu   sync.Mutex
	macKeychainCheckedAt time.Time
	macKeychainCacheKey  string
	macKeychainCacheTTL  = macKeychainDefaultTTL
	macKeychainHasCreds  bool
	macKeychainNote      string
	macKeychainAcctRe    = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

// macKeychainServiceName mirrors official Claude Code Keychain service naming:
//   - Default ~/.claude -> "Claude Code-credentials"
//   - Custom CLAUDE_SECURESTORAGE_CONFIG_DIR or CLAUDE_CONFIG_DIR ->
//     "Claude Code-credentials-<sha256(dir)[:8]>"
func macKeychainServiceName(claudeDir, suffix string) string {
	secDir, secSet := os.LookupEnv("CLAUDE_SECURESTORAGE_CONFIG_DIR")
	cfgDir := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR"))

	isDefault := false
	target := ""
	switch {
	case secSet:
		isDefault = strings.TrimSpace(secDir) == ""
		target = secDir
	case cfgDir != "":
		isDefault = false
		target = cfgDir
	default:
		realHome, _ := os.UserHomeDir()
		defDir := filepath.Join(realHome, ".claude")
		isCleanDefault := strings.TrimSpace(claudeDir) == "" ||
			(realHome != "" && filepath.Clean(claudeDir) == filepath.Clean(defDir))
		if isCleanDefault {
			isDefault = true
		} else {
			target = claudeDir
		}
	}

	hashSuffix := ""
	if !isDefault && target != "" {
		sum := sha256.Sum256([]byte(target))
		hashSuffix = "-" + hex.EncodeToString(sum[:])[:8]
	}
	return "Claude Code" + suffix + hashSuffix
}

func macKeychainAccountName() string {
	acct := strings.TrimSpace(os.Getenv("USER"))
	if acct == "" {
		if u, err := user.Current(); err == nil {
			acct = strings.TrimSpace(u.Username)
		}
	}
	if macKeychainAcctRe.MatchString(acct) {
		return acct
	}
	return "claude-code-user"
}

func invalidateMacKeychainCache() {
	macKeychainCacheMu.Lock()
	macKeychainCheckedAt = time.Time{}
	macKeychainCacheTTL = macKeychainDefaultTTL
	macKeychainCacheMu.Unlock()
}

// decodeSecurityOutput decodes macOS `security -w` hex-encoded UTF-8 payloads
// (emitted for non-ASCII or multiline secrets) while leaving UTF-8 JSON untouched.
func decodeSecurityOutput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "{") {
		return trimmed
	}
	if len(trimmed)%2 != 0 {
		return trimmed
	}
	decoded, err := hex.DecodeString(trimmed)
	if err != nil {
		return trimmed
	}
	decStr := strings.TrimSpace(string(decoded))
	if strings.HasPrefix(decStr, "{") {
		return decStr
	}
	return trimmed
}

// probeMacKeychainItemMetadata checks whether a Keychain item exists WITHOUT `-w`
// so it never triggers macOS Keychain password/permission dialogs, and extracts its `acct` attribute.
func probeMacKeychainItemMetadata(ctx context.Context, service string) (exists bool, acct string) {
	cmdCtx, cancel := context.WithTimeout(ctx, macKeychainCmdTimeout)
	defer cancel()

	out, err := exec.CommandContext(cmdCtx, "security", "find-generic-password", "-s", service).Output()
	if err != nil {
		return false, ""
	}
	for line := range strings.SplitSeq(string(out), "\n") {
		if !strings.Contains(line, `"acct"<blob>=`) {
			continue
		}
		if idx := strings.Index(line, `="`); idx >= 0 {
			rest := line[idx+2:]
			if end := strings.LastIndexByte(rest, '"'); end >= 0 {
				acct = rest[:end]
			}
		}
	}
	return true, acct
}

func readMacKeychainSecret(
	ctx context.Context,
	service string,
) (secret string, exists bool, isAccessDenied bool) {
	itemExists, _ := probeMacKeychainItemMetadata(ctx, service)
	if !itemExists {
		return "", false, false
	}

	cmdCtx, cancel := context.WithTimeout(ctx, macKeychainCmdTimeout)
	defer cancel()

	out, err := exec.CommandContext(cmdCtx, "security", "find-generic-password", "-s", service, "-w").Output()
	if err != nil {
		// Item exists, but Keychain was locked or access denied — back off to avoid prompt storms.
		return "", true, true
	}
	return decodeSecurityOutput(string(out)), true, false
}

// classifyMacKeychainSecret distinguishes:
//   - keychainClassGateway: empty or holds our own gateway placeholder token (safe)
//   - keychainClassShadowNoOAuth: valid JSON without claudeAiOauth (e.g. mcpOAuth only) —
//     on macOS this still prevents Claude Code from falling back to ~/.claude/.credentials.json
//   - keychainClassRealLogin: personal Claude OAuth credentials or unparseable secret
func classifyMacKeychainSecret(raw, dummyToken string) keychainClass {
	if strings.TrimSpace(raw) == "" {
		return keychainClassGateway
	}
	obj, err := fileio.ParseJSONObject([]byte(raw))
	if err != nil {
		return keychainClassRealLogin
	}
	oauth, hasOAuth, uErr := fileio.UnmarshalField[oauthCredentials](obj, "claudeAiOauth")
	if uErr != nil {
		return keychainClassRealLogin
	}
	if !hasOAuth {
		return keychainClassShadowNoOAuth
	}
	tok := strings.TrimSpace(oauth.AccessToken)
	if tok == "" {
		return keychainClassShadowNoOAuth
	}
	if tok == dummyToken || tok == enroll.DefaultDummyAccessToken {
		return keychainClassGateway
	}
	return keychainClassRealLogin
}

func detectMacKeychainCreds(ctx context.Context, claudeDir, dummyToken string) (bool, string) {
	credSvc := macKeychainServiceName(claudeDir, "-credentials")
	apiSvc := macKeychainServiceName(claudeDir, "")
	cacheKey := credSvc + "|" + apiSvc + "|" + dummyToken

	macKeychainCacheMu.Lock()
	isFresh := macKeychainCacheKey == cacheKey &&
		!macKeychainCheckedAt.IsZero() &&
		time.Since(macKeychainCheckedAt) < macKeychainCacheTTL
	if isFresh {
		has, note := macKeychainHasCreds, macKeychainNote
		macKeychainCacheMu.Unlock()
		return has, note
	}
	macKeychainCacheMu.Unlock()

	hasBlocking := false
	isAnyDenied := false
	noteOut := ""
	for _, svc := range []string{credSvc, apiSvc} {
		raw, found, denied := readMacKeychainSecret(ctx, svc)
		if !found {
			continue
		}
		if denied {
			isAnyDenied = true
			continue
		}
		switch classifyMacKeychainSecret(raw, dummyToken) {
		case keychainClassGateway:
			continue
		case keychainClassShadowNoOAuth:
			hasBlocking = true
			noteOut = "检测到 macOS 钥匙串存在无 OAuth 登录的残留条目（如仅含 mcpOAuth），" +
				"会屏蔽 .credentials.json 导致未登录；请执行 claude auth logout 或删除钥匙串项「" + svc + "」"
		default:
			hasBlocking = true
			noteOut = "检测到 macOS 钥匙串存在历史 Claude 登录记录；若 CLI 仍使用个人账号，请先执行 claude auth logout"
		}
		if hasBlocking {
			break
		}
	}

	macKeychainCacheMu.Lock()
	macKeychainCacheKey = cacheKey
	macKeychainCheckedAt = time.Now()
	if isAnyDenied && !hasBlocking {
		macKeychainCacheTTL = macKeychainDeniedTTL
	} else {
		macKeychainCacheTTL = macKeychainDefaultTTL
	}
	macKeychainHasCreds = hasBlocking
	macKeychainNote = noteOut
	macKeychainCacheMu.Unlock()
	return hasBlocking, noteOut
}

// cleanupMacKeychainDummyIfNeeded removes ONLY our migrated gateway placeholder token from
// macOS Keychain when restoring the user's real Claude config directory.
func cleanupMacKeychainDummyIfNeeded(ctx context.Context, claudeDir, homeDir, dummyToken string) {
	realHome, err := os.UserHomeDir()
	if err != nil || realHome == "" {
		return
	}
	cfgDirEnv := strings.TrimSpace(os.Getenv("CLAUDE_CONFIG_DIR"))
	isRealDefault := filepath.Clean(homeDir) == filepath.Clean(realHome)
	isActiveCustomEnv := cfgDirEnv != "" && filepath.Clean(claudeDir) == filepath.Clean(cfgDirEnv)
	if !isRealDefault && !isActiveCustomEnv {
		return
	}

	svc := macKeychainServiceName(claudeDir, "-credentials")
	exists, acct := probeMacKeychainItemMetadata(ctx, svc)
	if !exists {
		return
	}
	raw, found, denied := readMacKeychainSecret(ctx, svc)
	if !found || denied || raw == "" {
		return
	}

	obj, err := fileio.ParseJSONObject([]byte(raw))
	if err != nil {
		return
	}
	oauth, hasOAuth, uErr := fileio.UnmarshalField[oauthCredentials](obj, "claudeAiOauth")
	if uErr != nil || !hasOAuth {
		return
	}
	tok := strings.TrimSpace(oauth.AccessToken)
	if tok != dummyToken && tok != enroll.DefaultDummyAccessToken {
		return
	}

	obj.Delete("claudeAiOauth")
	cmdCtx, cancel := context.WithTimeout(ctx, macKeychainCmdTimeout)
	defer cancel()

	if len(obj) == 0 {
		deleteMacKeychainEntry(cmdCtx, svc, acct)
		deleteMacKeychainEntry(cmdCtx, svc+"-overflow-a", acct)
		deleteMacKeychainEntry(cmdCtx, svc+"-overflow-b", acct)
		return
	}

	encoded, err := json.Marshal(obj)
	if err != nil {
		return
	}
	if acct == "" {
		acct = macKeychainAccountName()
	}
	// Pass hex payload via `security -i` stdin so updated Keychain JSON never appears in argv.
	cmd := exec.CommandContext(cmdCtx, "security", "-i")
	escapedAcct := strings.ReplaceAll(acct, `"`, `\"`)
	cmd.Stdin = strings.NewReader(
		`add-generic-password -U -a "` + escapedAcct + `" -s "` + svc + `" -X ` + hex.EncodeToString(encoded) + "\n",
	)
	_ = cmd.Run()
}

func deleteMacKeychainEntry(ctx context.Context, service, acct string) {
	args := []string{"delete-generic-password", "-s", service}
	if acct != "" {
		args = append(args, "-a", acct)
	}
	_ = exec.CommandContext(ctx, "security", args...).Run()
}
