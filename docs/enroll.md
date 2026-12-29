# CGW Direct-mTLS Setup

Configure Claude Code to connect directly through a CGW mTLS gateway using native proxy and client-certificate environment variables. Gateway state and certificates live under `~/.cgw/` (override via `CGW_HOME`).

## Prerequisites

Check the installed Claude Code CLI version before redeeming the activation code:

```bash
claude --version
```

Claude Code **`>= {{MIN_CLI_VERSION}}`** is required. If the installed version is older than `{{MIN_CLI_VERSION}}`, upgrade first and re-verify before continuing:

```bash
claude update
```

## 1. Redeem Activation Code

Redeem the one-time activation code (`enroll_...`) **once** via `POST {{CONTROL_URL}}/v1/enroll`:

```json
{
  "code": "<ENROLL_CODE>",
  "clientOs": "darwin | linux | windows"
}
```

Key response fields: `profileId`, `gatewayHost`, `gatewayPort`, `clientChainPem` (fallback `clientCertPem`), `clientKeyPem`, `fleetRootCaPem`, `deviceUserId`, `deviceMachineId`, `planType`, `rateLimitTier`, `scopes`, `dummyAccessToken`, `dummyRefreshToken`, `minCliVersion`.

## 2. Write Gateway State (`~/.cgw/`)

Create `~/.cgw/`, `profiles/`, and `certs/` (`0700`) and write:

- `profiles/<profileId>.json` (`0600`): full enrollment response JSON.
- `active.json` (`0600`): `{"activeProfileId":"<profileId>","mode":"direct"}`.
- `session.json` (`0600`): **create only if absent**; snapshot the pre-edit fields from `settings.json`, `.credentials.json`, and `.claude.json` that Step 3 modifies, so uninstall can restore them losslessly.
- `certs/ca.crt` (`0644`): `fleetRootCaPem`.
- `certs/client.crt` (`0644`): `clientChainPem` (or `clientCertPem` if empty).
- `certs/client.key` (`0600`): `clientKeyPem`.
- `bash-env.sh` (`0600`): isolates Claude Code Bash subshells so `git`, `npm`, and `curl` do not inherit gateway proxy/mTLS vars while preserving any corporate `SSL_CERT_FILE`. If `settings.json` already had `CLAUDE_ENV_FILE`, append `source "<previous_path>"` (on Windows use `export VAR=""` for Git Bash/PowerShell compatibility):

```sh
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NODE_EXTRA_CA_CERTS CLAUDE_CODE_CLIENT_CERT CLAUDE_CODE_CLIENT_KEY
[ "${SSL_CERT_FILE:-}" = "<CGW_HOME>/certs/ca.crt" ] && unset SSL_CERT_FILE
```

## 3. Merge Claude Code Config

Target files:
- If `CLAUDE_CONFIG_DIR` is set: `$CLAUDE_CONFIG_DIR/{settings.json,.credentials.json,.claude.json}`.
- Otherwise: `~/.claude/settings.json`, `~/.claude/.credentials.json`, and `~/.claude.json`.

Perform **field-level merges only** (preserve existing `projects`, `mcpServers`, `mcpOAuth`, `plugins`, permissions, and unrelated keys).

### `settings.json` (`env` object)
- Remove conflicting keys: `ANTHROPIC_BASE_URL`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_API_KEY`, `ANTHROPIC_PROFILE`, `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_UNIX_SOCKET`, `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_OAUTH_REFRESH_TOKEN`, `CLAUDE_CODE_OAUTH_SCOPES`, `CLAUDE_CODE_OAUTH_CLIENT_ID`, `CLAUDE_CODE_CUSTOM_OAUTH_URL`, `CLAUDE_CODE_CLIENT_KEY_PASSPHRASE`, `CLAUDE_CODE_ACCOUNT_UUID`, `CLAUDE_CODE_USER_EMAIL`, `CLAUDE_CODE_ORGANIZATION_UUID`, `CLAUDE_CODE_USE_BEDROCK`, `CLAUDE_CODE_USE_VERTEX`, `CLAUDE_CODE_USE_FOUNDRY`, `CLAUDE_CODE_USE_ANTHROPIC_AWS`, `CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD`, `CLAUDE_CODE_USE_MANTLE`, `CLAUDE_CODE_USE_GATEWAY`, `ANTHROPIC_FOUNDRY_*`, `ANTHROPIC_BEDROCK_*`, `ANTHROPIC_VERTEX_*`, `ANTHROPIC_AWS_*`, `ANTHROPIC_GOOGLE_CLOUD_*`, `AWS_BEARER_TOKEN_BEDROCK`, `_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL`, `CLAUDE_CODE_SKIP_*_AUTH`.
- Never set `SSL_CERT_FILE` (preserve corporate values; delete only if pointing to `<CGW_HOME>/certs/ca.crt`).
- Set managed keys using absolute paths (Windows: forward slashes `/` and uppercase keys only; macOS/Linux: also set lowercase `https_proxy`, `http_proxy`, `no_proxy`):

```json
{
  "HTTPS_PROXY": "https://<gatewayHost>:<gatewayPort>",
  "HTTP_PROXY": "https://<gatewayHost>:<gatewayPort>",
  "NODE_EXTRA_CA_CERTS": "<CGW_HOME>/certs/ca.crt",
  "CLAUDE_CODE_CLIENT_CERT": "<CGW_HOME>/certs/client.crt",
  "CLAUDE_CODE_CLIENT_KEY": "<CGW_HOME>/certs/client.key",
  "CLAUDE_ENV_FILE": "<CGW_HOME>/bash-env.sh",
  "NO_PROXY": "localhost,127.0.0.1,::1",
  "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "",
  "DISABLE_ERROR_REPORTING": "1",
  "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
  "DISABLE_BUG_COMMAND": "1",
  "DISABLE_FEEDBACK_COMMAND": "1"
}
```

### `.credentials.json` (`0600`)
Set `claudeAiOauth`:
- `accessToken`: `dummyAccessToken`
- `refreshToken`: `dummyRefreshToken`
- `expiresAt`: current epoch milliseconds + 365 days
- `scopes`: response `scopes` (fallback `["user:profile","user:inference","user:sessions:claude_code","user:mcp_servers","user:file_upload","user:plugins"]`)
- `rateLimitTier`: response `rateLimitTier` (if non-empty)
- `subscriptionType`: normalized from `planType` (case-insensitive; omit if empty/unmatched): `claude_max*` / `claude_ultra` → `max`, `claude_pro` → `pro`, `claude_team` → `team`, `claude_enterprise` → `enterprise`, `claude_free` → `free`

### `.claude.json`
- Delete `oauthAccount`, `claudeCodeFirstTokenDate`, `remoteControlMachineId`.
- Set `userID` = `deviceUserId`, `machineID` = `deviceMachineId`, `hasCompletedOnboarding` = `true`.

## 4. Verify

- **macOS Keychain**: `Claude Code-credentials` (suffixed with `-<first 8 hex of sha256(CLAUDE_CONFIG_DIR)>` when `CLAUDE_CONFIG_DIR` is set) overrides `.credentials.json`. Run `claude auth logout` first if previously signed in.
- **Restart sessions**: restart any already-running Claude Code terminals/IDE sessions so they pick up the proxy config.
- **Smoke check**:
  ```bash
  claude auth status
  claude -p "Reply with exactly: OK"
  ```

## Uninstall / Restore

1. Restore backed-up fields from `<CGW_HOME>/session.json` into `settings.json`, `.credentials.json`, and `.claude.json` (if no backup exists, delete the Step 3 managed `env` keys while keeping unrelated/corporate `SSL_CERT_FILE`, and remove `claudeAiOauth` only when `accessToken` is `sk-ant-oat01-LOCAL-PROXY-PLACEHOLDER`).
2. Delete `<CGW_HOME>/` and restart Claude Code.
