# cgw-client

Client suite for **CGW** servers providing three onboarding modes backed by a single pure-Go core and one unified `~/.cgw/` state directory.

## Three Onboarding Modes

1. **Mode 1 — Pure Direct-mTLS Guide (`docs/enroll.md`)**
   - Concise 4-step guide using standard `curl` / `Invoke-RestMethod` against `POST https://gateway.example.com/v1/enroll` (parameterized via `{{CONTROL_URL}}` in `docs/enroll.md`).
   - Configures Claude Code's native mTLS proxy variables (`HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `CLAUDE_CODE_CLIENT_CERT`, `CLAUDE_CODE_CLIENT_KEY`, `CLAUDE_ENV_FILE`) with zero installed binaries.
2. **Mode 2 — Zero-Daemon CLI (`npx cgw-cli`)**
   - Thin zero-dependency ESM launcher (`npm/cgw-cli`) paired with 5 precompiled Go `optionalDependencies` packages (`darwin-arm64`, `darwin-x64`, `linux-arm64`, `linux-x64`, `win32-x64`).
   - Commands:
     ```bash
     npx cgw-cli enroll "enroll_xxxxxxxx" --url https://gateway.example.com --name work
     npx cgw-cli use [profile]
     npx cgw-cli status [--json]
     npx cgw-cli restore [--all]
     npx cgw-cli remove "work"
     npx cgw-cli version
     ```
3. **Mode 3 — CGW Desktop (`app/`, Wails v3)**
   - Native macOS menubar (WKWebView) and Windows system tray (WebView2) app sharing a React 19 + Tailwind v4 popover UI.
   - Runs an in-process local `CONNECT` proxy forwarding over strict TLS 1.3 mTLS (`X-CGW-Host-FP`), with multi-profile switching and crash-safe watchdog restoration of `~/.claude/*`.

## Unified `~/.cgw/` Layout

All three modes share `~/.cgw/` (overridable via `CGW_HOME`):

```text
~/.cgw/
├── profiles/<profileId>.json   # Per-profile credentials & cert bundle (0600; sealed by CLI/app)
├── active.json                 # Active profile ID & mode (0600)
├── session.json                # Pre-gateway backup snapshot for 3-way conflict-aware restore
├── session.lock                # PID-guarded lock preventing concurrent config mutations
├── bash-env.sh                 # CLAUDE_ENV_FILE subshell isolation (preserves corporate SSL_CERT_FILE)
└── certs/
    ├── ca.crt                  # Fleet root CA (0644)
    ├── client.crt              # Fleet client certificate chain (0644, direct mode)
    └── client.key              # Fleet client private key (0600, direct mode)
```

## Repository Structure

```text
.
├── cmd/cgw-cli/        # CLI entrypoint (CGO_ENABLED=0 pure Go)
├── internal/
│   ├── fileio/         # Atomic writes, JSONObject surgical merge, PID file locks
│   ├── hostid/         # Hardware fingerprint, OS normalization, process lifecycle
│   ├── enroll/         # POST /v1/enroll client & friendly error mapping
│   ├── store/          # ~/.cgw/ multi-profile store (HKDF SHA-256 + AES-256-GCM)
│   ├── claudecfg/      # Unified direct/proxy activation, 3-way restore, watchdog, Keychain probe
│   ├── proxy/          # Local HTTP/CONNECT -> TLS 1.3 mTLS proxy (X-CGW-Host-FP)
│   └── runtime/        # Shared controller & LifecycleHook for CLI and tray app
├── app/                # Isolated Wails v3 module (Go backend + Deno/React 19/Tailwind v4 frontend)
├── npm/cgw-cli/        # Zero-dep ESM wrapper package
├── scripts/            # Cross-platform npm 1+5 staging script (stage-npm.mjs)
├── docs/enroll.md      # Mode 1 standalone direct-mTLS guide
└── .github/workflows/  # CI & tagged Release workflows
```

## Local Development & Verification

> Run all commands below from the repository root, and quote enroll codes without angle brackets (`"enroll_..."`).

```bash
# Quick local CLI smoke test (isolated state directories)
CGW_HOME=/tmp/test-cgw CLAUDE_CONFIG_DIR=/tmp/test-claude go run ./cmd/cgw-cli enroll "enroll_xxxxxxxx" --url https://gateway.example.com
CGW_HOME=/tmp/test-cgw CLAUDE_CONFIG_DIR=/tmp/test-claude go run ./cmd/cgw-cli status
CGW_HOME=/tmp/test-cgw CLAUDE_CONFIG_DIR=/tmp/test-claude go run ./cmd/cgw-cli restore --all

# Launch macOS/Windows menubar popover app locally
cd app && go run .

# Root Go core checks
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go vet ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go vet ./...
go test -race -count=1 ./...

# Stage npm 1+5 CLI packages (requires Node 24+ and Go)
node scripts/stage-npm.mjs --version 0.1.0-dev
# Fast host-only staging check
node scripts/stage-npm.mjs --version 0.1.0-dev --current-only

# Wails v3 frontend checks (requires Deno 2+)
cd app/frontend
deno install --frozen
deno task check

# Wails v3 Go backend checks & build
cd ../
go vet ./...
go test -race -count=1 ./...
go build ./...
```

Convenience `Makefile` targets (`make test`, `make vet`, `make build-cli`, `make stage-npm`, `make build-app`, `make check`) wrap the same commands.
