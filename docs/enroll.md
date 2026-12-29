# Claude Code 网关直连 mTLS 配置指南

本指南使用 Claude Code 原生代理与 mTLS 环境变量完成直连配置。所有网关证书与状态文件统一存放在 `~/.cgw/`，并兼容自定义 `CLAUDE_CONFIG_DIR`。

## 步骤 1：换取接入凭据

将 `<YOUR_ENROLL_CODE>` 替换为一次性激活码，调用控制面接口 `POST {{CONTROL_URL}}/v1/enroll`（`clientOs` 按本机系统填写 `darwin`、`linux` 或 `windows`）。从网关 `/enroll.md` 获取本文档时，`{{CONTROL_URL}}` 已自动替换为当前网关地址；若直接在 GitHub 阅读，请先将其替换为你的网关地址：

**macOS / Linux：**

```bash
mkdir -p ~/.cgw/profiles ~/.cgw/certs && chmod 700 ~/.cgw ~/.cgw/profiles ~/.cgw/certs
OS_NAME=$(uname -s | tr '[:upper:]' '[:lower:]')
curl -fsS -X POST {{CONTROL_URL}}/v1/enroll \
  -H "Content-Type: application/json" \
  -d "{\"code\":\"<YOUR_ENROLL_CODE>\",\"clientOs\":\"${OS_NAME}\"}" \
  -o ~/.cgw/enroll-response.json && chmod 600 ~/.cgw/enroll-response.json
```

**Windows (PowerShell)：**

```powershell
New-Item -ItemType Directory -Force "$HOME\.cgw\profiles", "$HOME\.cgw\certs" | Out-Null
$body = @{ code = "<YOUR_ENROLL_CODE>"; clientOs = "windows" } | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri "{{CONTROL_URL}}/v1/enroll" `
  -ContentType "application/json" -Body $body |
  ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 "$HOME\.cgw\enroll-response.json"
```

响应 JSON 包含以下关键字段：`profileId`、`gatewayHost`、`gatewayPort`、`clientChainPem`（回退 `clientCertPem`）、`clientKeyPem`、`fleetRootCaPem`、`deviceUserId`、`deviceMachineId`、`planType`、`rateLimitTier`、`scopes`、`dummyAccessToken`、`dummyRefreshToken`。

## 步骤 2：写入 `~/.cgw/` 文件与权限

根据响应内容落盘到 `~/.cgw/`（完成后可删除临时的 `enroll-response.json`）：

- `~/.cgw/profiles/<profileId>.json`（权限 `0600`）：保存完整注册响应 JSON。
- `~/.cgw/active.json`（权限 `0600`）：写入 `{"activeProfileId":"<profileId>","mode":"direct"}`。
- `~/.cgw/session.json`（权限 `0600`）：**仅在首次配置且该文件不存在时创建**，记录修改前 `settings.json`、`.credentials.json` 与 `.claude.json` 中将被改写的原始字段快照，供后续无损还原。
- `~/.cgw/certs/ca.crt`（权限 `0644`）：写入 `fleetRootCaPem`。
- `~/.cgw/certs/client.crt`（权限 `0644`）：优先写入 `clientChainPem`（若为空则写入 `clientCertPem`）。
- `~/.cgw/certs/client.key`（权限 `0600`）：写入 `clientKeyPem`，严格限制仅当前用户可读。
- `~/.cgw/bash-env.sh`（权限 `0600`）：用于隔离 Claude Code Bash 子 Shell，避免 `git`、`npm`、`curl` 等命令继承网关代理与客户端证书变量，同时保留企业原有 `SSL_CERT_FILE`（仅当其指向 `~/.cgw/certs/ca.crt` 时清除）；若原 `settings.json` 中已配置 `CLAUDE_ENV_FILE`，在末尾追加 `source "<原路径>"`。

```sh
# macOS / Linux 版 ~/.cgw/bash-env.sh（Windows 请改用 export VAR="" 以兼容 Git Bash 与 PowerShell）
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy NODE_EXTRA_CA_CERTS CLAUDE_CODE_CLIENT_CERT CLAUDE_CODE_CLIENT_KEY
[ "${SSL_CERT_FILE:-}" = "$HOME/.cgw/certs/ca.crt" ] && unset SSL_CERT_FILE
```

## 步骤 3：增量合并 Claude Code 配置

若设置了环境变量 `CLAUDE_CONFIG_DIR`，目标路径为 `$CLAUDE_CONFIG_DIR/{settings.json,.credentials.json,.claude.json}`；否则为 `~/.claude/settings.json`、`~/.claude/.credentials.json` 与 `~/.claude.json`。所有操作均为**字段级增量合并**，保留原有 MCP、插件、权限与项目历史。

1. **`settings.json`（合并 `env` 对象）**
   - **移除冲突的第三方/覆盖键**：`ANTHROPIC_BASE_URL`、`ANTHROPIC_AUTH_TOKEN`、`ANTHROPIC_API_KEY`、`ANTHROPIC_PROFILE`、`ANTHROPIC_FEDERATION_RULE_ID`、`ANTHROPIC_CUSTOM_HEADERS`、`ANTHROPIC_UNIX_SOCKET`、`CLAUDE_CODE_OAUTH_TOKEN`、`CLAUDE_CODE_OAUTH_REFRESH_TOKEN`、`CLAUDE_CODE_OAUTH_SCOPES`、`CLAUDE_CODE_OAUTH_CLIENT_ID`、`CLAUDE_CODE_CUSTOM_OAUTH_URL`、`CLAUDE_CODE_CLIENT_KEY_PASSPHRASE`、`CLAUDE_CODE_ACCOUNT_UUID`、`CLAUDE_CODE_USER_EMAIL`、`CLAUDE_CODE_ORGANIZATION_UUID`、`CLAUDE_CODE_USE_BEDROCK`、`CLAUDE_CODE_USE_VERTEX`、`CLAUDE_CODE_USE_FOUNDRY`、`CLAUDE_CODE_USE_ANTHROPIC_AWS`、`CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD`、`CLAUDE_CODE_USE_MANTLE`、`CLAUDE_CODE_USE_GATEWAY`、`ANTHROPIC_FOUNDRY_*`、`ANTHROPIC_BEDROCK_*`、`ANTHROPIC_VERTEX_*`、`ANTHROPIC_AWS_*`、`ANTHROPIC_GOOGLE_CLOUD_*`、`AWS_BEARER_TOKEN_BEDROCK`、`_CLAUDE_CODE_ASSUME_FIRST_PARTY_BASE_URL`、`CLAUDE_CODE_SKIP_*_AUTH`。
   - **禁止设置 `SSL_CERT_FILE`**（防止覆盖 Go/Python/Rust MCP 服务的系统根证书库）；若存在企业自配 `SSL_CERT_FILE` 务必保留，仅清除指向 `~/.cgw/certs/ca.crt` 的旧条目。
   - **写入受管字段**（路径使用绝对路径；Windows 统一使用正斜杠 `/` 且仅写大写键名，macOS/Linux 同时写入小写 `https_proxy`、`http_proxy`、`no_proxy`）：

   ```json
   {
     "env": {
       "HTTPS_PROXY": "https://<gatewayHost>:<gatewayPort>",
       "HTTP_PROXY": "https://<gatewayHost>:<gatewayPort>",
       "NODE_EXTRA_CA_CERTS": "<HOME>/.cgw/certs/ca.crt",
       "CLAUDE_CODE_CLIENT_CERT": "<HOME>/.cgw/certs/client.crt",
       "CLAUDE_CODE_CLIENT_KEY": "<HOME>/.cgw/certs/client.key",
       "CLAUDE_ENV_FILE": "<HOME>/.cgw/bash-env.sh",
       "NO_PROXY": "localhost,127.0.0.1,::1",
       "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "",
       "DISABLE_ERROR_REPORTING": "1",
       "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
       "DISABLE_BUG_COMMAND": "1",
       "DISABLE_FEEDBACK_COMMAND": "1"
     }
   }
   ```

2. **`.credentials.json`（权限 `0600`，保留 `mcpOAuth` 等原有键）**
   - 写入 `claudeAiOauth`：`accessToken` 填 `dummyAccessToken`，`refreshToken` 填 `dummyRefreshToken`，`expiresAt` 填当前毫秒时间戳加 365 天，`scopes` 取响应 `scopes`（为空时使用 `["user:profile","user:inference","user:sessions:claude_code","user:mcp_servers","user:file_upload","user:plugins"]`），`rateLimitTier` 非空时写入。
   - `subscriptionType` 按 `planType` 归一化映射（忽略大小写；未命中或为空时省略）：`claude_max*`/`claude_ultra` → `max`、`claude_pro` → `pro`、`claude_team` → `team`、`claude_enterprise` → `enterprise`、`claude_free` → `free`。

3. **`.claude.json`（保留 `projects`、`mcpServers` 等原有键）**
   - 删除 `oauthAccount`、`claudeCodeFirstTokenDate`、`remoteControlMachineId`。
   - 设置 `userID` 为 `deviceUserId`，`machineID` 为 `deviceMachineId`，`hasCompletedOnboarding` 为 `true`。

## 步骤 4：检查钥匙串、重启会话并验证

- **macOS 钥匙串检查**：macOS 钥匙串条目 `Claude Code-credentials`（自定义 `CLAUDE_CONFIG_DIR` 时带路径 SHA-256 前 8 位后缀）优先级高于 `.credentials.json`。若本机之前登录过官方账号，请先执行 `claude auth logout` 清理旧钥匙串凭据。
- **重启已有会话**：请关闭并重新打开配置前已启动的所有 Claude Code 终端、IDE 插件或后台会话，避免旧进程未加载代理配置直接访问上游导致 `401` 并清空凭据。
- **连通性验证**：

```bash
claude auth status
claude -p "Reply with exactly: OK"
```

确认输出状态正常且返回 `OK` 即完成配置。

## 卸载与还原

1. 按 `~/.cgw/session.json` 还原 `settings.json`、`.credentials.json` 和 `.claude.json` 中被修改的字段；若无备份，则从 `settings.json` 的 `env` 中删除步骤 3 写入的受管键（保留企业 `SSL_CERT_FILE` 及其他自定义项），并在 `.credentials.json` 中仅当 `claudeAiOauth.accessToken` 等于 `sk-ant-oat01-LOCAL-PROXY-PLACEHOLDER` 时移除 `claudeAiOauth`。
2. 删除 `~/.cgw/` 目录（`rm -rf ~/.cgw` 或 Windows `Remove-Item -Recurse -Force "$HOME\.cgw"`），重启 Claude Code 会话即可恢复原有状态。
