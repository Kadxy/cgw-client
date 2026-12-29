import { AlertTriangle, Check, Copy, KeyRound, RotateCcw, X } from "lucide-react";
import { useState } from "react";
import { gatewayBridge } from "../lib/bridge.ts";

interface AlertStackProps {
  errorMessage: string;
  onDismissError: () => void;
  showDirtyConfig: boolean;
  isRestoring: boolean;
  onRestoreConfig: () => void;
  hasMacKeychainCreds: boolean;
  keychainNote: string;
}

const LOGOUT_CMD = "claude auth logout";

export function AlertStack({
  errorMessage,
  onDismissError,
  showDirtyConfig,
  isRestoring,
  onRestoreConfig,
  hasMacKeychainCreds,
  keychainNote,
}: AlertStackProps) {
  const [copiedLogout, setCopiedLogout] = useState(false);

  if (!errorMessage && !showDirtyConfig && !hasMacKeychainCreds) {
    return null;
  }

  const handleCopyLogout = async () => {
    try {
      await gatewayBridge.writeClipboard(LOGOUT_CMD);
      setCopiedLogout(true);
      globalThis.setTimeout(() => setCopiedLogout(false), 1800);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  };

  return (
    <div className="space-y-1.5 px-3.5 pt-2" aria-live="polite">
      {errorMessage && (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-control border border-signal-danger-border bg-signal-danger-surface px-2.5 py-2 text-[11.5px] text-signal-danger"
        >
          <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          <p className="min-w-0 flex-1 leading-snug break-words">{errorMessage}</p>
          <button
            type="button"
            onClick={onDismissError}
            aria-label="关闭错误提示"
            className="-mr-0.5 -mt-0.5 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded text-signal-danger/75 hover:bg-signal-danger-surface hover:text-signal-danger active:scale-[0.95] os-focus tactile-transition cursor-pointer"
          >
            <X className="h-3 w-3" />
          </button>
        </div>
      )}

      {showDirtyConfig && (
        <div className="flex items-center justify-between gap-2 rounded-control border border-signal-warn-border bg-signal-warn-surface px-2.5 py-1.5 text-[11.5px] text-signal-warn">
          <div className="flex min-w-0 items-center gap-1.5">
            <RotateCcw className="h-3.5 w-3.5 shrink-0" />
            <p className="truncate leading-snug">检测到异常退出遗留配置</p>
          </div>
          <button
            type="button"
            onClick={onRestoreConfig}
            disabled={isRestoring}
            className="inline-flex h-[22px] shrink-0 items-center rounded-pill bg-control-fill px-2 text-[11px] font-medium text-signal-warn hover:bg-control-fill-hover active:scale-[0.97] disabled:opacity-50 os-focus tactile-transition cursor-pointer"
          >
            {isRestoring ? "还原中…" : "还原"}
          </button>
        </div>
      )}

      {hasMacKeychainCreds && (
        <div className="rounded-control border border-signal-warn-border bg-signal-warn-surface px-2.5 py-2 text-[11.5px] text-signal-warn">
          <div className="flex items-start gap-2">
            <KeyRound className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <div className="min-w-0 flex-1 space-y-1.5">
              <p className="leading-snug">
                {keychainNote.trim() ||
                  "钥匙串存在旧登录凭据，可能覆盖网关配置。"}
              </p>
              <div className="flex items-center justify-between gap-2 rounded-pill border border-signal-warn-border bg-control-well px-2 py-1">
                <code className="truncate font-mono text-[11px] text-ink">{LOGOUT_CMD}</code>
                <button
                  type="button"
                  onClick={() => {
                    void handleCopyLogout();
                  }}
                  className="inline-flex shrink-0 items-center gap-1 rounded px-1.5 py-0.5 text-[10.5px] font-medium text-ink-secondary hover:bg-item-hover hover:text-ink active:scale-[0.97] os-focus tactile-transition cursor-pointer"
                >
                  {copiedLogout
                    ? (
                      <>
                        <Check className="h-3 w-3 text-signal-ok" />
                        <span>已复制</span>
                      </>
                    )
                    : (
                      <>
                        <Copy className="h-3 w-3" />
                        <span>复制</span>
                      </>
                    )}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
