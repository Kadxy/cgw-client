import { Loader2 } from "lucide-react";
import type { BusyAction } from "../lib/types.ts";
import { PortalMark } from "./PortalMark.tsx";

interface HeaderBarProps {
  connected: boolean;
  hasProfile: boolean;
  busy: BusyAction;
  onToggleConnection: () => void;
}

export function HeaderBar({
  connected,
  hasProfile,
  busy,
  onToggleConnection,
}: HeaderBarProps) {
  const isConnecting = busy === "connecting";
  const isDisconnecting = busy === "disconnecting";
  const isSwitching = busy === "switching";
  const isTransitioning = hasProfile && (isConnecting || isDisconnecting || isSwitching);
  const isSwitchDisabled = busy !== "idle" || !hasProfile;

  const statusText = !hasProfile
    ? ""
    : isConnecting
    ? "正在连接…"
    : isDisconnecting
    ? "正在断开…"
    : isSwitching
    ? "正在切换…"
    : connected
    ? "已连接"
    : "未连接";

  return (
    <header className="flex items-center justify-between gap-3 px-3.5 pt-3 pb-2.5">
      <div className="flex min-w-0 items-center gap-2.5">
        <PortalMark connected={connected} size={26} />
        <div className="min-w-0">
          <h1 className="truncate text-[13px] font-semibold leading-[17px] tracking-[-0.01em] text-ink">
            CGW Desktop
          </h1>
          {statusText && (
            <div className="mt-0.5 flex items-center gap-1.5">
              {isTransitioning
                ? <Loader2 className="h-2.5 w-2.5 shrink-0 animate-spin text-ink-tertiary" />
                : hasProfile
                ? (
                  <span
                    aria-hidden="true"
                    className={`inline-block h-[6px] w-[6px] shrink-0 rounded-full tactile-transition ${
                      connected ? "bg-signal-ok-dot" : "bg-ink-quaternary"
                    }`}
                  />
                )
                : null}
              <span
                className={`truncate text-[11px] leading-[14px] ${
                  connected && !isTransitioning
                    ? "font-medium text-signal-ok"
                    : "text-ink-secondary"
                }`}
              >
                {statusText}
              </span>
            </div>
          )}
        </div>
      </div>

      {hasProfile && (
        <button
          type="button"
          role="switch"
          aria-checked={connected}
          aria-label={connected ? "断开网关连接" : "连接网关"}
          disabled={isSwitchDisabled}
          onClick={onToggleConnection}
          className="os-switch os-focus disabled:opacity-45 disabled:pointer-events-none"
        >
          <span aria-hidden="true" className="os-switch-thumb" />
        </button>
      )}
    </header>
  );
}
