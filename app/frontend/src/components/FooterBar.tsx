import { Loader2, LogOut, Plus } from "lucide-react";
import type { BusyAction, PlatformKind } from "../lib/types.ts";

interface FooterBarProps {
  hasProfile: boolean;
  platform: PlatformKind;
  busy: BusyAction;
  onOpenAdd: () => void;
  onQuitClick: () => void;
}

export function FooterBar({
  hasProfile,
  platform,
  busy,
  onOpenAdd,
  onQuitClick,
}: FooterBarProps) {
  const isBusy = busy !== "idle";
  const isQuitting = busy === "quitting";
  const isWindows = platform === "windows";

  const itemClass = isWindows
    ? "h-[30px] gap-2.5 pl-3 pr-2 text-[12.5px] text-ink-secondary hover:text-ink"
    : "h-[25px] gap-2 px-2 text-[13px] font-normal text-ink";

  return (
    <footer className="footer-surface">
      {hasProfile && (
        <>
          <div className="popover-divider" />
          <div className="px-1.5 py-1">
            <button
              type="button"
              onClick={onOpenAdd}
              disabled={isBusy}
              className={`flex w-full items-center rounded-item text-left hover:bg-item-hover active:bg-item-press disabled:opacity-45 os-focus tactile-transition cursor-pointer ${itemClass}`}
            >
              {isWindows && <Plus className="h-3.5 w-3.5 shrink-0 opacity-80" />}
              <span>添加激活码…</span>
            </button>
          </div>
        </>
      )}

      <div className="popover-divider" />
      <div className="px-1.5 py-1">
        <button
          type="button"
          onClick={onQuitClick}
          disabled={isBusy}
          className={`flex w-full items-center rounded-item text-left hover:bg-item-hover active:bg-item-press disabled:opacity-45 os-focus tactile-transition cursor-pointer ${itemClass}`}
        >
          {isQuitting
            ? <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-ink-tertiary" />
            : isWindows
            ? <LogOut className="h-3.5 w-3.5 shrink-0 opacity-80" />
            : null}
          <span>{isQuitting ? "正在退出…" : "退出 CGW Desktop"}</span>
        </button>
      </div>
    </footer>
  );
}
