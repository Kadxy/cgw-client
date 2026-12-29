import { Loader2 } from "lucide-react";
import { PortalMark } from "./PortalMark.tsx";

interface ConfirmViewProps {
  title: string;
  message: string;
  confirmLabel: string;
  busyLabel: string;
  showBrandIcon?: boolean;
  isConnectedIcon?: boolean;
  isBusy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}

export function ConfirmView({
  title,
  message,
  confirmLabel,
  busyLabel,
  showBrandIcon = false,
  isConnectedIcon = false,
  isBusy,
  onCancel,
  onConfirm,
}: ConfirmViewProps) {
  return (
    <section
      role="alertdialog"
      aria-label={title}
      className="flex min-h-[168px] flex-1 flex-col justify-between px-3.5 pt-3 pb-3.5"
    >
      <div className="space-y-2">
        {showBrandIcon && (
          <div className="flex items-center gap-2.5">
            <PortalMark connected={isConnectedIcon} size={26} />
            <h2 className="text-[13.5px] font-semibold leading-snug tracking-[-0.015em] text-ink">
              {title}
            </h2>
          </div>
        )}
        {!showBrandIcon && (
          <h2 className="text-[13.5px] font-semibold leading-snug tracking-[-0.015em] text-ink break-words">
            {title}
          </h2>
        )}
        <p className="text-[12px] leading-[17px] text-ink-secondary">
          {message}
        </p>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-2">
        <button
          type="button"
          autoFocus
          onClick={onCancel}
          disabled={isBusy}
          className="os-btn-secondary inline-flex h-[28px] items-center justify-center px-3 text-[12.5px] font-medium active:scale-[0.98] disabled:opacity-45 os-focus tactile-transition cursor-pointer"
        >
          取消
        </button>
        <button
          type="button"
          onClick={onConfirm}
          disabled={isBusy}
          className="inline-flex h-[28px] items-center justify-center gap-1.5 rounded-pill bg-signal-danger-fill px-3 text-[12.5px] font-medium text-white hover:opacity-90 active:scale-[0.98] disabled:opacity-50 os-focus tactile-transition cursor-pointer"
        >
          {isBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
          <span>{isBusy ? busyLabel : confirmLabel}</span>
        </button>
      </div>
    </section>
  );
}
