import { Check, Loader2, Trash2 } from "lucide-react";
import {
  type BusyAction,
  getProfileDisplay,
  type PlatformKind,
  type ProfileSummary,
} from "../lib/types.ts";

interface ProfileListProps {
  profiles: ProfileSummary[];
  activeProfileId: string;
  connected: boolean;
  platform: PlatformKind;
  busy: BusyAction;
  pendingProfileId: string;
  onRequestRemove: (profileId: string) => void;
  onSelectProfile: (profileId: string) => void;
}

export function ProfileList({
  profiles,
  activeProfileId,
  connected,
  platform,
  busy,
  pendingProfileId,
  onRequestRemove,
  onSelectProfile,
}: ProfileListProps) {
  const isGlobalBusy = busy !== "idle";
  const isWindows = platform === "windows";
  const showMacCheck = !isWindows && profiles.length > 1;

  return (
    <section aria-label="账号列表" className="py-1.5">
      <div className="tray-scroll max-h-[224px] space-y-[2px] overflow-y-auto px-1.5">
        {profiles.map((profile) => {
          const isActive = profile.id === activeProfileId;
          const isSwitchingThis = busy === "switching" && pendingProfileId === profile.id;
          const isRemovingThis = busy === "removing" && pendingProfileId === profile.id;
          const isBusyThis = isSwitchingThis || isRemovingThis;

          const { title, badge, subtitle, isMonoSubtitle } = getProfileDisplay(profile);

          const rowSurfaceClass = isWindows && isActive
            ? "bg-item-active hover:bg-item-hover"
            : "hover:bg-item-hover";

          return (
            <div
              key={profile.id}
              className={`group relative flex items-center rounded-item tactile-transition ${rowSurfaceClass}`}
            >
              {isWindows && isActive && (
                <span
                  aria-hidden="true"
                  className={`pointer-events-none absolute left-[2px] top-1/2 h-4 w-[3px] -translate-y-1/2 rounded-full tactile-transition ${
                    connected ? "bg-accent" : "bg-ink-tertiary"
                  }`}
                />
              )}

              <button
                type="button"
                onClick={() => {
                  if (!isActive) {
                    onSelectProfile(profile.id);
                  }
                }}
                disabled={isGlobalBusy}
                aria-current={isActive ? "true" : undefined}
                className={`flex min-w-0 flex-1 items-center rounded-item py-[6px] pr-9 text-left disabled:opacity-55 os-focus tactile-transition ${
                  isWindows ? "pl-3" : "pl-2"
                } ${isActive ? "cursor-default" : "active:bg-item-press cursor-pointer"}`}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span
                      title={title}
                      className={`truncate text-[13px] leading-[17px] ${
                        isActive ? "font-medium text-ink" : "font-normal text-ink"
                      }`}
                    >
                      {title}
                    </span>
                    {badge && (
                      <span className="shrink-0 rounded-[4px] bg-badge-fill px-1.5 py-[1px] text-[10px] font-medium leading-[13px] text-ink-secondary">
                        {badge}
                      </span>
                    )}
                  </div>
                  {subtitle && (
                    <p
                      title={subtitle}
                      className={`mt-[1px] truncate leading-[14px] ${
                        isMonoSubtitle
                          ? "font-mono text-[10.5px] tracking-[0.01em] text-ink-tertiary"
                          : "text-[11px] text-ink-secondary"
                      }`}
                    >
                      {subtitle}
                    </p>
                  )}
                </div>
              </button>

              {isBusyThis
                ? (
                  <span
                    aria-hidden="true"
                    className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 inline-flex h-6 w-6 items-center justify-center"
                  >
                    <Loader2 className="h-3.5 w-3.5 animate-spin text-ink-tertiary" />
                  </span>
                )
                : (
                  <>
                    {showMacCheck && isActive && (
                      <span
                        aria-hidden="true"
                        className="pointer-events-none absolute right-2 top-1/2 -translate-y-1/2 inline-flex h-6 w-6 items-center justify-center opacity-100 group-hover:opacity-0 group-focus-within:opacity-0 tactile-transition"
                      >
                        <Check
                          className={`h-3.5 w-3.5 ${
                            connected ? "text-accent" : "text-ink-secondary"
                          }`}
                          strokeWidth={2.25}
                        />
                      </span>
                    )}

                    <button
                      type="button"
                      onClick={() => onRequestRemove(profile.id)}
                      disabled={isGlobalBusy}
                      aria-label={`移除配置 ${title}`}
                      title="移除此配置"
                      className="absolute right-2 top-1/2 -translate-y-1/2 inline-flex h-6 w-6 items-center justify-center rounded-pill text-ink-tertiary opacity-0 pointer-events-none group-hover:opacity-100 group-hover:pointer-events-auto group-focus-within:opacity-100 group-focus-within:pointer-events-auto focus-visible:opacity-100 focus-visible:pointer-events-auto hover:bg-signal-danger-surface hover:text-signal-danger active:scale-[0.95] disabled:pointer-events-none os-focus tactile-transition cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </>
                )}
            </div>
          );
        })}
      </div>
    </section>
  );
}
