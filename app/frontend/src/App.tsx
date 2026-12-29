import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { AddProfileView } from "./components/AddProfileView.tsx";
import { AlertStack } from "./components/AlertStack.tsx";
import { ConfirmView } from "./components/ConfirmView.tsx";
import { FooterBar } from "./components/FooterBar.tsx";
import { HeaderBar } from "./components/HeaderBar.tsx";
import { ProfileList } from "./components/ProfileList.tsx";
import { UnenrolledView } from "./components/UnenrolledView.tsx";
import { gatewayBridge } from "./lib/bridge.ts";
import {
  type AppSnapshot,
  type BusyAction,
  EMPTY_SNAPSHOT,
  extractErrorMessage,
  getActiveProfile,
  getProfileDisplay,
} from "./lib/types.ts";

type ViewMode =
  | { kind: "main" }
  | { kind: "add" }
  | { kind: "confirm-quit" }
  | { kind: "confirm-remove"; profileId: string };

const MAIN_VIEW: ViewMode = { kind: "main" };
const READY_PAINT_FALLBACK_MS = 64;

export function App() {
  const [snapshot, setSnapshot] = useState<AppSnapshot>(
    () => gatewayBridge.initialSnapshot ?? EMPTY_SNAPSHOT,
  );
  const [busy, setBusy] = useState<BusyAction>(
    () => (gatewayBridge.initialSnapshot ? "idle" : "loading"),
  );
  const [pendingProfileId, setPendingProfileId] = useState("");
  const [localError, setLocalError] = useState("");
  const [enrollError, setEnrollError] = useState("");
  const [dismissedSnapshotError, setDismissedSnapshotError] = useState("");
  const [viewMode, setViewMode] = useState<ViewMode>(MAIN_VIEW);

  const headerRef = useRef<HTMLDivElement>(null);
  const mainContentRef = useRef<HTMLDivElement>(null);
  const footerRef = useRef<HTMLDivElement>(null);
  const subViewRef = useRef<HTMLDivElement>(null);
  const lastReportedHeightRef = useRef(0);
  const hasNotifiedReadyRef = useRef(false);
  const viewModeRef = useRef<ViewMode>(viewMode);
  const busyRef = useRef<BusyAction>(busy);
  const connectedRef = useRef<boolean>(snapshot.connected);

  viewModeRef.current = viewMode;
  busyRef.current = busy;
  connectedRef.current = snapshot.connected;

  const platform = gatewayBridge.platform;
  const isPreview = !gatewayBridge.isRuntimeAvailable;

  // Apply platform, preview, and live OS light/dark theme attributes synchronously before paint.
  useLayoutEffect(() => {
    const root = document.documentElement;
    root.setAttribute("data-platform", platform);

    const queryTheme = isPreview
      ? new URLSearchParams(globalThis.location.search).get("theme")
      : null;

    if (isPreview) {
      root.setAttribute("data-preview", "true");
    } else {
      root.removeAttribute("data-preview");
    }

    if (queryTheme === "dark" || queryTheme === "light") {
      root.setAttribute("data-theme", queryTheme);
      return;
    }

    const media = globalThis.matchMedia("(prefers-color-scheme: dark)");
    const syncTheme = () => {
      root.setAttribute("data-theme", media.matches ? "dark" : "light");
    };
    syncTheme();
    media.addEventListener("change", syncTheme);
    return () => {
      media.removeEventListener("change", syncTheme);
    };
  }, [platform, isPreview]);

  // Measure natural content height and coordinate initial cgw:ready + subsequent resizes.
  // While showing a confirmation sub-view, keep the existing window height stable unless
  // the confirmation needs more room — preventing visual height flicker on confirm/cancel.
  const isLoaded = busy !== "loading";
  useLayoutEffect(() => {
    if (!isLoaded || !gatewayBridge.isRuntimeAvailable) {
      return;
    }

    const measureHeight = (): number => {
      if (viewModeRef.current.kind === "main") {
        const headerEl = headerRef.current;
        const bodyEl = mainContentRef.current;
        const footerEl = footerRef.current;
        if (!headerEl || !bodyEl || !footerEl) {
          return 0;
        }
        return Math.ceil(
          headerEl.getBoundingClientRect().height +
            bodyEl.getBoundingClientRect().height +
            footerEl.getBoundingClientRect().height,
        );
      }
      const subEl = subViewRef.current;
      return subEl ? Math.ceil(subEl.getBoundingClientRect().height) : 0;
    };

    const emitReadyOnce = () => {
      if (hasNotifiedReadyRef.current) {
        return;
      }
      const h = measureHeight();
      if (h <= 0) {
        return;
      }
      hasNotifiedReadyRef.current = true;
      lastReportedHeightRef.current = h;
      gatewayBridge.notifyReady(h);
    };

    const reportResize = () => {
      if (!hasNotifiedReadyRef.current) {
        return;
      }
      const h = measureHeight();
      if (h <= 0 || h === lastReportedHeightRef.current) {
        return;
      }
      const mode = viewModeRef.current.kind;
      const isConfirm = mode === "confirm-quit" || mode === "confirm-remove";
      if (isConfirm && h < lastReportedHeightRef.current) {
        return;
      }
      lastReportedHeightRef.current = h;
      gatewayBridge.resizePopover(h);
    };

    let raf1 = 0;
    let raf2 = 0;
    let fallbackTimer: ReturnType<typeof globalThis.setTimeout> | null = null;

    if (!hasNotifiedReadyRef.current) {
      const completeReady = () => {
        if (raf1) {
          globalThis.cancelAnimationFrame(raf1);
          raf1 = 0;
        }
        if (raf2) {
          globalThis.cancelAnimationFrame(raf2);
          raf2 = 0;
        }
        if (fallbackTimer !== null) {
          globalThis.clearTimeout(fallbackTimer);
          fallbackTimer = null;
        }
        emitReadyOnce();
      };

      raf1 = globalThis.requestAnimationFrame(() => {
        raf1 = 0;
        raf2 = globalThis.requestAnimationFrame(() => {
          raf2 = 0;
          completeReady();
        });
      });
      fallbackTimer = globalThis.setTimeout(completeReady, READY_PAINT_FALLBACK_MS);
    } else {
      reportResize();
    }

    const observer = new ResizeObserver(() => {
      reportResize();
    });
    if (viewMode.kind === "main") {
      if (headerRef.current) observer.observe(headerRef.current);
      if (mainContentRef.current) observer.observe(mainContentRef.current);
      if (footerRef.current) observer.observe(footerRef.current);
    } else if (subViewRef.current) {
      observer.observe(subViewRef.current);
    }
    return () => {
      if (raf1) {
        globalThis.cancelAnimationFrame(raf1);
      }
      if (raf2) {
        globalThis.cancelAnimationFrame(raf2);
      }
      if (fallbackTimer !== null) {
        globalThis.clearTimeout(fallbackTimer);
      }
      observer.disconnect();
    };
  }, [isLoaded, viewMode.kind]);

  // Single coordinated Escape handler: unwinds any active sub-view back to main first,
  // and dismisses the popover on Escape from the main view.
  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") {
        return;
      }
      const mode = viewModeRef.current;
      const currentBusy = busyRef.current;
      if (mode.kind !== "main") {
        const isLocked = (mode.kind === "add" && currentBusy === "enrolling") ||
          (mode.kind === "confirm-quit" && currentBusy === "quitting") ||
          (mode.kind === "confirm-remove" && currentBusy === "removing");
        event.preventDefault();
        if (!isLocked) {
          setEnrollError("");
          setViewMode(MAIN_VIEW);
        }
        return;
      }
      if (!event.defaultPrevented && gatewayBridge.isRuntimeAvailable) {
        event.preventDefault();
        gatewayBridge.hidePopover();
      }
    };
    const handleBlur = () => {
      setEnrollError("");
      setViewMode(MAIN_VIEW);
    };

    globalThis.addEventListener("keydown", handleKeyDown);
    globalThis.addEventListener("blur", handleBlur);
    return () => {
      globalThis.removeEventListener("keydown", handleKeyDown);
      globalThis.removeEventListener("blur", handleBlur);
    };
  }, []);

  const handleQuit = useCallback(async () => {
    setBusy("quitting");
    setLocalError("");
    try {
      await gatewayBridge.quit();
    } catch (err: unknown) {
      setLocalError(extractErrorMessage(err));
      setViewMode(MAIN_VIEW);
    } finally {
      setBusy("idle");
    }
  }, []);

  // Subscribe to backend push updates and reconcile latest live status in background.
  useEffect(() => {
    let active = true;

    const unsubscribe = gatewayBridge.subscribeStatus((next) => {
      if (!active) {
        return;
      }
      setSnapshot(next);
    });
    const unsubscribeQuit = gatewayBridge.subscribeRequestQuit(() => {
      if (!active) {
        return;
      }
      if (connectedRef.current) {
        setViewMode({ kind: "confirm-quit" });
      } else {
        void handleQuit();
      }
    });

    gatewayBridge
      .status()
      .then((live) => {
        if (!active) {
          return;
        }
        setSnapshot(live);
        setBusy((curr) => (curr === "loading" ? "idle" : curr));
      })
      .catch((err: unknown) => {
        if (!active) {
          return;
        }
        setLocalError(extractErrorMessage(err));
        setBusy((curr) => (curr === "loading" ? "idle" : curr));
      });

    return () => {
      active = false;
      unsubscribe();
      unsubscribeQuit();
    };
  }, [handleQuit]);

  const runAction = useCallback(
    async (
      action: BusyAction,
      task: () => Promise<AppSnapshot>,
      profileId = "",
    ): Promise<boolean> => {
      setBusy(action);
      setPendingProfileId(profileId);
      setLocalError("");
      setDismissedSnapshotError("");
      try {
        const next = await task();
        setSnapshot(next);
        return true;
      } catch (err: unknown) {
        setLocalError(extractErrorMessage(err));
        return false;
      } finally {
        setBusy("idle");
        setPendingProfileId("");
      }
    },
    [],
  );

  const handleEnroll = useCallback(async (code: string): Promise<boolean> => {
    setBusy("enrolling");
    setEnrollError("");
    try {
      const next = await gatewayBridge.enroll(code);
      setSnapshot(next);
      setLocalError("");
      setDismissedSnapshotError("");
      setViewMode(MAIN_VIEW);
      return true;
    } catch (err: unknown) {
      setEnrollError(extractErrorMessage(err));
      return false;
    } finally {
      setBusy("idle");
    }
  }, []);

  const handleToggleConnection = useCallback(() => {
    if (snapshot.connected) {
      void runAction("disconnecting", () => gatewayBridge.disconnect());
    } else {
      void runAction("connecting", () => gatewayBridge.connect());
    }
  }, [runAction, snapshot.connected]);

  const handleSwitchProfile = useCallback(
    (profileId: string) => {
      setViewMode(MAIN_VIEW);
      void runAction("switching", () => gatewayBridge.switchProfile(profileId), profileId);
    },
    [runAction],
  );

  const handleRemoveProfile = useCallback(
    async (profileId: string) => {
      const ok = await runAction(
        "removing",
        () => gatewayBridge.removeProfile(profileId),
        profileId,
      );
      if (ok) {
        setViewMode(MAIN_VIEW);
      }
    },
    [runAction],
  );

  const handleRestore = useCallback(async () => {
    await runAction("restoring", () => gatewayBridge.restore());
  }, [runAction]);

  const handleQuitClick = useCallback(() => {
    if (snapshot.connected) {
      setViewMode({ kind: "confirm-quit" });
      return;
    }
    void handleQuit();
  }, [handleQuit, snapshot.connected]);

  const visibleSnapshotError = snapshot.lastError && snapshot.lastError !== dismissedSnapshotError
    ? snapshot.lastError
    : "";
  const effectiveError = localError || visibleSnapshotError;

  const handleDismissError = () => {
    if (localError) {
      setLocalError("");
    }
    if (snapshot.lastError) {
      setDismissedSnapshotError(snapshot.lastError);
    }
  };

  const activeProfile = getActiveProfile(snapshot);
  const showDirtyConfig = snapshot.configDirty && !snapshot.connected;
  const removeTarget = viewMode.kind === "confirm-remove"
    ? snapshot.profiles.find((p) => p.id === viewMode.profileId)
    : undefined;

  const renderContent = () => {
    if (viewMode.kind === "confirm-quit") {
      return (
        <ConfirmView
          title="确认退出 CGW Desktop？"
          message="退出后将断开当前网关连接，并自动还原本地 Claude 配置。"
          confirmLabel="退出"
          busyLabel="退出中…"
          showBrandIcon
          isConnectedIcon={snapshot.connected}
          isBusy={busy === "quitting"}
          onCancel={() => setViewMode(MAIN_VIEW)}
          onConfirm={() => {
            void handleQuit();
          }}
        />
      );
    }

    if (viewMode.kind === "confirm-remove" && removeTarget) {
      const display = getProfileDisplay(removeTarget);
      const isRemovingActive = removeTarget.id === activeProfile?.id && snapshot.connected;
      return (
        <ConfirmView
          title={`移除「${display.title}」？`}
          message={isRemovingActive
            ? "移除后将清除本机凭证并断开当前连接，如需继续使用请重新输入激活码。"
            : "移除后将清除本机凭证，如需继续使用请重新输入激活码。"}
          confirmLabel="移除"
          busyLabel="移除中…"
          isBusy={busy === "removing"}
          onCancel={() => setViewMode(MAIN_VIEW)}
          onConfirm={() => {
            void handleRemoveProfile(removeTarget.id);
          }}
        />
      );
    }

    if (viewMode.kind === "add") {
      return (
        <AddProfileView
          isSubmitting={busy === "enrolling"}
          errorMessage={enrollError}
          onClearError={() => setEnrollError("")}
          onBack={() => {
            setEnrollError("");
            setViewMode(MAIN_VIEW);
          }}
          onSubmit={handleEnroll}
        />
      );
    }

    return (
      <>
        <div ref={headerRef} className="shrink-0">
          <HeaderBar
            connected={snapshot.connected}
            hasProfile={Boolean(activeProfile)}
            busy={busy}
            onToggleConnection={handleToggleConnection}
          />
          <div className="popover-divider" />
        </div>

        <main className="min-h-0 flex-1 overflow-y-auto tray-scroll">
          <div ref={mainContentRef}>
            {busy === "loading"
              ? (
                <div className="space-y-2 p-3.5" aria-busy="true">
                  <div className="h-4 w-16 rounded bg-item-hover animate-pulse" />
                  <div className="h-11 rounded-item bg-item-hover animate-pulse" />
                </div>
              )
              : (
                <>
                  <AlertStack
                    errorMessage={effectiveError}
                    onDismissError={handleDismissError}
                    showDirtyConfig={showDirtyConfig}
                    isRestoring={busy === "restoring"}
                    onRestoreConfig={() => {
                      void handleRestore();
                    }}
                    hasMacKeychainCreds={snapshot.hasMacKeychainCreds}
                    keychainNote={snapshot.keychainNote}
                  />

                  {activeProfile
                    ? (
                      <ProfileList
                        profiles={snapshot.profiles}
                        activeProfileId={activeProfile.id}
                        connected={snapshot.connected}
                        platform={platform}
                        busy={busy}
                        pendingProfileId={pendingProfileId}
                        onRequestRemove={(profileId) => {
                          setViewMode({ kind: "confirm-remove", profileId });
                        }}
                        onSelectProfile={handleSwitchProfile}
                      />
                    )
                    : (
                      <UnenrolledView
                        isEnrolling={busy === "enrolling"}
                        errorMessage={enrollError}
                        onClearError={() => setEnrollError("")}
                        onEnrollCode={handleEnroll}
                      />
                    )}
                </>
              )}
          </div>
        </main>

        <div ref={footerRef} className="shrink-0">
          <FooterBar
            hasProfile={Boolean(activeProfile)}
            platform={platform}
            busy={busy}
            onOpenAdd={() => {
              setEnrollError("");
              setViewMode({ kind: "add" });
            }}
            onQuitClick={handleQuitClick}
          />
        </div>
      </>
    );
  };

  const isMainView = viewMode.kind === "main";
  const isConfirmView = viewMode.kind === "confirm-quit" || viewMode.kind === "confirm-remove";
  const popoverCard = (
    <div
      className={`popover-shell flex w-full flex-col overflow-hidden text-ink ${
        isPreview ? "max-w-[296px] max-h-[540px]" : "h-full"
      }`}
    >
      {isMainView
        ? renderContent()
        : (
          <div ref={subViewRef} className={`flex flex-col ${isConfirmView ? "flex-1" : ""}`}>
            {renderContent()}
          </div>
        )}
    </div>
  );

  if (isPreview) {
    const isDarkTheme = new URLSearchParams(globalThis.location.search).get("theme") === "dark";
    const stageBg = platform === "windows"
      ? isDarkTheme
        ? "bg-[radial-gradient(ellipse_at_top_right,#1e3a5f_0%,#0f172a_55%,#090d16_100%)]"
        : "bg-[radial-gradient(ellipse_at_top_right,#c7e0f4_0%,#dcebf8_52%,#eff6fc_100%)]"
      : isDarkTheme
      ? "bg-[radial-gradient(ellipse_at_top,#312e81_0%,#1e1b4b_45%,#0c0a18_100%)]"
      : "bg-[radial-gradient(ellipse_at_top,#e0e7ff_0%,#f1f5f9_50%,#e2e8f0_100%)]";

    return (
      <div className={`flex min-h-screen w-full items-start justify-center p-10 ${stageBg}`}>
        {popoverCard}
      </div>
    );
  }

  return popoverCard;
}

export default App;
