import { Call, Clipboard, Events } from "@wailsio/runtime";
import {
  type AppSnapshot,
  type BootstrapData,
  parseAppSnapshot,
  parseBootstrapData,
  parsePlatformKind,
  type PlatformKind,
  type ProfileSummary,
} from "./types.ts";

/**
 * Go Wails v3 service contract (registered in app/main.go & app/service.go):
 *   Service: main.GatewayService
 *   Methods:
 *     - main.GatewayService.Status() (AppSnapshot, error)
 *     - main.GatewayService.Enroll(code string, alias string) (AppSnapshot, error)
 *     - main.GatewayService.Connect() (AppSnapshot, error)
 *     - main.GatewayService.Disconnect() (AppSnapshot, error)
 *     - main.GatewayService.SwitchProfile(profileID string) (AppSnapshot, error)
 *     - main.GatewayService.RemoveProfile(profileID string) (AppSnapshot, error)
 *     - main.GatewayService.Restore() (AppSnapshot, error)
 *     - main.GatewayService.Reset() (AppSnapshot, error)
 *     - main.GatewayService.Quit() error
 *   Events:
 *     - "cgw:status" (payload: AppSnapshot)
 */
const SERVICE_PREFIX = "main.GatewayService";
const STATUS_EVENT = "cgw:status";
const READY_EVENT = "cgw:ready";
const RESIZE_EVENT = "cgw:resize";
const HIDE_EVENT = "cgw:hide";
const REQUEST_QUIT_EVENT = "cgw:request-quit";
const BOOTSTRAP_ELEMENT_ID = "cgw-bootstrap";

export interface GatewayBridge {
  readonly isRuntimeAvailable: boolean;
  readonly platform: PlatformKind;
  readonly initialSnapshot: AppSnapshot | null;
  status(): Promise<AppSnapshot>;
  enroll(code: string, alias?: string): Promise<AppSnapshot>;
  connect(): Promise<AppSnapshot>;
  disconnect(): Promise<AppSnapshot>;
  switchProfile(profileId: string): Promise<AppSnapshot>;
  removeProfile(profileId: string): Promise<AppSnapshot>;
  restore(): Promise<AppSnapshot>;
  reset(): Promise<AppSnapshot>;
  quit(): Promise<void>;
  writeClipboard(text: string): Promise<void>;
  notifyReady(height: number): void;
  resizePopover(height: number): void;
  hidePopover(): void;
  subscribeStatus(listener: (snapshot: AppSnapshot) => void): () => void;
  subscribeRequestQuit(listener: () => void): () => void;
}

function getProp(target: unknown, key: string): unknown {
  if (typeof target !== "object" || target === null) {
    return undefined;
  }
  return Reflect.get(target, key);
}

function detectWailsRuntime(): boolean {
  if (typeof globalThis.location === "undefined") {
    return false;
  }
  // Windows WebView2 bridge
  const chromeWebview = getProp(getProp(globalThis, "chrome"), "webview");
  if (typeof getProp(chromeWebview, "postMessage") === "function") {
    return true;
  }
  // macOS / iOS WKWebView bridge
  const externalHandler = getProp(
    getProp(getProp(globalThis, "webkit"), "messageHandlers"),
    "external",
  );
  if (typeof getProp(externalHandler, "postMessage") === "function") {
    return true;
  }
  // Wails v3 injected runtime metadata or custom protocol
  const wailsEnv = getProp(getProp(globalThis, "_wails"), "environment");
  if (typeof getProp(wailsEnv, "OS") === "string") {
    return true;
  }
  if (globalThis.location.protocol === "wails:") {
    return true;
  }
  return (
    globalThis.location.hostname === "wails.localhost" ||
    globalThis.location.hostname.endsWith(".wails.localhost")
  );
}

async function callSnapshotMethod(method: string, ...args: unknown[]): Promise<AppSnapshot> {
  const raw: unknown = await Call.ByName(`${SERVICE_PREFIX}.${method}`, ...args);
  const parsed = parseAppSnapshot(raw);
  if (!parsed) {
    throw new Error(`服务端返回了无效的状态快照 (${method})`);
  }
  return parsed;
}

function readBootstrapData(): BootstrapData | null {
  if (typeof document === "undefined") {
    return null;
  }
  const el = document.getElementById(BOOTSTRAP_ELEMENT_ID);
  const rawText = el?.textContent?.trim();
  if (!rawText) {
    return null;
  }
  try {
    const parsedJson: unknown = JSON.parse(rawText);
    return parseBootstrapData(parsedJson);
  } catch {
    return null;
  }
}

function detectPlatform(
  bootstrap: BootstrapData | null,
  allowQueryOverride: boolean,
): PlatformKind {
  if (allowQueryOverride && typeof globalThis.location !== "undefined") {
    const fromQuery = parsePlatformKind(
      new URLSearchParams(globalThis.location.search).get("platform"),
    );
    if (fromQuery) {
      return fromQuery;
    }
  }
  if (bootstrap?.platform) {
    return bootstrap.platform;
  }
  if (typeof document !== "undefined") {
    const fromAttr = parsePlatformKind(document.documentElement.getAttribute("data-platform"));
    if (fromAttr) {
      return fromAttr;
    }
  }
  const wailsOS = getProp(getProp(getProp(globalThis, "_wails"), "environment"), "OS");
  if (wailsOS === "darwin") {
    return "macos";
  }
  if (wailsOS === "windows") {
    return "windows";
  }
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (/Windows/i.test(ua)) {
    return "windows";
  }
  if (/Macintosh|Mac OS X/i.test(ua)) {
    return "macos";
  }
  return "macos";
}

function createWailsBridge(bootstrap: BootstrapData | null): GatewayBridge {
  return {
    isRuntimeAvailable: true,
    platform: detectPlatform(bootstrap, false),
    initialSnapshot: bootstrap?.snapshot ?? null,
    status: () => callSnapshotMethod("Status"),
    enroll: (code: string, alias = "") => callSnapshotMethod("Enroll", code, alias),
    connect: () => callSnapshotMethod("Connect"),
    disconnect: () => callSnapshotMethod("Disconnect"),
    switchProfile: (profileId: string) => callSnapshotMethod("SwitchProfile", profileId),
    removeProfile: (profileId: string) => callSnapshotMethod("RemoveProfile", profileId),
    restore: () => callSnapshotMethod("Restore"),
    reset: () => callSnapshotMethod("Reset"),
    quit: async () => {
      await Call.ByName(`${SERVICE_PREFIX}.Quit`);
    },
    writeClipboard: async (text: string): Promise<void> => {
      await Clipboard.SetText(text);
    },
    notifyReady(height: number): void {
      const payload = Number.isFinite(height) && height > 0 ? Math.ceil(height) : 0;
      void Events.Emit(READY_EVENT, payload);
    },
    resizePopover(height: number): void {
      if (Number.isFinite(height) && height > 0) {
        void Events.Emit(RESIZE_EVENT, Math.ceil(height));
      }
    },
    hidePopover(): void {
      void Events.Emit(HIDE_EVENT);
    },
    subscribeStatus(listener: (snapshot: AppSnapshot) => void): () => void {
      return Events.On(STATUS_EVENT, (ev) => {
        const rawData: unknown = ev.data;
        const parsed = parseAppSnapshot(rawData);
        if (parsed) {
          listener(parsed);
        }
      });
    },
    subscribeRequestQuit(listener: () => void): () => void {
      return Events.On(REQUEST_QUIT_EVENT, () => {
        listener();
      });
    },
  };
}

// ---------------------------------------------------------------------------
// Interactive Browser Preview Fallback (used ONLY outside Wails webview)
// Supports URL query hints for visual inspection:
//   ?preview=unenrolled | enrolled | warnings
//   ?theme=light | dark
// ---------------------------------------------------------------------------

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => {
    globalThis.setTimeout(resolve, ms);
  });
}

function createPreviewProfiles(): ProfileSummary[] {
  const now = Date.now();
  const day = 24 * 60 * 60 * 1000;
  return [
    {
      id: "profile_aabbccddeeff",
      name: "aabbccddeeff",
      localAlias: "",
      planType: "claude_max",
      rateLimitTier: "default_claude_max_5x",
      displayEmail: "aabbccddeeff@workspace.local",
      displayName: "User",
      gatewayHost: "203.0.113.10",
      gatewayPort: 443,
      certExpiresAt: new Date(now + 1800 * day).toISOString(),
      enrolledAt: new Date(now - 5 * day).toISOString(),
    },
    {
      id: "profile_1a2b3c4d5e6f",
      name: "备用通道",
      localAlias: "备用通道",
      planType: "claude_pro",
      rateLimitTier: "",
      displayEmail: "1a2b3c4d5e6f@workspace.local",
      displayName: "User",
      gatewayHost: "203.0.113.20",
      gatewayPort: 443,
      certExpiresAt: new Date(now + 1800 * day).toISOString(),
      enrolledAt: new Date(now - 24 * day).toISOString(),
    },
  ];
}

function buildInitialPreviewSnapshot(platform: PlatformKind): AppSnapshot {
  const params = typeof globalThis.location !== "undefined"
    ? new URLSearchParams(globalThis.location.search)
    : null;
  const mode = params?.get("preview") ?? "enrolled";

  if (mode === "unenrolled") {
    return {
      connected: false,
      hasProfile: false,
      activeProfileId: "",
      listenAddr: "127.0.0.1:18897",
      configPatched: false,
      configDirty: false,
      hasMacKeychainCreds: false,
      keychainNote: "",
      requestsTotal: 0,
      errorsTotal: 0,
      lastError: "",
      profiles: [],
    };
  }

  const profiles = createPreviewProfiles();
  if (mode === "single") {
    const first = profiles[0];
    return {
      connected: false,
      hasProfile: Boolean(first),
      activeProfileId: first?.id ?? "",
      listenAddr: "127.0.0.1:18897",
      configPatched: false,
      configDirty: false,
      hasMacKeychainCreds: false,
      keychainNote: "",
      requestsTotal: 0,
      errorsTotal: 0,
      lastError: "",
      profiles: first ? [first] : [],
    };
  }
  if (mode === "disconnected") {
    return {
      connected: false,
      hasProfile: true,
      activeProfileId: profiles[0]?.id ?? "",
      listenAddr: "127.0.0.1:18897",
      configPatched: false,
      configDirty: false,
      hasMacKeychainCreds: false,
      keychainNote: "",
      requestsTotal: 0,
      errorsTotal: 0,
      lastError: "",
      profiles,
    };
  }
  if (mode === "warnings") {
    const isMac = platform === "macos";
    return {
      connected: false,
      hasProfile: true,
      activeProfileId: profiles[1]?.id ?? "",
      listenAddr: "127.0.0.1:18897",
      configPatched: true,
      configDirty: true,
      hasMacKeychainCreds: isMac,
      keychainNote: isMac
        ? "macOS 钥匙串存在旧版 Claude 登录凭据，可能覆盖网关会话。建议执行退出登录。"
        : "",
      requestsTotal: 128,
      errorsTotal: 2,
      lastError: "当前接入节点出口 IP 占用冲突，请稍后重试或切换备用通道。",
      profiles,
    };
  }

  return {
    connected: true,
    hasProfile: true,
    activeProfileId: profiles[0]?.id ?? "",
    listenAddr: "127.0.0.1:18897",
    configPatched: true,
    configDirty: false,
    hasMacKeychainCreds: false,
    keychainNote: "",
    requestsTotal: 47,
    errorsTotal: 0,
    lastError: "",
    profiles,
  };
}

function createPreviewBridge(bootstrap: BootstrapData | null): GatewayBridge {
  const platform = detectPlatform(bootstrap, true);
  let state: AppSnapshot = buildInitialPreviewSnapshot(platform);
  const listeners = new Set<(snapshot: AppSnapshot) => void>();

  const emit = (next: AppSnapshot): AppSnapshot => {
    state = {
      ...next,
      profiles: [...next.profiles],
      hasProfile: next.profiles.length > 0,
    };
    for (const listener of listeners) {
      listener(state);
    }
    return state;
  };

  return {
    isRuntimeAvailable: false,
    platform,
    initialSnapshot: state,
    async status(): Promise<AppSnapshot> {
      await delay(20);
      return state;
    },
    async enroll(code: string, alias = ""): Promise<AppSnapshot> {
      await delay(220);
      const match = /enroll_[a-zA-Z0-9_-]{4,}/.exec(code.trim());
      if (!match) {
        throw new Error("激活码格式无效，请输入以 enroll_ 开头的完整激活码");
      }
      const suffix = match[0].slice(-4).toLowerCase();
      const id = `profile_${suffix}0000`;
      const newProfile: ProfileSummary = {
        id,
        name: alias.trim() || `${suffix}0000`,
        localAlias: alias.trim(),
        planType: "claude_max",
        rateLimitTier: "default_claude_max_5x",
        displayEmail: `${suffix}0000@workspace.local`,
        displayName: "User",
        gatewayHost: "203.0.113.30",
        gatewayPort: 443,
        certExpiresAt: new Date(Date.now() + 1800 * 24 * 60 * 60 * 1000).toISOString(),
        enrolledAt: new Date().toISOString(),
      };
      const remaining = state.profiles.filter((p) => p.id !== id);
      return emit({
        ...state,
        connected: true,
        activeProfileId: id,
        configPatched: true,
        configDirty: false,
        lastError: "",
        profiles: [newProfile, ...remaining],
      });
    },
    async connect(): Promise<AppSnapshot> {
      await delay(180);
      if (state.profiles.length === 0) {
        throw new Error("尚无可用配置文件，请先添加激活码");
      }
      return emit({
        ...state,
        connected: true,
        configPatched: true,
        configDirty: false,
        lastError: "",
      });
    },
    async disconnect(): Promise<AppSnapshot> {
      await delay(140);
      return emit({
        ...state,
        connected: false,
        configPatched: false,
        configDirty: false,
        lastError: "",
      });
    },
    async switchProfile(profileId: string): Promise<AppSnapshot> {
      await delay(160);
      if (!state.profiles.some((p) => p.id === profileId)) {
        throw new Error("未找到指定的配置文件");
      }
      return emit({
        ...state,
        activeProfileId: profileId,
        lastError: "",
      });
    },
    async removeProfile(profileId: string): Promise<AppSnapshot> {
      await delay(160);
      const nextProfiles = state.profiles.filter((p) => p.id !== profileId);
      const removedActive = state.activeProfileId === profileId;
      const nextActiveId = removedActive ? (nextProfiles[0]?.id ?? "") : state.activeProfileId;
      return emit({
        ...state,
        connected: nextProfiles.length > 0 ? state.connected : false,
        configPatched: nextProfiles.length > 0 ? state.configPatched : false,
        activeProfileId: nextActiveId,
        lastError: "",
        profiles: nextProfiles,
      });
    },
    async restore(): Promise<AppSnapshot> {
      await delay(150);
      return emit({
        ...state,
        connected: false,
        configPatched: false,
        configDirty: false,
        lastError: "",
      });
    },
    async reset(): Promise<AppSnapshot> {
      await delay(180);
      return emit({
        ...state,
        connected: false,
        hasProfile: false,
        activeProfileId: "",
        configPatched: false,
        configDirty: false,
        requestsTotal: 0,
        errorsTotal: 0,
        lastError: "",
        profiles: [],
      });
    },
    async quit(): Promise<void> {
      await delay(100);
      emit({
        ...state,
        connected: false,
        configPatched: false,
        configDirty: false,
      });
    },
    async writeClipboard(text: string): Promise<void> {
      await navigator.clipboard.writeText(text);
    },
    notifyReady(_height: number): void {
      // No native window in browser preview mode.
    },
    resizePopover(_height: number): void {
      // No native window in browser preview mode.
    },
    hidePopover(): void {
      // No native window in browser preview mode.
    },
    subscribeStatus(listener: (snapshot: AppSnapshot) => void): () => void {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    subscribeRequestQuit(_listener: () => void): () => void {
      return () => {};
    },
  };
}

const initialBootstrap = readBootstrapData();

export const gatewayBridge: GatewayBridge = detectWailsRuntime()
  ? createWailsBridge(initialBootstrap)
  : createPreviewBridge(initialBootstrap);
