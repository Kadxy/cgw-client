export type PlatformKind = "macos" | "windows" | "linux";

export interface BootstrapData {
  platform: PlatformKind;
  snapshot: AppSnapshot | null;
}

export interface ProfileSummary {
  id: string;
  name: string;
  localAlias: string;
  planType: string;
  rateLimitTier: string;
  displayEmail: string;
  displayName: string;
  gatewayHost: string;
  gatewayPort: number;
  certExpiresAt: string;
  enrolledAt: string;
}

export interface ProfileDisplay {
  title: string;
  badge: string;
  subtitle: string;
  isMonoSubtitle: boolean;
}

export interface AppSnapshot {
  connected: boolean;
  hasProfile: boolean;
  activeProfileId: string;
  listenAddr: string;
  configPatched: boolean;
  configDirty: boolean;
  hasMacKeychainCreds: boolean;
  keychainNote: string;
  requestsTotal: number;
  errorsTotal: number;
  lastError: string;
  profiles: ProfileSummary[];
}

export type BusyAction =
  | "idle"
  | "loading"
  | "enrolling"
  | "connecting"
  | "disconnecting"
  | "switching"
  | "removing"
  | "restoring"
  | "quitting";

export const EMPTY_SNAPSHOT: AppSnapshot = {
  connected: false,
  hasProfile: false,
  activeProfileId: "",
  listenAddr: "",
  configPatched: false,
  configDirty: false,
  hasMacKeychainCreds: false,
  keychainNote: "",
  requestsTotal: 0,
  errorsTotal: 0,
  lastError: "",
  profiles: [],
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readString(record: Record<string, unknown>, key: string): string {
  const val = record[key];
  return typeof val === "string" ? val : "";
}

function readNumber(record: Record<string, unknown>, key: string): number {
  const val = record[key];
  return typeof val === "number" && Number.isFinite(val) ? val : 0;
}

function readBoolean(record: Record<string, unknown>, key: string): boolean {
  const val = record[key];
  return typeof val === "boolean" ? val : false;
}

function parseProfileSummary(input: unknown): ProfileSummary | null {
  if (!isRecord(input)) {
    return null;
  }
  const id = readString(input, "id");
  if (!id) {
    return null;
  }
  return {
    id,
    name: readString(input, "name"),
    localAlias: readString(input, "localAlias"),
    planType: readString(input, "planType"),
    rateLimitTier: readString(input, "rateLimitTier"),
    displayEmail: readString(input, "displayEmail"),
    displayName: readString(input, "displayName"),
    gatewayHost: readString(input, "gatewayHost"),
    gatewayPort: readNumber(input, "gatewayPort"),
    certExpiresAt: readString(input, "certExpiresAt"),
    enrolledAt: readString(input, "enrolledAt"),
  };
}

export function parsePlatformKind(input: unknown): PlatformKind | null {
  if (input === "macos" || input === "windows" || input === "linux") {
    return input;
  }
  return null;
}

export function parseBootstrapData(input: unknown): BootstrapData | null {
  if (!isRecord(input)) {
    return null;
  }
  const platform = parsePlatformKind(input["platform"]);
  if (!platform) {
    return null;
  }
  const snapshot = parseAppSnapshot(input["snapshot"]);
  return { platform, snapshot };
}

export function parseAppSnapshot(input: unknown): AppSnapshot | null {
  if (!isRecord(input)) {
    return null;
  }
  const rawProfiles = input["profiles"];
  const profiles: ProfileSummary[] = [];
  if (Array.isArray(rawProfiles)) {
    for (const item of rawProfiles) {
      const parsed = parseProfileSummary(item);
      if (parsed) {
        profiles.push(parsed);
      }
    }
  }
  return {
    connected: readBoolean(input, "connected"),
    hasProfile: readBoolean(input, "hasProfile") || profiles.length > 0,
    activeProfileId: readString(input, "activeProfileId"),
    listenAddr: readString(input, "listenAddr"),
    configPatched: readBoolean(input, "configPatched"),
    configDirty: readBoolean(input, "configDirty"),
    hasMacKeychainCreds: readBoolean(input, "hasMacKeychainCreds"),
    keychainNote: readString(input, "keychainNote"),
    requestsTotal: readNumber(input, "requestsTotal"),
    errorsTotal: readNumber(input, "errorsTotal"),
    lastError: readString(input, "lastError"),
    profiles,
  };
}

export function getActiveProfile(snapshot: AppSnapshot): ProfileSummary | undefined {
  if (snapshot.profiles.length === 0) {
    return undefined;
  }
  if (snapshot.activeProfileId) {
    const matched = snapshot.profiles.find((p) => p.id === snapshot.activeProfileId);
    if (matched) {
      return matched;
    }
  }
  return snapshot.profiles[0];
}

const MASKED_EMAIL_SUFFIX = "@workspace.local";

function isMaskedEmail(email: string): boolean {
  return email.trim().toLowerCase().endsWith(MASKED_EMAIL_SUFFIX);
}

function getShortProfileId(id: string): string {
  const trimmed = id.trim();
  return trimmed.startsWith("profile_") ? trimmed.slice("profile_".length) : trimmed;
}

export function formatPlanLabel(planType: string, rateLimitTier = ""): string {
  const combined = `${planType.trim()} ${rateLimitTier.trim()}`.toLowerCase();
  if (!combined.trim()) {
    return "";
  }
  if (combined.includes("max_20") || combined.includes("max20")) {
    return "Max 20x";
  }
  if (combined.includes("max_5") || combined.includes("max5")) {
    return "Max 5x";
  }
  if (combined.includes("max") || combined.includes("ultra")) {
    return "Max";
  }
  if (combined.includes("pro")) {
    return "Pro";
  }
  if (combined.includes("team")) {
    return "Team";
  }
  if (combined.includes("enterprise")) {
    return "Enterprise";
  }
  return "";
}

export function getProfileDisplay(profile: ProfileSummary): ProfileDisplay {
  const alias = profile.localAlias.trim();
  const rawEmail = profile.displayEmail.trim();
  const realEmail = rawEmail && !isMaskedEmail(rawEmail) ? rawEmail : "";
  const shortId = getShortProfileId(profile.id);
  const plan = formatPlanLabel(profile.planType, profile.rateLimitTier);

  if (alias) {
    return {
      title: alias,
      badge: plan,
      subtitle: realEmail || shortId,
      isMonoSubtitle: !realEmail,
    };
  }
  if (realEmail) {
    return {
      title: realEmail,
      badge: plan,
      subtitle: shortId,
      isMonoSubtitle: true,
    };
  }
  return {
    title: plan ? `Claude ${plan}` : "Claude 账号",
    badge: "",
    subtitle: shortId,
    isMonoSubtitle: true,
  };
}

export function extractErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return err.message.trim() || "操作失败，请稍后重试";
  }
  if (typeof err === "string") {
    return err.trim() || "操作失败，请稍后重试";
  }
  if (isRecord(err)) {
    const msg = readString(err, "message") || readString(err, "error");
    if (msg) {
      return msg.trim();
    }
  }
  return "操作失败，请稍后重试";
}
