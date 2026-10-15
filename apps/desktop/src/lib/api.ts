import { invoke } from "@tauri-apps/api/core";

export type Kind = "password" | "api_key" | "token" | "totp" | "note";
export type SecretField = "primary" | "notes" | "username" | "url" | "totp";

export interface Status {
  path: string;
  exists: boolean;
  unlocked: boolean;
  autoLockSecs: number;
}

export interface EntrySummary {
  id: string;
  title: string;
  kind: Kind;
  subtitle: string;
  envVar: string | null;
  tags: string[];
  favorite: boolean;
  expiresAt: string | null;
  updated: string;
}

export interface EntryDetail {
  id: string;
  title: string;
  kind: Kind;
  tags: string[];
  favorite: boolean;
  hasNotes: boolean;
  created: string;
  updated: string;
  lastUsed: string | null;
  expiresAt: string | null;
  historyCount: number;
  username: string | null;
  urls: string[];
  hasTotp: boolean;
  provider: string | null;
  envVar: string | null;
  scopes: string[];
  issuer: string | null;
  account: string | null;
  digits: number | null;
  period: number | null;
}

/** `secret`/`notes` left null keep the stored value when updating. */
export interface EntryInput {
  id: string | null;
  kind: Kind;
  title: string;
  tags: string[];
  favorite: boolean;
  expiresAt: string | null;
  secret: string | null;
  notes: string | null;
  username: string | null;
  urls: string[];
  provider: string | null;
  envVar: string | null;
  scopes: string[];
  issuer: string | null;
  account: string | null;
}

// Field names match hide-core's serde structs.
export interface PasswordOptions {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  avoid_ambiguous: boolean;
}

export interface PassphraseOptions {
  words: number;
  separator: string;
  capitalize: boolean;
  include_number: boolean;
}

export interface Generated {
  value: string;
  entropyBits: number;
}

export interface ProfileVar {
  envVar: string;
  entryId: string;
  /** Null when the entry was deleted. */
  entryTitle: string | null;
  entryKind: Kind | null;
}

export interface Profile {
  id: string;
  name: string;
  description: string;
  vars: ProfileVar[];
  updated: string;
}

export interface ProfileInput {
  id: string | null;
  name: string;
  description: string;
  vars: { envVar: string; entryId: string }[];
}

export interface TrustedProject {
  path: string;
  trustedAt: string;
}

export interface AgentStatus {
  running: boolean;
  pipe: string;
  error: string | null;
}

/** A CLI request waiting for the user's decision. */
export interface ApprovalRequest {
  id: number;
  clientExe: string | null;
  clientPid: number | null;
  cwd: string | null;
  command: string | null;
  source: string;
  items: { name: string; entry: string }[];
}

export type Decision = "deny" | "once" | "session";

export type ErrorKind = "locked" | "wrongPassword" | "invalid" | "failed";

export class ApiError extends Error {
  constructor(
    readonly kind: ErrorKind,
    message: string,
  ) {
    super(message);
  }
}

const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

async function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    if (!inTauri && import.meta.env.DEV) {
      const { mockInvoke } = await import("./mock");
      return (await mockInvoke(cmd, args)) as T;
    }
    return await invoke<T>(cmd, args);
  } catch (e) {
    throw toApiError(e);
  }
}

function toApiError(e: unknown): ApiError {
  if (e instanceof ApiError) return e;
  if (e && typeof e === "object" && "kind" in e) {
    const { kind, message } = e as { kind: ErrorKind; message?: string };
    const fallback: Record<ErrorKind, string> = {
      locked: "The vault is locked.",
      wrongPassword: "Wrong master password.",
      invalid: "That didn't work.",
      failed: "Something went wrong.",
    };
    return new ApiError(kind, message ?? fallback[kind] ?? "Something went wrong.");
  }
  return new ApiError("failed", String(e));
}

export const api = {
  status: () => call<Status>("status"),
  createVault: (password: string) => call<void>("create_vault", { password }),
  unlock: (password: string) => call<void>("unlock", { password }),
  lock: () => call<void>("lock"),
  touch: () => call<boolean>("touch"),
  changeMasterPassword: (current: string, next: string) =>
    call<void>("change_master_password", { current, new: next }),
  listEntries: () => call<EntrySummary[]>("list_entries"),
  getEntry: (id: string) => call<EntryDetail>("get_entry", { id }),
  revealSecret: (id: string, field: SecretField) => call<string>("reveal_secret", { id, field }),
  copySecret: (id: string, field: SecretField) => call<void>("copy_secret", { id, field }),
  copyText: (value: string) => call<void>("copy_text", { value }),
  saveEntry: (input: EntryInput) => call<string>("save_entry", { input }),
  deleteEntry: (id: string) => call<void>("delete_entry", { id }),
  generatePassword: (options: PasswordOptions) =>
    call<Generated>("generate_password", { options }),
  generatePassphrase: (options: PassphraseOptions) =>
    call<Generated>("generate_passphrase", { options }),

  listProfiles: () => call<Profile[]>("list_profiles"),
  saveProfile: (input: ProfileInput) => call<string>("save_profile", { input }),
  deleteProfile: (id: string) => call<void>("delete_profile", { id }),
  listTrustedProjects: () => call<TrustedProject[]>("list_trusted_projects"),
  untrustProject: (path: string) => call<void>("untrust_project", { path }),
  agentStatus: () => call<AgentStatus>("agent_status"),
  agentRequests: () => call<ApprovalRequest[]>("agent_requests"),
  answerAgentRequest: (id: number, decision: Decision) =>
    call<void>("answer_agent_request", { id, decision }),

  /** Fires when the backend auto-locks. Returns an unsubscribe function. */
  onLocked: (handler: (reason: string) => void) => subscribe<string>("vault-locked", handler),
  onAgentRequest: (handler: (r: ApprovalRequest) => void) =>
    subscribe<ApprovalRequest>("agent-request", handler),
  onAgentRequestDone: (handler: (id: number) => void) =>
    subscribe<number>("agent-request-done", handler),
};

function subscribe<T>(event: string, handler: (payload: T) => void): () => void {
  if (!inTauri) {
    if (!import.meta.env.DEV) return () => {};
    let off: (() => void) | undefined;
    let cancelled = false;
    import("./mock").then(({ mockListen }) => {
      if (!cancelled) off = mockListen(event, handler as (p: unknown) => void);
    });
    return () => {
      cancelled = true;
      off?.();
    };
  }
  let unlisten: (() => void) | undefined;
  let cancelled = false;
  import("@tauri-apps/api/event").then(({ listen }) =>
    listen<T>(event, (e) => handler(e.payload)).then((fn) => {
      if (cancelled) fn();
      else unlisten = fn;
    }),
  );
  return () => {
    cancelled = true;
    unlisten?.();
  };
}

export const KINDS: { kind: Kind; label: string; plural: string; icon: IconName }[] = [
  { kind: "password", label: "Login", plural: "Logins", icon: "globe" },
  { kind: "api_key", label: "API key", plural: "API keys", icon: "key" },
  { kind: "token", label: "Token", plural: "Tokens", icon: "ticket" },
  { kind: "totp", label: "2FA secret", plural: "2FA secrets", icon: "smartphone" },
  { kind: "note", label: "Secure note", plural: "Secure notes", icon: "file" },
];

export function kindInfo(kind: Kind) {
  return KINDS.find((k) => k.kind === kind)!;
}

export type IconName =
  | "search" | "plus" | "x" | "copy" | "eye" | "eye-off" | "lock" | "key" | "user"
  | "star" | "trash" | "pencil" | "shield" | "dice" | "settings" | "clock" | "file"
  | "terminal" | "globe" | "smartphone" | "tag" | "layers" | "ticket" | "alert"
  | "check" | "refresh";

/** Days until `iso` (negative when past), or null. */
export function daysUntil(iso: string | null): number | null {
  if (!iso) return null;
  return Math.floor((new Date(iso).getTime() - Date.now()) / 86_400_000);
}

export const EXPIRING_SOON_DAYS = 14;
