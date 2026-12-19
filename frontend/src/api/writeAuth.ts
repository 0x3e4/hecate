// Client-side credential store for the write-protection gate (see backend
// app/core/write_auth.py). Two secrets:
//   - admin password  -> X-System-Password  (unlocks all writes; set on System unlock)
//   - per-target pw    -> X-Target-Password  (unlocks one target's writes)
// Reads never carry a password. Stored in localStorage so writes from any page
// work after a single unlock, but each entry carries the time it was last used
// and lapses after WRITE_SECRET_IDLE_MS without use: an unlocked phone or
// shared browser must not keep write access for good while nothing on screen
// says so. Entries written before the timestamp existed (a bare string) count
// as lapsed, so every browser asks once more after the update.

const ADMIN_KEY = "hecate.system_password";
const TARGET_KEY = "hecate.target_pw";

export const WRITE_SECRET_IDLE_MS = 8 * 60 * 60 * 1000;
// Fired on window whenever a write secret is stored, used up or dropped.
export const WRITE_SECRETS_EVENT = "hecate-write-secrets";
// A use refreshes the timestamp at most this often (one storage write a minute).
const TOUCH_INTERVAL_MS = 60 * 1000;

type StoredSecret = { v: string; t: number };

const isFresh = (value: unknown, at: number): value is StoredSecret =>
  value !== null &&
  typeof value === "object" &&
  typeof (value as StoredSecret).v === "string" &&
  (value as StoredSecret).v !== "" &&
  typeof (value as StoredSecret).t === "number" &&
  at - (value as StoredSecret).t < WRITE_SECRET_IDLE_MS &&
  (value as StoredSecret).t <= at + TOUCH_INTERVAL_MS;

const announce = (): void => {
  try {
    window.dispatchEvent(new Event(WRITE_SECRETS_EVENT));
  } catch {
    /* no window (tests, workers) */
  }
};

const readJson = (key: string): unknown => {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch {
      return raw; // a legacy bare password
    }
  } catch {
    return null;
  }
};

const writeJson = (key: string, value: unknown): void => {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    /* ignore quota / private-mode errors */
  }
};

const remove = (key: string): void => {
  try {
    localStorage.removeItem(key);
  } catch {
    /* ignore */
  }
};

/** The stored system password, without refreshing or dropping it (for display). */
export const peekAdminPassword = (at: number = Date.now()): string | null => {
  const stored = readJson(ADMIN_KEY);
  return isFresh(stored, at) ? stored.v : null;
};

/** The stored system password for a request: a use keeps it alive, a lapsed one is dropped. */
export const getAdminPassword = (at: number = Date.now()): string | null => {
  const stored = readJson(ADMIN_KEY);
  if (stored === null) return null;
  if (!isFresh(stored, at)) {
    remove(ADMIN_KEY);
    announce();
    return null;
  }
  if (at - stored.t >= TOUCH_INTERVAL_MS) writeJson(ADMIN_KEY, { v: stored.v, t: at });
  return stored.v;
};

export const setAdminPassword = (password: string, at: number = Date.now()): void => {
  writeJson(ADMIN_KEY, { v: password, t: at });
  announce();
};

export const clearAdminPassword = (): void => {
  remove(ADMIN_KEY);
  announce();
};

const readTargetMap = (at: number): { map: Record<string, StoredSecret>; pruned: boolean } => {
  const stored = readJson(TARGET_KEY);
  const map: Record<string, StoredSecret> = {};
  let pruned = false;
  if (stored && typeof stored === "object") {
    for (const [id, value] of Object.entries(stored as Record<string, unknown>)) {
      if (isFresh(value, at)) map[id] = value;
      else pruned = true;
    }
  }
  return { map, pruned };
};

const writeTargetMap = (map: Record<string, StoredSecret>): void => {
  if (Object.keys(map).length === 0) remove(TARGET_KEY);
  else writeJson(TARGET_KEY, map);
};

/** Whether any target password is stored, without refreshing or dropping one. */
export const peekTargetPasswords = (at: number = Date.now()): boolean =>
  Object.keys(readTargetMap(at).map).length > 0;

export const getTargetPassword = (targetId: string, at: number = Date.now()): string | null => {
  if (!targetId) return null;
  const { map, pruned } = readTargetMap(at);
  const entry = map[targetId];
  if (entry && at - entry.t >= TOUCH_INTERVAL_MS) map[targetId] = { v: entry.v, t: at };
  if (pruned || (entry && map[targetId] !== entry)) writeTargetMap(map);
  if (pruned) announce();
  return entry ? entry.v : null;
};

export const setTargetPassword = (targetId: string, password: string, at: number = Date.now()): void => {
  if (!targetId) return;
  const { map } = readTargetMap(at);
  map[targetId] = { v: password, t: at };
  writeTargetMap(map);
  announce();
};

export const clearTargetPassword = (targetId: string): void => {
  const { map, pruned } = readTargetMap(Date.now());
  if (targetId in map || pruned) {
    delete map[targetId];
    writeTargetMap(map);
    announce();
  }
};

// Reads behind the admin gate (backend require_admin_read / require_token_admin):
// the System page's settings. The interceptor sends the system password on
// these GETs too; every other read goes without it.
const ADMIN_READ_PREFIXES = [
  "/v1/notifications",
  "/v1/backup",
  "/v1/sync",
  "/v1/advisory-feeds",
  "/v1/csaf/sources",
  "/v1/inventory/systems/sources",
  "/v1/api-tokens",
  "/v1/audit",
];

export const isAdminReadUrl = (url: string | undefined): boolean => {
  if (!url) return false;
  const path = url.split(/[?#]/, 1)[0].replace(/^https?:\/\/[^/]+/, "").replace(/^\/api(?=\/v1\/)/, "");
  return ADMIN_READ_PREFIXES.some((prefix) => path === prefix || path.startsWith(`${prefix}/`));
};

// Storage key of the AI analysis password (usePersistentState in the AI views).
export const AI_PASSWORD_KEY = "ai_analysis_password";

// Every write secret this browser holds: the system password, all target
// passwords and the AI password. Called on sign-in and sign-out, because the
// interceptor attaches them to whoever is signed in next, and the backend
// honours a matching system password even for a viewer session.
export const clearWriteSecrets = (): void => {
  for (const key of [ADMIN_KEY, TARGET_KEY, AI_PASSWORD_KEY]) remove(key);
  announce();
};

/** Whether this browser holds any write secret (for the sidebar's Unlocked row). Never refreshes one. */
export const hasWriteSecrets = (at: number = Date.now()): boolean => {
  if (peekAdminPassword(at) || peekTargetPasswords(at)) return true;
  const ai = readJson(AI_PASSWORD_KEY);
  return typeof ai === "string" && ai !== "";
};

// Best-effort extraction of a target id from a request URL. The target id is a
// single URL-encoded segment after /scans/targets/ (any /check or
// /write-password suffix is a literal slash that follows it).
export const extractTargetIdFromUrl = (url: string | undefined): string | null => {
  if (!url) return null;
  const match = url.match(/\/scans\/targets\/([^/?#]+)/);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]);
  } catch {
    return match[1];
  }
};

// --- 401 access prompt bridge (axios <-> React) -------------------------------
// The WriteAuthProvider registers a prompt here; the response interceptor calls
// it on a refused request and retries the request with the answer, so the
// action the user started runs once they signed in or entered the password.

/**
 * Which password a write-gate rejection asks for, from its `X-Write-Auth-Required`
 * marker: the target's (or the admin's) for "1", only the admin's for "admin".
 * `undefined` means the 401 did not come from a write gate.
 */
export const writePromptTarget = (marker: unknown, targetId: string | null): string | null | undefined => {
  const value = String(marker ?? "");
  if (value === "admin") return null;
  if (value === "1") return targetId;
  return undefined;
};
/** What would let a refused request through. */
export type AccessPrompt = {
  /** Sign-in is configured and would open it (`X-Auth-Required: login`). */
  signIn: boolean;
  /** A password would open it too (`X-Write-Auth-Required`). */
  password: boolean;
  /** The target whose password is accepted; null = the system password. */
  targetId: string | null;
};

export type AccessAnswer = { kind: "password"; password: string } | { kind: "signed-in" } | null;

/**
 * The prompt a refused request calls for, from the backend's markers, or
 * `undefined` when neither a sign-in nor a password helps (a role denial,
 * a wrong password typed into a page's own unlock dialog, any other error).
 */
export const accessPromptFor = (
  status: number | undefined,
  headers: Record<string, unknown>,
  targetId: string | null,
): AccessPrompt | undefined => {
  if (status !== 401) return undefined;
  const passwordTarget = writePromptTarget(headers["x-write-auth-required"], targetId);
  const signIn = String(headers["x-auth-required"] ?? "") === "login";
  if (!signIn && passwordTarget === undefined) return undefined;
  return { signIn, password: passwordTarget !== undefined, targetId: passwordTarget ?? null };
};

type AccessPromptFn = (prompt: AccessPrompt) => Promise<AccessAnswer>;

let _prompt: AccessPromptFn | null = null;
let _inflight: { key: string; promise: Promise<AccessAnswer> } | null = null;

export const registerWritePrompt = (fn: AccessPromptFn | null): void => {
  _prompt = fn;
};

export const hasAccessPrompt = (): boolean => _prompt !== null;

const promptKey = (p: AccessPrompt): string => `${p.signIn}|${p.password}|${p.targetId ?? ""}`;

/**
 * Asks once for several refused requests: a page often fires a few writes or
 * reads together, and each would otherwise open (and overwrite) its own dialog.
 * Requests waiting on the same prompt share its answer; a sign-in answers every
 * waiting request, since the session now covers them all.
 */
export const requestAccess = async (prompt: AccessPrompt): Promise<AccessAnswer> => {
  const key = promptKey(prompt);
  while (_inflight) {
    const current = _inflight;
    const answer = await current.promise;
    if (_inflight === current) _inflight = null;
    if (current.key === key || answer?.kind === "signed-in") return answer;
  }
  if (!_prompt) return null;
  const promise = _prompt(prompt);
  _inflight = { key, promise };
  try {
    return await promise;
  } finally {
    if (_inflight?.promise === promise) _inflight = null;
  }
};
