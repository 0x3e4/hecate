import { useSyncExternalStore } from "react";

import { WRITE_SECRETS_EVENT, hasWriteSecrets } from "../api/writeAuth";

// Re-checked every minute as well, so the row disappears when a secret lapses
// while the page sits open.
const RECHECK_MS = 60 * 1000;

const subscribe = (onChange: () => void): (() => void) => {
  window.addEventListener(WRITE_SECRETS_EVENT, onChange);
  window.addEventListener("storage", onChange); // another tab unlocked or locked
  const timer = window.setInterval(onChange, RECHECK_MS);
  return () => {
    window.removeEventListener(WRITE_SECRETS_EVENT, onChange);
    window.removeEventListener("storage", onChange);
    window.clearInterval(timer);
  };
};

/** Whether this browser holds a system, target or AI password that changes go out with. */
export const useWriteUnlocked = (): boolean => useSyncExternalStore(subscribe, () => hasWriteSecrets(), () => false);
