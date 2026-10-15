/**
 * Small per-device UI preferences, kept in localStorage like the theme.
 *
 * Developer mode shows the CLI-facing parts of the app (profiles, the agent,
 * trusted projects). It's off by default so the app reads as a plain password
 * manager until you want the developer tools.
 */

const DEV_KEY = "hideos.devMode";
const browser = typeof window !== "undefined";

function read(key: string, fallback: boolean): boolean {
  if (!browser) return fallback;
  try {
    const v = window.localStorage.getItem(key);
    return v === null ? fallback : v === "1";
  } catch {
    return fallback;
  }
}

function write(key: string, value: boolean) {
  try {
    window.localStorage.setItem(key, value ? "1" : "0");
  } catch {
    /* private mode / quota: the choice just isn't remembered */
  }
}

class Prefs {
  devMode = $state(read(DEV_KEY, false));

  constructor() {
    if (!browser) return;
    // Keep the quick-search window and the main window in step.
    window.addEventListener("storage", (e) => {
      if (e.key === null || e.key === DEV_KEY) this.devMode = read(DEV_KEY, false);
    });
  }

  setDevMode(on: boolean) {
    this.devMode = on;
    write(DEV_KEY, on);
  }
}

export const prefs = new Prefs();
