/**
 * Runtime theming: a light/dark/system mode plus a colour preset for each mode.
 *
 * The palettes themselves live in `src/app.css` as blocks of custom properties
 * keyed by `:root[data-theme="<id>"]`, so applying a theme is just two dataset
 * writes and the whole UI re-tints with no reload.
 *
 * `static/theme-init.js` applies the same stored value before first paint;
 * keep the two in sync if the storage shape or the defaults ever change.
 */

export type Mode = "light" | "dark" | "system";

export interface Preset {
  id: string;
  name: string;
  /** accent, then two surface/background colours — just for the picker UI. */
  swatch: [string, string, string];
}

export const LIGHT_PRESETS: Preset[] = [
  { id: "daylight", name: "Daylight", swatch: ["#4b56cf", "#eef1f7", "#ffffff"] },
  { id: "mist", name: "Mist", swatch: ["#0d6b85", "#e8f0f5", "#ffffff"] },
  { id: "sand", name: "Sand", swatch: ["#9c5526", "#f3eee4", "#fffdf8"] },
  { id: "sage", name: "Sage", swatch: ["#2a7150", "#e9f0ea", "#fcfdfc"] },
  { id: "rose", name: "Rose", swatch: ["#a92f5e", "#f5ebef", "#fffbfc"] },
];

export const DARK_PRESETS: Preset[] = [
  { id: "midnight", name: "Midnight", swatch: ["#8f9bff", "#0a0e17", "#131827"] },
  { id: "ocean", name: "Ocean", swatch: ["#46c8da", "#061219", "#0d1d27"] },
  { id: "forest", name: "Forest", swatch: ["#58cb8c", "#08120d", "#0f1c15"] },
  { id: "plum", name: "Plum", swatch: ["#c48cf2", "#110a18", "#1b1226"] },
  { id: "carbon", name: "Carbon", swatch: ["#f0a13a", "#0f0f11", "#191a1d"] },
];

/** Must match the defaults baked into `static/theme-init.js` and `app.css`. */
export const DEFAULT_LIGHT = "daylight";
export const DEFAULT_DARK = "midnight";
export const DEFAULT_MODE: Mode = "system";

const STORAGE_KEY = "hideos.theme";
const MODES: Mode[] = ["light", "dark", "system"];

const browser = typeof window !== "undefined";

const isLight = (id: unknown) => LIGHT_PRESETS.some((p) => p.id === id);
const isDark = (id: unknown) => DARK_PRESETS.some((p) => p.id === id);

interface Stored {
  mode: Mode;
  light: string;
  dark: string;
}

/** Never throws: a missing, corrupt or stale value just yields the defaults. */
function load(): Stored {
  const fallback: Stored = { mode: DEFAULT_MODE, light: DEFAULT_LIGHT, dark: DEFAULT_DARK };
  if (!browser) return fallback;
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return fallback;
    const v = JSON.parse(raw) as Partial<Stored> | null;
    if (!v || typeof v !== "object") return fallback;
    return {
      mode: MODES.includes(v.mode as Mode) ? (v.mode as Mode) : DEFAULT_MODE,
      light: isLight(v.light) ? (v.light as string) : DEFAULT_LIGHT,
      dark: isDark(v.dark) ? (v.dark as string) : DEFAULT_DARK,
    };
  } catch {
    return fallback;
  }
}

function prefersDark(): boolean {
  if (!browser || typeof window.matchMedia !== "function") return false;
  try {
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  } catch {
    return false;
  }
}

const initial = load();

class ThemeStore {
  mode = $state<Mode>(initial.mode);
  light = $state<string>(initial.light);
  dark = $state<string>(initial.dark);

  /** Tracks the OS preference so `mode === "system"` reacts live. */
  #systemDark = $state(prefersDark());

  readonly resolved = $derived<"light" | "dark">(
    this.mode === "system" ? (this.#systemDark ? "dark" : "light") : this.mode,
  );

  /** Presets available for the mode that is currently showing. */
  readonly presets = $derived<Preset[]>(this.resolved === "dark" ? DARK_PRESETS : LIGHT_PRESETS);

  readonly preset = $derived<Preset>(
    this.presets.find((p) => p.id === (this.resolved === "dark" ? this.dark : this.light)) ??
      this.presets[0],
  );

  constructor() {
    if (!browser) return;
    try {
      const mq = window.matchMedia("(prefers-color-scheme: dark)");
      mq.addEventListener("change", (e) => {
        this.#systemDark = e.matches;
      });
    } catch {
      /* matchMedia unavailable — stays on the light branch. */
    }
    // The quick-search palette is a second window on the same origin, so a
    // choice made in either one has to reach the other without a reload.
    window.addEventListener("storage", (e) => {
      if (e.key !== null && e.key !== STORAGE_KEY) return;
      const next = load();
      this.mode = next.mode;
      this.light = next.light;
      this.dark = next.dark;
    });
    // Keep <html> and localStorage in step with whatever the state says.
    $effect.root(() => {
      $effect(() => {
        this.#apply();
        this.#save();
      });
    });
    this.#apply();
  }

  setMode(m: Mode) {
    if (MODES.includes(m)) this.mode = m;
  }

  /** Sets the preset for whichever mode is currently resolved. */
  setPreset(id: string) {
    if (this.resolved === "dark") {
      if (isDark(id)) this.dark = id;
    } else if (isLight(id)) {
      this.light = id;
    }
  }

  #apply() {
    if (!browser) return;
    const root = document.documentElement;
    root.dataset.theme = this.preset.id;
    root.dataset.mode = this.resolved;
    root.style.colorScheme = this.resolved;
  }

  #save() {
    if (!browser) return;
    try {
      const value: Stored = { mode: this.mode, light: this.light, dark: this.dark };
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(value));
    } catch {
      /* private mode / quota — theming still works for this session. */
    }
  }
}

export const theme = new ThemeStore();
