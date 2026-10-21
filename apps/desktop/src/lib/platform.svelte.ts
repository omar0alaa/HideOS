import { api, type FingerprintStatus, type PlatformInfo } from "./api";

/**
 * Which build is running. Desktop-only features (tray, quick search, the CLI
 * agent, the browser extension) are hidden when `mobile`. Until `loadPlatform`
 * resolves this says Windows, which matches the desktop build.
 */
export const platform = $state<{ os: PlatformInfo["os"]; mobile: boolean; ready: boolean }>({
  os: "windows",
  mobile: false,
  ready: false,
});

let loading: Promise<void> | null = null;

export function loadPlatform(): Promise<void> {
  loading ??= api
    .platformInfo()
    .then((info) => {
      platform.os = info.os;
      platform.mobile = info.mobile;
    })
    .catch(() => {})
    .finally(() => {
      platform.ready = true;
    });
  return loading;
}

/** What the OS calls its biometric unlock: "Fingerprint" on the phone, "Windows Hello" on the PC. */
export const biometricName = () => (platform.mobile ? "Fingerprint" : "Windows Hello");

/** Windows Hello on the PC, the fingerprint on Android: the same shape and rules (14 days). */
export const biometric = {
  status: (): Promise<FingerprintStatus> =>
    platform.mobile
      ? api.fingerprintStatus()
      : api.helloStatus().then((h) => ({ ...h, invalidated: false, reason: null })),
  enable: () => (platform.mobile ? api.fingerprintEnable() : api.helloEnable()),
  disable: () => (platform.mobile ? api.fingerprintDisable() : api.helloDisable()),
  unlock: () => (platform.mobile ? api.fingerprintUnlock() : api.helloUnlock()),
};

/** Phone-sized layout (bottom navigation, cards, sheets). Matches the CSS breakpoint in app.css. */
export const NARROW_QUERY = "(max-width: 719.98px)";

export const viewport = $state({ narrow: false });

if (typeof window !== "undefined" && window.matchMedia) {
  const mq = window.matchMedia(NARROW_QUERY);
  viewport.narrow = mq.matches;
  mq.addEventListener("change", (e) => (viewport.narrow = e.matches));
}
