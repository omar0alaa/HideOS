// URL and host helpers. Which logins match a page is decided by the app, never
// here; these only answer "is this a web page", "same origin?" and "what do we
// call this site" (for the never-save list and the UI).

/** Parses `url` and returns it only if it is an http: or https: URL. */
export function parseWebUrl(url: string | undefined | null): URL | null {
  if (!url) return null;
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  if (!u.hostname) return null;
  return u;
}

export function isWebUrl(url: string | undefined | null): boolean {
  return parseWebUrl(url) !== null;
}

/** `https://example.com:8443`, or null for anything that isn't http(s). */
export function originOf(url: string | undefined | null): string | null {
  return parseWebUrl(url)?.origin ?? null;
}

/** True when both are http(s) URLs with the same scheme, host and port. */
export function sameOrigin(a: string | undefined | null, b: string | undefined | null): boolean {
  const oa = originOf(a);
  return oa !== null && oa === originOf(b);
}

/** Lower-cased hostname with one leading `www.` removed. */
export function bareHost(hostname: string): string {
  const h = hostname.toLowerCase().replace(/\.$/, "");
  return h.startsWith("www.") ? h.slice(4) : h;
}

/**
 * The key for per-site preferences ("Never for this site"): the bare host plus
 * an explicit port. `https://www.GitHub.com/login` -> `github.com`,
 * `http://localhost:3000/` -> `localhost:3000`.
 */
export function siteKey(url: string | undefined | null): string | null {
  const u = parseWebUrl(url);
  if (!u) return null;
  const host = bareHost(u.hostname);
  return u.port ? `${host}:${u.port}` : host;
}

/** What the UI shows for a page: the same as siteKey, or "" when not a web page. */
export function displayHost(url: string | undefined | null): string {
  return siteKey(url) ?? "";
}

/** `482913` -> `482 913`. */
export function formatCode(code: string): string {
  return code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
}

/** A uniformly random 6-digit pairing code (leading zeros allowed). */
export function randomPairingCode(random: (buf: Uint32Array<ArrayBuffer>) => Uint32Array = (b) => crypto.getRandomValues(b)): string {
  // Rejection sampling so every code is equally likely.
  const limit = Math.floor(0x1_0000_0000 / 1_000_000) * 1_000_000;
  const buf = new Uint32Array(1);
  for (;;) {
    const n = random(buf)[0]!;
    if (n < limit) return String(n % 1_000_000).padStart(6, "0");
  }
}
