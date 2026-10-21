<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, kindInfo, type EntrySummary } from "$lib/api";
  import Icon from "./Icon.svelte";
  import { platform } from "$lib/platform.svelte";

  let {
    entries,
    query,
    onCopy,
    onOpen,
    onNew,
    onError,
    clearSecs,
  }: {
    /** Every entry; the view picks out 2FA secrets and logins that carry one. */
    entries: EntrySummary[];
    query: string;
    onCopy: (id: string, label: string) => Promise<void>;
    onOpen: (id: string) => void;
    onNew: () => void;
    onError: (e: unknown) => void;
    /** How long a copied code stays on the clipboard. */
    clearSecs: number;
  } = $props();

  interface Code {
    code: string;
    period: number;
    /** Unix seconds when this code stops being valid. */
    until: number;
  }

  let codes = $state<Record<string, Code>>({});
  let failed = $state<Record<string, string>>({});
  let now = $state(Date.now() / 1000);
  let copied = $state<string | null>(null);

  const withCodes = $derived(
    entries
      .filter((e) => e.kind === "totp" || e.hasTotp)
      .sort(
        (a, b) =>
          Number(b.favorite) - Number(a.favorite) ||
          a.title.localeCompare(b.title, undefined, { sensitivity: "base" }),
      ),
  );
  const shown = $derived.by(() => {
    const q = query.trim().toLowerCase();
    return q ? withCodes.filter((e) => `${e.title} ${e.subtitle}`.toLowerCase().includes(q)) : withCodes;
  });

  let inFlight = new Set<string>();
  async function fetchCode(id: string) {
    if (inFlight.has(id)) return;
    inFlight.add(id);
    try {
      const c = await api.totpCode(id);
      codes[id] = { code: c.code, period: c.period, until: Date.now() / 1000 + c.remaining };
      delete failed[id];
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") onError(e);
      else failed[id] = (e as Error).message;
    } finally {
      inFlight.delete(id);
    }
  }

  // Fetch codes for new entries and for any whose period just rolled over.
  $effect(() => {
    for (const e of withCodes) {
      const c = codes[e.id];
      if ((!c || c.until <= now) && !failed[e.id]) fetchCode(e.id);
    }
  });

  onMount(() => {
    const timer = setInterval(() => (now = Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  });

  async function copy(e: EntrySummary) {
    await onCopy(e.id, `${e.title} code`);
    copied = e.id;
    setTimeout(() => copied === e.id && (copied = null), 1500);
  }

  const split = (code: string) =>
    code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code.length === 8 ? `${code.slice(0, 4)} ${code.slice(4)}` : code;

  // A stable colour per issuer, like authenticator apps do.
  const PALETTE = ["--kind-password", "--kind-api_key", "--kind-token", "--kind-totp", "--accent", "--kind-note"];
  function tint(name: string) {
    let h = 0;
    for (const ch of name) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
    return `var(${PALETTE[h % PALETTE.length]})`;
  }
  const initial = (s: string) => (s.trim()[0] ?? "?").toUpperCase();
  const issuer = (e: EntrySummary) => (e.kind === "totp" ? e.subtitle.split(" · ")[0] || e.title : e.title);
</script>

<div class="auth">
  <section class="glass head">
    <span class="tile raised round xl"><Icon name="smartphone" size={18} /></span>
    <div class="head-text">
      <h2 class="card-title">2FA codes</h2>
      <p class="card-hint">
        One-time codes for {withCodes.length} account{withCodes.length === 1 ? "" : "s"}. {platform.mobile ? "Tap" : "Click"} a code to copy it; it
        clears from the clipboard after {clearSecs} seconds.
      </p>
    </div>
    <button class="btn primary pill" onclick={onNew}><Icon name="plus" size={15} /> Add 2FA secret</button>
  </section>

  {#if shown.length}
    <div class="grid">
      {#each shown as e (e.id)}
        {@const c = codes[e.id]}
        {@const left = c ? Math.max(0, Math.ceil(c.until - now)) : 0}
        {@const urgent = !!c && left <= 5}
        <article class="glass code-card" class:urgent>
          <header>
            <span class="badge-letter" style:--c={tint(issuer(e))}>{initial(issuer(e))}</span>
            <span class="who">
              <span class="name">
                {e.title}
                {#if e.favorite}<span class="fav"><Icon name="star" size={11} /></span>{/if}
              </span>
              <span class="acct">{e.kind === "totp" ? e.subtitle : `${kindInfo(e.kind).label} · ${e.subtitle}`}</span>
            </span>
            <button class="round-btn sm" onclick={() => onOpen(e.id)} aria-label="Details for {e.title}">
              <Icon name="more" size={15} />
            </button>
          </header>

          {#if failed[e.id]}
            <p class="err">{failed[e.id]}</p>
          {:else}
            <button class="code" onclick={() => copy(e)} disabled={!c} aria-label="Copy code for {e.title}">
              <span class="digits mono">{c ? split(c.code) : "··· ···"}</span>
              <span class="copy-hint" class:done={copied === e.id}>
                <Icon name={copied === e.id ? "check" : "copy"} size={14} />
                {copied === e.id ? "Copied" : "Copy"}
              </span>
            </button>
            <div class="timer" aria-label="{left} seconds left">
              <span class="track"><span class="fill" style:width="{c ? (left / c.period) * 100 : 0}%"></span></span>
              <span class="secs">{left}s</span>
            </div>
          {/if}
        </article>
      {/each}
    </div>
  {:else}
    <section class="glass empty">
      <span class="tile raised round xl"><Icon name="smartphone" size={20} /></span>
      {#if withCodes.length}
        <p>No 2FA accounts match “{query}”.</p>
      {:else}
        <p class="empty-title">No 2FA secrets yet</p>
        <p>
          Add the setup key or scan the QR code a site shows when you turn on two-factor sign-in, and HideOS makes the
          codes here.
        </p>
        <button class="btn primary pill" onclick={onNew}><Icon name="plus" size={15} /> Add 2FA secret</button>
      {/if}
    </section>
  {/if}
</div>

<style>
  .auth {
    display: grid;
    gap: 18px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 20px 22px;
  }
  .head-text {
    flex: 1;
    min-width: 0;
  }

  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(270px, 1fr));
    gap: 18px;
  }
  .code-card {
    display: grid;
    gap: 14px;
    padding: 18px 18px 16px;
    transition: transform var(--speed) var(--ease);
  }
  .code-card:hover {
    transform: translateY(-2px);
  }
  header {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .badge-letter {
    flex: none;
    display: grid;
    place-items: center;
    width: 40px;
    height: 40px;
    border-radius: 50%;
    color: var(--c);
    font-weight: 750;
    font-size: 16px;
    background: linear-gradient(
      150deg,
      color-mix(in srgb, var(--c) 8%, var(--surface)),
      color-mix(in srgb, var(--c) 22%, var(--surface))
    );
    box-shadow:
      inset 0 0 0 1px var(--glass-edge),
      0 6px 14px -8px color-mix(in srgb, var(--c) 55%, transparent);
  }
  .who {
    flex: 1;
    min-width: 0;
    display: grid;
  }
  .name,
  .acct {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .name {
    display: flex;
    align-items: center;
    gap: 5px;
    font-weight: 650;
  }
  .acct {
    color: var(--muted);
    font-size: 12px;
  }
  .fav {
    display: inline-flex;
    color: var(--warn);
  }
  .fav :global(svg) {
    fill: currentColor;
  }

  .code {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    width: 100%;
    padding: 12px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
    cursor: pointer;
    transition:
      background var(--speed) var(--ease),
      border-color var(--speed) var(--ease);
  }
  .code:hover:not(:disabled) {
    border-color: color-mix(in srgb, var(--accent) 40%, var(--border));
    background: var(--accent-soft);
  }
  .digits {
    font-size: 28px;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: var(--text);
    user-select: none;
  }
  .urgent .digits {
    color: var(--warn);
  }
  .copy-hint {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
  }
  .code:hover .copy-hint {
    color: var(--accent);
  }
  .copy-hint.done {
    color: var(--ok) !important;
  }

  .timer {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .track {
    flex: 1;
    height: 6px;
    border-radius: var(--radius-pill);
    background: var(--surface-hover);
    overflow: hidden;
  }
  .fill {
    display: block;
    height: 100%;
    border-radius: inherit;
    background: linear-gradient(90deg, color-mix(in srgb, var(--accent) 60%, var(--surface)), var(--accent));
    transition: width 1s linear;
  }
  .urgent .fill {
    background: linear-gradient(90deg, color-mix(in srgb, var(--chart-warn) 60%, var(--surface)), var(--chart-warn));
  }
  .secs {
    width: 28px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    text-align: right;
  }
  .err {
    margin: 0;
    color: var(--danger);
    font-size: 13px;
  }

  .empty {
    display: grid;
    justify-items: center;
    gap: 4px;
    padding: 48px 24px;
    text-align: center;
    color: var(--muted);
  }
  .empty p {
    margin: 2px 0;
    max-width: 440px;
  }
  .empty-title {
    margin-top: 10px !important;
    color: var(--text);
    font-weight: 650;
  }
  .empty .btn {
    margin-top: 12px;
  }

  @media (max-width: 719.98px) {
    .auth {
      gap: 14px;
    }
    .head {
      flex-wrap: wrap;
      gap: 12px 14px;
      padding: 16px;
    }
    .head-text {
      flex-basis: calc(100% - 60px);
    }
    .head .btn {
      flex: 1 1 100%;
    }
    .grid {
      grid-template-columns: minmax(0, 1fr);
      gap: 12px;
    }
    .code-card {
      padding: 16px;
    }
    .code-card:hover {
      transform: none;
    }
    .code {
      min-height: 60px;
    }
  }
</style>
