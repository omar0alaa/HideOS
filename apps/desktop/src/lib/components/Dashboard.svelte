<script lang="ts">
  import type { Snippet } from "svelte";
  import {
    daysUntil,
    EXPIRING_SOON_DAYS,
    KINDS,
    kindInfo,
    relativeTime,
    type BreachResult,
    type EntrySummary,
    type HealthReport,
    type IconName,
    type Kind,
  } from "$lib/api";
  import Icon from "./Icon.svelte";
  import { platform } from "$lib/platform.svelte";

  let {
    entries,
    report,
    breach,
    onBreachCheck,
    table,
    onOpen,
    onNew,
    onImport,
    onGenerator,
    onShowItems,
    onShowSecurity,
    onShowProfiles,
    onFiles,
    devMode,
    syncNote = null,
    onShowSync = () => {},
  }: {
    entries: EntrySummary[];
    report: HealthReport | null;
    /** The last Have I Been Pwned check this session, run from here or the card. */
    breach: { result: BreachResult | null; at: number | null; busy: boolean; error: string | null };
    onBreachCheck: () => void;
    /** The entries table, rendered in the main column. */
    table: Snippet;
    onOpen: (id: string) => void;
    onNew: (kind: Kind) => void;
    onImport: () => void;
    onGenerator: () => void;
    onShowItems: (scope: "all" | "expiring") => void;
    onShowSecurity: () => void;
    onShowProfiles: () => void;
    /** Desktop: the Files tool, as a quick action. */
    onFiles?: () => void;
    /** Shows the CLI-facing bits (profiles, the terminal tip). */
    devMode: boolean;
    /** Phone only: how the last sync with the PC went. */
    syncNote?: { text: string; tone: "ok" | "busy" | "bad" } | null;
    onShowSync?: () => void;
  } = $props();

  const hour = new Date().getHours();
  const greeting = hour < 5 ? "Good evening" : hour < 12 ? "Good morning" : hour < 18 ? "Good afternoon" : "Good evening";

  const WEEK = 7 * 86_400_000;
  const changedThisWeek = $derived(entries.filter((e) => Date.now() - new Date(e.updated).getTime() < WEEK).length);
  const keys = $derived(entries.filter((e) => e.kind === "api_key" || e.kind === "token"));
  const keysWithEnv = $derived(keys.filter((e) => e.envVar).length);
  const providers = $derived(new Set(keys.map((e) => e.provider).filter(Boolean)).size);
  const due = $derived(
    entries.filter((e) => {
      const d = daysUntil(e.expiresAt);
      return d !== null && d <= EXPIRING_SOON_DAYS;
    }),
  );
  const expired = $derived(due.filter((e) => (daysUntil(e.expiresAt) ?? 0) < 0).length);

  const score = $derived(report?.score ?? null);
  const scoreTone = $derived(score === null ? "" : score >= 80 ? "ok" : score >= 50 ? "warn" : "danger");
  const scoreWord = $derived(
    score === null ? "Checking…" : score >= 80 ? "Looking good" : score >= 50 ? "Needs a look" : "Needs attention",
  );

  /** Distinct entries behind each kind of finding. */
  const issues = $derived.by(() => {
    if (!report) return null;
    const ids = (xs: { id: string }[]) => new Set(xs.map((x) => x.id));
    return {
      weak: report.weak.length,
      reused: report.reused.reduce((n, g) => n + g.length, 0),
      duplicates: report.duplicateKeys.reduce((n, g) => n + g.length, 0),
      rotate: report.keysToRotate.length + report.oldPasswords.length,
      attention: ids([
        ...report.weak.map((w) => w.entry),
        ...report.reused.flat(),
        ...report.duplicateKeys.flat(),
        ...report.keysToRotate.map((k) => k.entry),
        ...report.oldPasswords.map((o) => o.entry),
      ]),
      due: ids([...report.expired.map((x) => x.entry), ...report.expiring.map((x) => x.entry)]),
    };
  });

  /** Donut segments: due beats "needs a look", everything else is fine. */
  const donut = $derived.by(() => {
    const total = entries.length;
    const dueN = issues ? issues.due.size : due.length;
    const lookN = issues ? [...issues.attention].filter((id) => !issues.due.has(id)).length : 0;
    const okN = Math.max(0, total - dueN - lookN);
    return {
      total,
      parts: [
        { label: "Healthy", n: okN, color: "var(--chart-ok)" },
        { label: "Needs a look", n: lookN, color: "var(--chart-warn)" },
        { label: "Expiring or expired", n: dueN, color: "var(--chart-danger)" },
      ],
    };
  });

  const R = 46;
  const C = 2 * Math.PI * R;
  const arcs = $derived.by(() => {
    const total = donut.total || 1;
    const shown = donut.parts.filter((p) => p.n > 0);
    const gap = shown.length > 1 ? 6 : 0;
    let offset = 0;
    return shown.map((p) => {
      const len = (p.n / total) * C;
      const arc = { color: p.color, dash: `${Math.max(0.01, len - gap)} ${C}`, offset: -offset };
      offset += len;
      return arc;
    });
  });

  const pct = (n: number, of: number) => (of ? Math.round((n / of) * 100) : 0);

  const byType = $derived(
    KINDS.map((k) => ({ ...k, n: entries.filter((e) => e.kind === k.kind).length }))
      .filter((k) => k.n > 0)
      .sort((a, b) => b.n - a.n),
  );

  const logins = $derived(entries.filter((e) => e.kind === "password").length);

  // Re-render the "checked 2 minutes ago" line now and then.
  let tick = $state(0);
  $effect(() => {
    const t = setInterval(() => tick++, 30_000);
    return () => clearInterval(t);
  });
  const checkedAgo = $derived((void tick, breach.at ? relativeTime(new Date(breach.at).toISOString()) : ""));

  const recent = $derived([...entries].sort((a, b) => b.updated.localeCompare(a.updated)).slice(0, 4));

  const quick = $derived<{ icon: IconName; color: string; title: string; hint: string; run: () => void }[]>([
    { icon: "key", color: "var(--kind-api_key)", title: "Add an API key", hint: "Paste it; the provider is detected", run: () => onNew("api_key") },
    { icon: "globe", color: "var(--kind-password)", title: "Add a login", hint: "Website, username and password", run: () => onNew("password") },
    { icon: "download", color: "var(--kind-token)", title: "Import", hint: "Browsers, Bitwarden, KeePass, .env", run: () => onImport() },
    { icon: "dice", color: "var(--kind-totp)", title: "Generate a password", hint: "Strong passwords and passphrases", run: () => onGenerator() },
    ...(onFiles
      ? [{ icon: "file-lock" as IconName, color: "var(--kind-file_key)", title: "Encrypt a file", hint: "A file or folder nobody else can open", run: () => onFiles() }]
      : []),
  ]);
</script>

{#snippet stat(icon: IconName, label: string, value: string, note: string, tone: string, onclick: () => void)}
  <button class="stat" {onclick}>
    <span class="stat-head">
      <span class="tile raised round xl"><Icon name={icon} size={17} /></span>
      <span class="stat-label">{label}</span>
    </span>
    <span class="stat-value">{value}</span>
    <span class="stat-note {tone}">
      {#if tone === "ok"}<Icon name="arrow-up" size={12} />{:else if tone === "warn" || tone === "danger"}<Icon name="alert" size={12} />{/if}
      {note}
    </span>
  </button>
{/snippet}

<div class="home-wrap">
<div class="home">
  <!-- Greeting + stats -->
  <section class="glass hero">
    <div class="hero-text">
      <h1>{greeting} <span class="wave" aria-hidden="true">👋</span></h1>
      <p>Here's what's happening in your vault today.</p>
      {#if syncNote}
        <button class="sync-note {syncNote.tone}" onclick={onShowSync}>
          <span class="sync-dot" aria-hidden="true"></span>
          {syncNote.text}
        </button>
      {/if}
    </div>

    <svg class="art" viewBox="0 0 260 170" aria-hidden="true">
      <defs>
        <filter id="soft" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="14" /></filter>
        <linearGradient id="front" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" class="s-front-a" />
          <stop offset="1" class="s-front-b" />
        </linearGradient>
        <linearGradient id="side" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" class="s-side-a" />
          <stop offset="1" class="s-side-b" />
        </linearGradient>
      </defs>
      <g filter="url(#soft)" class="cloud">
        <circle cx="120" cy="98" r="50" />
        <circle cx="178" cy="78" r="44" />
        <circle cx="210" cy="112" r="34" />
      </g>
      <!-- A small safe, drawn as three faces. -->
      <path class="top" d="M118 52 L196 52 L216 36 L138 36 Z" />
      <path d="M196 52 L216 36 L216 112 L196 128 Z" fill="url(#side)" />
      <rect x="118" y="52" width="78" height="76" rx="6" fill="url(#front)" />
      <rect class="door" x="126" y="60" width="62" height="60" rx="5" />
      <circle class="dial" cx="157" cy="90" r="15" />
      <circle class="dial-in" cx="157" cy="90" r="6" />
      <path class="dial-tick" d="M157 75 v5 M172 90 h-5 M157 105 v-5 M142 90 h5" />
      <rect class="handle" x="183" y="84" width="3.5" height="12" rx="1.75" />
      <!-- A key leaning on it. -->
      <g class="key" transform="rotate(-24 96 118)">
        <circle cx="96" cy="118" r="11" />
        <circle class="key-hole" cx="96" cy="118" r="4" />
        <rect x="106" y="115.5" width="34" height="5" rx="2.5" />
        <rect x="130" y="120" width="4" height="7" rx="1.5" />
        <rect x="122" y="120" width="4" height="5" rx="1.5" />
      </g>
      <circle class="spark" cx="226" cy="28" r="3" />
      <circle class="spark" cx="104" cy="44" r="2" />
    </svg>

    <div class="stats">
      {@render stat(
        "layers",
        "Total items",
        String(entries.length),
        changedThisWeek ? `${changedThisWeek} changed this week` : "No changes this week",
        changedThisWeek ? "ok" : "muted",
        () => onShowItems("all"),
      )}
      {@render stat(
        "key",
        "API keys & tokens",
        String(keys.length),
        !keys.length
          ? "None yet"
          : devMode
            ? `${keysWithEnv} ready for hide run`
            : `From ${providers} provider${providers === 1 ? "" : "s"}`,
        keys.length && (!devMode || keysWithEnv) ? "ok" : "muted",
        devMode ? onShowProfiles : () => onShowItems("all"),
      )}
      {@render stat("shield", "Health score", score === null ? "–" : `${score}`, scoreWord, scoreTone, onShowSecurity)}
      {@render stat(
        "clock",
        "Expiring soon",
        String(due.length),
        expired ? `${expired} already expired` : due.length ? "Renew before they lapse" : "Nothing due",
        expired ? "danger" : due.length ? "warn" : "ok",
        () => onShowItems("expiring"),
      )}
    </div>
  </section>

  <!-- Main column -->
  <div class="main-col">
    {@render table()}

    <div class="duo">
      <section class="glass widget">
        <header>
          <h2 class="card-title">Security overview</h2>
          <button class="link" onclick={onShowSecurity}>Details <Icon name="arrow-right" size={13} /></button>
        </header>
        <div class="donut-wrap">
          <svg class="donut" viewBox="0 0 120 120" role="img" aria-label="{donut.parts[0].n} of {donut.total} items healthy">
            <circle class="track" cx="60" cy="60" r={R} />
            {#each arcs as a, i (i)}
              <circle
                cx="60"
                cy="60"
                r={R}
                stroke={a.color}
                stroke-dasharray={a.dash}
                stroke-dashoffset={a.offset}
                transform="rotate(-90 60 60)"
              />
            {/each}
            <text x="60" y="58" class="big">{donut.total}</text>
            <text x="60" y="74" class="small">Total items</text>
          </svg>
          <ul class="legend">
            {#each donut.parts as p (p.label)}
              <li>
                <span class="sw" style:background={p.color}></span>
                <span class="lbl">{p.label}</span>
                <span class="num">{p.n} <span class="pc">({pct(p.n, donut.total)}%)</span></span>
              </li>
            {/each}
          </ul>
        </div>
      </section>

      <section class="glass widget">
        <header>
          <h2 class="card-title">Recent activity</h2>
          <button class="link" onclick={() => onShowItems("all")}>View all <Icon name="arrow-right" size={13} /></button>
        </header>
        <ul class="activity">
          {#each recent as e (e.id)}
            <li>
              <button onclick={() => onOpen(e.id)}>
                <span class="tile raised round" style:--c="var(--kind-{e.kind})"><Icon name={kindInfo(e.kind).icon} size={15} /></span>
                <span class="a-text">
                  <span class="a-title">{e.title} updated</span>
                  <span class="a-sub">{kindInfo(e.kind).label}{e.subtitle ? ` · ${e.subtitle}` : ""}</span>
                </span>
                <span class="a-time">{relativeTime(e.updated)}</span>
              </button>
            </li>
          {:else}
            <li class="none">Nothing yet. Changes you make show up here.</li>
          {/each}
        </ul>
      </section>
    </div>
  </div>

  <!-- Side column -->
  <aside class="side-col">
    <section class="glass widget">
      <h2 class="card-title">Quick actions</h2>
      <ul class="quick">
        {#each quick as q (q.title)}
          <li>
            <button onclick={q.run}>
              <span class="tile raised round xl" style:--c={q.color}><Icon name={q.icon} size={17} /></span>
              <span class="q-text">
                <span class="q-title">{q.title}</span>
                <span class="q-hint">{q.hint}</span>
              </span>
              <Icon name="chevron-right" size={16} />
            </button>
          </li>
        {/each}
      </ul>
    </section>

    <section class="glass widget">
      <header>
        <h2 class="card-title">Vault health</h2>
        <button class="link" onclick={onShowSecurity}>Open <Icon name="arrow-right" size={13} /></button>
      </header>
      <div class="score-line">
        <span class="score-num">{score ?? "–"}</span><span class="score-of">/100</span>
      </div>
      <p class="score-word {scoreTone}">
        {#if scoreTone === "ok"}<Icon name="check" size={13} />{:else if scoreTone}<Icon name="alert" size={13} />{/if}
        {scoreWord}
      </p>
      <div class="meter" aria-hidden="true"><span class={scoreTone} style:width="{score ?? 0}%"></span></div>
      {#if issues}
        <dl class="issues">
          <div><dt>Weak passwords</dt><dd class:hot={issues.weak}>{issues.weak}</dd></div>
          <div><dt>Reused passwords</dt><dd class:hot={issues.reused}>{issues.reused}</dd></div>
          <div><dt>Duplicate API keys</dt><dd class:hot={issues.duplicates}>{issues.duplicates}</dd></div>
          <div><dt>Due for rotation</dt><dd class:hot={issues.rotate}>{issues.rotate}</dd></div>
        </dl>
      {/if}
    </section>

    {#if byType.length}
      <section class="glass widget">
        <header>
          <h2 class="card-title">By type</h2>
          <button class="link" onclick={() => onShowItems("all")}>View all <Icon name="arrow-right" size={13} /></button>
        </header>
        <ul class="types">
          {#each byType as k (k.kind)}
            <li>
              <span class="tile raised round" style:--c="var(--kind-{k.kind})"><Icon name={k.icon} size={15} /></span>
              <span class="t-body">
                <span class="t-row"><span>{k.plural}</span><span class="t-pc">{pct(k.n, entries.length)}%</span></span>
                <span class="bar"><span style:width="{pct(k.n, entries.length)}%" style:background="var(--kind-{k.kind})"></span></span>
              </span>
            </li>
          {/each}
        </ul>
      </section>
    {/if}

    <section class="glass widget breach">
      <header>
        <h2 class="card-title">Password breaches</h2>
        <button class="link" onclick={onShowSecurity}>Security <Icon name="arrow-right" size={13} /></button>
      </header>

      {#if breach.busy}
        <div class="b-state">
          <span class="tile raised round xl spin-wrap"><span class="spinner" aria-hidden="true"></span></span>
          <div>
            <p class="b-title">Checking {logins} password{logins === 1 ? "" : "s"}…</p>
            <p class="b-sub">Asking Have I Been Pwned, one hash prefix at a time.</p>
          </div>
        </div>
      {:else if breach.error}
        <div class="b-state">
          <span class="tile raised round xl" style:--c="var(--danger)"><Icon name="alert" size={18} /></span>
          <div>
            <p class="b-title">Couldn't check</p>
            <p class="b-sub">{breach.error}</p>
          </div>
        </div>
      {:else if breach.result && breach.result.breached.length === 0}
        <div class="b-state">
          <span class="tile raised round xl" style:--c="var(--ok)"><Icon name="check" size={18} /></span>
          <div>
            <p class="b-title">No known breaches</p>
            <p class="b-sub">
              {breach.result.checked} password{breach.result.checked === 1 ? "" : "s"} checked {checkedAgo}.
            </p>
          </div>
        </div>
      {:else if breach.result}
        <div class="b-state">
          <span class="tile raised round xl" style:--c="var(--danger)"><Icon name="alert" size={18} /></span>
          <div>
            <p class="b-title danger">
              {breach.result.breached.length} password{breach.result.breached.length === 1 ? "" : "s"} found in breaches
            </p>
            <p class="b-sub">Change {breach.result.breached.length === 1 ? "it" : "them"} now. Checked {checkedAgo}.</p>
          </div>
        </div>
        <ul class="b-list">
          {#each breach.result.breached as b (b.entryId)}
            <li>
              <button onclick={() => onOpen(b.entryId)}>
                <span class="b-name">{b.title}</span>
                <span class="b-count">seen {b.count.toLocaleString()}×</span>
              </button>
            </li>
          {/each}
        </ul>
      {:else}
        <p class="b-intro">
          {#if logins}
            See whether any of your {logins} login password{logins === 1 ? "" : "s"} appear in known data breaches. Only
            the first 5 characters of each password's hash leave {platform.mobile ? "this phone" : "your PC"}.
          {:else}
            Add a login and HideOS can check its password against known data breaches.
          {/if}
        </p>
      {/if}

      <button class="btn small pill b-btn" class:primary={!breach.result} onclick={onBreachCheck} disabled={breach.busy || logins === 0}>
        <Icon name="refresh" size={13} />
        {breach.busy ? "Checking…" : breach.result || breach.error ? "Check again" : "Check now"}
      </button>
    </section>
  </aside>

  <!-- Footer banner -->
  {#if devMode}
  <section class="glass banner">
    <span class="tile raised round banner-logo"><Icon name="terminal" size={22} /></span>
    <div class="banner-text">
      <h2 class="card-title">Use your keys from the terminal</h2>
      <p>
        <code>hide run --profile dev -- npm start</code> injects them as environment variables, with no
        <code>.env</code> file on disk.
      </p>
    </div>
    <button class="btn soft pill" onclick={onShowProfiles}>Set up a profile <Icon name="arrow-right" size={13} /></button>
  </section>
  {/if}
</div>
</div>

<style>
  .home-wrap {
    container: home / inline-size;
  }
  .home {
    display: grid;
    grid-template-columns: minmax(0, 1fr) 300px;
    grid-template-areas:
      "hero hero"
      "main side"
      "banner banner";
    align-items: start;
    gap: 18px;
  }
  .hero {
    grid-area: hero;
  }
  .main-col {
    grid-area: main;
    display: grid;
    gap: 18px;
    min-width: 0;
  }
  .side-col {
    grid-area: side;
    display: grid;
    gap: 18px;
  }
  .banner {
    grid-area: banner;
  }

  /* Hero */
  .hero {
    position: relative;
    overflow: hidden;
    padding: 26px 26px 22px;
    background:
      radial-gradient(420px 220px at 82% 30%, color-mix(in srgb, var(--accent) 12%, transparent), transparent 70%),
      var(--glass);
  }
  .hero-text {
    position: relative;
    z-index: 1;
    max-width: 60%;
  }
  h1 {
    margin: 0;
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .wave {
    display: inline-block;
    transform-origin: 70% 70%;
    animation: wave 1.6s var(--ease) 0.3s 1;
  }
  @keyframes wave {
    20% {
      transform: rotate(16deg);
    }
    40% {
      transform: rotate(-8deg);
    }
    60% {
      transform: rotate(12deg);
    }
    80% {
      transform: rotate(0);
    }
  }
  .hero-text p {
    margin: 6px 0 0;
    color: var(--text-2);
  }
  .art {
    position: absolute;
    top: -14px;
    right: 18px;
    width: 236px;
    height: auto;
    pointer-events: none;
  }
  .cloud circle {
    fill: color-mix(in srgb, var(--accent) 22%, transparent);
  }
  .s-front-a {
    stop-color: color-mix(in srgb, var(--accent) 30%, var(--surface));
  }
  .s-front-b {
    stop-color: color-mix(in srgb, var(--accent) 62%, var(--surface));
  }
  .s-side-a {
    stop-color: color-mix(in srgb, var(--accent) 72%, var(--surface));
  }
  .s-side-b {
    stop-color: color-mix(in srgb, var(--accent) 88%, #000);
  }
  .top {
    fill: color-mix(in srgb, var(--accent) 16%, var(--surface));
  }
  .door {
    fill: color-mix(in srgb, var(--surface) 30%, transparent);
    stroke: color-mix(in srgb, var(--surface) 70%, transparent);
    stroke-width: 1.2;
  }
  .dial {
    fill: color-mix(in srgb, var(--surface) 92%, transparent);
    stroke: color-mix(in srgb, var(--accent) 45%, var(--surface));
    stroke-width: 2;
  }
  .dial-in {
    fill: color-mix(in srgb, var(--accent) 70%, var(--surface));
  }
  .dial-tick {
    stroke: color-mix(in srgb, var(--accent) 55%, var(--surface));
    stroke-width: 1.6;
    stroke-linecap: round;
  }
  .handle {
    fill: color-mix(in srgb, var(--surface) 85%, transparent);
  }
  .key {
    fill: var(--chart-warn);
  }
  .key-hole {
    fill: var(--surface);
  }
  .spark {
    fill: color-mix(in srgb, var(--accent) 55%, var(--surface));
  }

  .stats {
    position: relative;
    z-index: 1;
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 14px;
    margin-top: 30px;
  }
  .stat {
    display: grid;
    gap: 6px;
    padding: 14px 16px 14px;
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-lg);
    background: color-mix(in srgb, var(--surface) 92%, transparent);
    box-shadow: var(--card-shadow);
    text-align: left;
    cursor: pointer;
    transition: transform var(--speed) var(--ease);
  }
  .stat:hover {
    transform: translateY(-2px);
  }
  .stat-head {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .stat-label {
    color: var(--text-2);
    font-size: 12.5px;
    font-weight: 550;
  }
  .stat-value {
    margin-top: 4px;
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.02em;
    font-variant-numeric: tabular-nums;
  }
  .stat-note {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
  }
  .stat-note.ok,
  .score-word.ok {
    color: var(--ok);
  }
  .stat-note.warn,
  .score-word.warn {
    color: var(--warn);
  }
  .stat-note.danger,
  .score-word.danger {
    color: var(--danger);
  }

  /* Widgets */
  .widget {
    padding: 18px 18px 16px;
  }
  .widget header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .duo {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 18px;
  }

  .quick,
  .activity,
  .types {
    display: grid;
    gap: 4px;
    margin: 12px 0 0;
    padding: 0;
    list-style: none;
  }
  .quick button,
  .activity button {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 8px 6px;
    border: 0;
    border-radius: var(--radius);
    background: transparent;
    color: var(--muted);
    text-align: left;
    cursor: pointer;
    transition: background var(--speed) var(--ease);
  }
  .quick button:hover,
  .activity button:hover {
    background: var(--surface-2);
  }
  .q-text,
  .a-text {
    flex: 1;
    min-width: 0;
    display: grid;
  }
  .q-title,
  .a-title {
    color: var(--text);
    font-weight: 600;
    font-size: 13px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .q-hint,
  .a-sub {
    color: var(--muted);
    font-size: 11.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .a-time {
    flex: none;
    color: var(--muted);
    font-size: 11.5px;
  }
  .none {
    padding: 18px 6px;
    color: var(--muted);
    font-size: 13px;
  }

  /* Health */
  .score-line {
    margin-top: 12px;
  }
  .score-num {
    font-size: 30px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .score-of {
    margin-left: 2px;
    color: var(--muted);
    font-weight: 600;
  }
  .score-word {
    display: flex;
    align-items: center;
    gap: 5px;
    margin: 2px 0 12px;
    color: var(--muted);
    font-size: 12.5px;
    font-weight: 600;
  }
  .meter,
  .bar {
    display: block;
    height: 8px;
    border-radius: var(--radius-pill);
    background: var(--surface-hover);
    overflow: hidden;
  }
  .meter span,
  .bar span {
    display: block;
    height: 100%;
    border-radius: inherit;
    background: var(--accent);
    transition: width 0.6s var(--ease);
  }
  .meter .ok {
    background: linear-gradient(90deg, color-mix(in srgb, var(--chart-ok) 55%, var(--surface)), var(--chart-ok));
  }
  .meter .warn {
    background: linear-gradient(90deg, color-mix(in srgb, var(--chart-warn) 55%, var(--surface)), var(--chart-warn));
  }
  .meter .danger {
    background: linear-gradient(90deg, color-mix(in srgb, var(--chart-danger) 55%, var(--surface)), var(--chart-danger));
  }
  .issues {
    display: grid;
    gap: 6px;
    margin: 14px 0 0;
  }
  .issues div {
    display: flex;
    justify-content: space-between;
    font-size: 12.5px;
  }
  .issues dt {
    color: var(--text-2);
  }
  .issues dd {
    margin: 0;
    font-weight: 700;
    color: var(--muted);
    font-variant-numeric: tabular-nums;
  }
  .issues dd.hot {
    color: var(--warn);
  }

  /* By type */
  .types li {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 6px 2px;
  }
  .t-body {
    flex: 1;
    display: grid;
    gap: 6px;
  }
  .t-row {
    display: flex;
    justify-content: space-between;
    font-size: 12.5px;
    font-weight: 600;
  }
  .t-pc {
    color: var(--text-2);
    font-variant-numeric: tabular-nums;
  }
  .bar {
    height: 6px;
  }

  /* Breach check */
  .breach {
    display: grid;
    gap: 12px;
  }
  .b-state {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .b-title {
    margin: 0;
    font-weight: 650;
    font-size: 13.5px;
  }
  .b-title.danger {
    color: var(--danger);
  }
  .b-sub,
  .b-intro {
    margin: 2px 0 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .b-intro {
    margin: 0;
    color: var(--text-2);
  }
  .b-list {
    display: grid;
    gap: 2px;
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .b-list button {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    width: 100%;
    padding: 7px 8px;
    border: 0;
    border-radius: var(--radius-sm);
    background: var(--danger-soft);
    color: var(--text);
    font-size: 12.5px;
    text-align: left;
    cursor: pointer;
  }
  .b-name {
    font-weight: 600;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .b-count {
    flex: none;
    color: var(--danger);
    font-weight: 600;
  }
  .b-btn {
    justify-self: start;
  }
  .spinner {
    width: 18px;
    height: 18px;
    border: 2px solid color-mix(in srgb, var(--accent) 25%, transparent);
    border-top-color: var(--accent);
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }

  /* Donut */
  .donut-wrap {
    display: flex;
    align-items: center;
    gap: 18px;
    margin-top: 14px;
  }
  .donut {
    flex: none;
    width: 128px;
    height: 128px;
  }
  .donut circle {
    fill: none;
    stroke-width: 14;
    stroke-linecap: round;
    transition: stroke-dasharray 0.6s var(--ease);
  }
  .donut .track {
    stroke: var(--surface-hover);
  }
  .donut text {
    text-anchor: middle;
    fill: var(--text);
  }
  .donut .big {
    font-size: 22px;
    font-weight: 700;
  }
  .donut .small {
    font-size: 9px;
    fill: var(--muted);
  }
  .legend {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 10px;
    margin: 0;
    padding: 0;
    list-style: none;
    font-size: 12.5px;
  }
  .legend li {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .sw {
    flex: none;
    width: 9px;
    height: 9px;
    border-radius: 50%;
  }
  .lbl {
    flex: 1;
    min-width: 0;
    color: var(--text-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .num {
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }
  .pc {
    color: var(--muted);
    font-weight: 500;
  }

  /* Banner */
  .banner {
    display: flex;
    align-items: center;
    gap: 18px;
    padding: 20px 24px;
  }
  .banner-logo {
    width: 56px;
    height: 56px;
  }
  .banner-text {
    flex: 1;
    min-width: 0;
  }
  .banner-text p {
    margin: 4px 0 0;
    color: var(--text-2);
    font-size: 12.5px;
  }
  code {
    padding: 1px 6px;
    border-radius: 6px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    font: 12px var(--mono);
    user-select: text;
  }

  .sync-note {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    margin-top: 10px;
    padding: 4px 11px;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    background: var(--surface);
    color: var(--text-2);
    font-size: 12.5px;
    font-weight: 550;
    cursor: pointer;
  }
  .sync-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--chart-ok);
  }
  .sync-note.busy .sync-dot {
    background: var(--accent);
    animation: pulse 1s ease-in-out infinite alternate;
  }
  .sync-note.bad {
    color: var(--danger);
  }
  .sync-note.bad .sync-dot {
    background: var(--danger);
  }
  @keyframes pulse {
    to {
      opacity: 0.3;
    }
  }

  /* Narrow windows: one column, widgets flow under the table. */
  @container home (max-width: 940px) {
    .home {
      grid-template-columns: minmax(0, 1fr);
      grid-template-areas: "hero" "main" "side" "banner";
    }
    .side-col {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
  }
  @container home (max-width: 760px) {
    .stats {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .art {
      width: 220px;
      opacity: 0.7;
    }
    .duo,
    .side-col {
      grid-template-columns: minmax(0, 1fr);
    }
    .banner {
      flex-wrap: wrap;
    }
  }

  /* Phones: tighter cards, the illustration tucked into the corner. */
  @media (max-width: 719.98px) {
    .home {
      gap: 14px;
    }
    .main-col,
    .side-col {
      gap: 14px;
    }
    .hero {
      padding: 18px 16px 16px;
    }
    .hero-text {
      max-width: 72%;
    }
    h1 {
      font-size: 20px;
    }
    .hero-text p {
      font-size: 13px;
    }
    .art {
      top: -4px;
      right: -26px;
      width: 150px !important;
      opacity: 0.55 !important;
    }
    .stats {
      gap: 10px;
      margin-top: 18px;
    }
    .stat {
      gap: 4px;
      padding: 12px;
    }
    .stat:hover {
      transform: none;
    }
    .stat-label {
      font-size: 12px;
      line-height: 1.25;
    }
    .stat-value {
      margin-top: 2px;
      font-size: 22px;
    }
    .widget {
      padding: 16px 14px 14px;
    }
    .quick button,
    .activity button {
      min-height: 52px;
    }
    .sync-note {
      min-height: 32px;
      max-width: 100%;
      white-space: nowrap;
    }
  }
</style>
