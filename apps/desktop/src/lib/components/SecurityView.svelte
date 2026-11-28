<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import {
    api,
    kindInfo,
    type BreachResult,
    type EntryRef,
    type EntrySummary,
    type HealthReport,
    type IconName,
    type KeyCheck,
  } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";

  let {
    entries,
    onOpen,
    onError,
    onEntriesChanged,
    onShowActivity,
  }: {
    entries: EntrySummary[];
    onOpen: (id: string) => void;
    onError: (e: unknown) => void;
    onEntriesChanged: () => void;
    /** The activity log; on phones this is the way there. */
    onShowActivity?: () => void;
  } = $props();

  let report = $state<HealthReport | null>(null);
  let breach = $state<BreachResult | null>(null);
  let breachBusy = $state(false);
  let supported = $state<Set<string>>(new Set());
  let keyResults = $state<Record<string, KeyCheck>>({});
  let keysBusy = $state(false);

  const logins = $derived(entries.filter((e) => e.kind === "password").length);
  const checkable = $derived(
    entries.filter(
      (e) => (e.kind === "api_key" || e.kind === "token") && e.provider && supported.has(e.provider.toLowerCase()),
    ),
  );
  const issues = $derived(
    report
      ? report.expired.length +
          report.expiring.length +
          report.weak.length +
          report.reused.reduce((n, g) => n + g.length, 0) +
          report.duplicateKeys.reduce((n, g) => n + g.length, 0) +
          report.keysToRotate.length +
          report.oldPasswords.length
      : 0,
  );
  const tone = $derived(!report ? "" : report.score >= 80 ? "ok" : report.score >= 50 ? "warn" : "danger");

  async function load() {
    try {
      report = await api.healthReport();
    } catch (e) {
      onError(e);
    }
  }

  async function loadSupported() {
    const providers = [...new Set(entries.map((e) => e.provider?.toLowerCase()).filter((p): p is string => !!p))];
    const results = await Promise.all(providers.map((p) => api.keyCheckSupported(p).catch(() => false)));
    supported = new Set(providers.filter((_, i) => results[i]));
  }

  async function runBreachCheck() {
    breachBusy = true;
    try {
      breach = await api.breachCheck();
    } catch (e) {
      onError(e);
    } finally {
      breachBusy = false;
    }
  }

  async function runKeyChecks() {
    keysBusy = true;
    keyResults = {};
    let updated = 0;
    for (const e of checkable) {
      try {
        const result = await api.checkKey(e.id);
        keyResults = { ...keyResults, [e.id]: result };
        if (result.updated) updated++;
      } catch (err) {
        keyResults = { ...keyResults, [e.id]: { status: "unknown", reason: (err as Error).message, updated: false } };
      }
    }
    keysBusy = false;
    if (updated) {
      toast(`Updated ${updated} expiry date${updated === 1 ? "" : "s"} from the providers`);
      onEntriesChanged();
      load();
    }
  }

  function keyLabel(r: KeyCheck): { text: string; tone: string } {
    if (r.status === "valid") {
      const parts = ["Works"];
      if (r.detail) parts.push(r.detail);
      if (r.expiresAt) parts.push(`expires ${new Date(r.expiresAt).toLocaleDateString()}`);
      return { text: parts.join(" · "), tone: "ok" };
    }
    if (r.status === "invalid") return { text: `Rejected (HTTP ${r.httpStatus}): revoked or expired?`, tone: "danger" };
    return { text: `Couldn't check: ${r.reason}`, tone: "muted" };
  }

  const days = (n: number) => `${n} day${n === 1 ? "" : "s"}`;

  onMount(() => {
    load();
    loadSupported();
  });
</script>

{#snippet entryRow(entry: EntryRef, detail: string, toneClass = "")}
  <button class="row" onclick={() => onOpen(entry.id)}>
    <span class="tile raised round sm" style:--c="var(--kind-{entry.kind})"><Icon name={kindInfo(entry.kind).icon} size={13} /></span>
    <span class="title">{entry.title}</span>
    <span class="detail {toneClass}">{detail}</span>
  </button>
{/snippet}

{#snippet card(icon: IconName, title: string, hint: string, toneClass: string, body: Snippet)}
  <section class="card glass">
    <header class={toneClass}>
      <span class="tile raised round card-icon"><Icon name={icon} size={15} /></span>
      <div>
        <h3>{title}</h3>
        <p>{hint}</p>
      </div>
    </header>
    {@render body()}
  </section>
{/snippet}

<div class="pane">
  <div class="inner">
    <div class="head glass">
      <div class="score {tone}" style:--p={report?.score ?? 0}>
        <span class="num">{report?.score ?? "–"}</span>
        <span class="of">/100</span>
      </div>
      <div class="head-text">
        <h2>Vault health</h2>
        <p>
          {#if !report}Checking…{:else if issues === 0}No issues found. Nice.{:else}{issues} thing{issues === 1 ? "" : "s"} to look at, most important first.{/if}
        </p>
      </div>
      <button class="btn small" onclick={load}><Icon name="refresh" size={13} /> Refresh</button>
    </div>

    {#if onShowActivity}
      <button class="glass activity-link" onclick={onShowActivity}>
        <span class="tile raised round card-icon"><Icon name="activity" size={15} /></span>
        <span class="link-text">
          <strong>Activity</strong>
          <span>What took a secret and when, and every unlock and wrong try</span>
        </span>
        <Icon name="chevron-right" size={16} />
      </button>
    {/if}

    {#if report}
      {#if report.expired.length}
        {#snippet expiredBody()}
          {#each report!.expired as x (x.entry.id)}{@render entryRow(x.entry, `expired ${days(-x.daysLeft)} ago`, "danger")}{/each}
        {/snippet}
        {@render card("alert", "Expired", "These no longer work. Rotate them and update the entries.", "danger", expiredBody)}
      {/if}
      {#if report.expiring.length}
        {#snippet expiringBody()}
          {#each report!.expiring as x (x.entry.id)}{@render entryRow(x.entry, x.daysLeft === 0 ? "today" : `in ${days(x.daysLeft)}`, "warn")}{/each}
        {/snippet}
        {@render card("clock", "Expiring soon", "Create replacements before they stop working.", "warn", expiringBody)}
      {/if}
      {#if report.weak.length}
        {#snippet weakBody()}
          {#each report!.weak as w (w.entry.id)}{@render entryRow(w.entry, w.warning ?? ["Trivial to guess", "Very weak", "Weak"][Math.min(w.score, 2)])}{/each}
        {/snippet}
        {@render card("lock", "Weak passwords", "Easy to guess. Replace them with generated ones.", "danger", weakBody)}
      {/if}
      {#if report.reused.length}
        {#snippet reusedBody()}
          {#each report!.reused as group, i (i)}
            <div class="group">
              {#each group as entry (entry.id)}{@render entryRow(entry, `shared by ${group.length} logins`)}{/each}
            </div>
          {/each}
        {/snippet}
        {@render card("layers", "Reused passwords", "One leak exposes every account sharing it.", "danger", reusedBody)}
      {/if}
      {#if report.duplicateKeys.length}
        {#snippet dupeBody()}
          {#each report!.duplicateKeys as group, i (i)}
            <div class="group">
              {#each group as entry (entry.id)}{@render entryRow(entry, `same key in ${group.length} entries`, "warn")}{/each}
            </div>
          {/each}
        {/snippet}
        {@render card(
          "key",
          "Duplicate API keys",
          "The same key is saved more than once. Keep one entry, so rotating it never leaves a stale copy behind.",
          "warn",
          dupeBody,
        )}
      {/if}
      {#if report.keysToRotate.length}
        {#snippet rotateBody()}
          {#each report!.keysToRotate as x (x.entry.id)}{@render entryRow(x.entry, `${days(x.ageDays)} old`)}{/each}
        {/snippet}
        {@render card("key", "Keys due for rotation", "API keys and tokens unchanged for over 90 days.", "warn", rotateBody)}
      {/if}
      {#if report.oldPasswords.length}
        {#snippet oldBody()}
          {#each report!.oldPasswords as x (x.entry.id)}{@render entryRow(x.entry, `${days(x.ageDays)} old`)}{/each}
        {/snippet}
        {@render card("clock", "Old passwords", "Unchanged for over a year.", "", oldBody)}
      {/if}
    {/if}

    <section class="card glass online">
      <header>
        <span class="tile raised round card-icon"><Icon name="globe" size={15} /></span>
        <div>
          <h3>Online checks</h3>
          <p>These run only when you click, and only send what's described.</p>
        </div>
      </header>

      <div class="check">
        <div class="check-text">
          <strong>Breached passwords</strong>
          <span>
            Checks your {logins} login password{logins === 1 ? "" : "s"} against Have I Been Pwned. Only the first
            5 characters of each password's SHA-1 hash leave this device.
          </span>
        </div>
        <button class="btn small" onclick={runBreachCheck} disabled={breachBusy || logins === 0}>
          {breachBusy ? "Checking…" : "Check"}
        </button>
      </div>
      {#if breach}
        <div class="results">
          {#each breach.breached as b (b.entryId)}
            <button class="row" onclick={() => onOpen(b.entryId)}>
              <span class="title">{b.title}</span>
              <span class="detail danger">seen {b.count.toLocaleString()} times in breaches</span>
            </button>
          {:else}
            <p class="good"><Icon name="check" size={14} /> None of your {breach.checked} passwords appear in known breaches.</p>
          {/each}
        </div>
      {/if}

      <div class="check">
        <div class="check-text">
          <strong>Do my keys still work?</strong>
          <span>
            Asks each provider about its own keys ({checkable.length} supported). A key is only ever sent to the
            company that issued it. GitHub and GitLab also report expiry dates, which are saved.
          </span>
        </div>
        <button class="btn small" onclick={runKeyChecks} disabled={keysBusy || checkable.length === 0}>
          {keysBusy ? "Checking…" : "Check"}
        </button>
      </div>
      {#if Object.keys(keyResults).length}
        <div class="results">
          {#each checkable as e (e.id)}
            {#if keyResults[e.id]}
              {@const label = keyLabel(keyResults[e.id])}
              <button class="row" onclick={() => onOpen(e.id)}>
                <span class="title">{e.title}</span>
                <span class="detail {label.tone}">{label.text}</span>
              </button>
            {/if}
          {/each}
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
  .inner {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(360px, 1fr));
    align-items: start;
    gap: 18px;
  }
  .head,
  .activity-link,
  .online {
    grid-column: 1 / -1;
  }
  .activity-link {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 14px 18px;
    color: var(--muted);
    text-align: left;
    cursor: pointer;
    transition: background var(--speed) var(--ease);
  }
  .activity-link:hover {
    background: var(--surface-2);
  }
  .link-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
    font-size: 12.5px;
  }
  .link-text strong {
    color: var(--text);
    font-size: 14.5px;
    font-weight: 650;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 20px;
    padding: 22px 26px;
    background:
      radial-gradient(420px 200px at 90% 0%, color-mix(in srgb, var(--accent) 12%, transparent), transparent 70%),
      var(--glass);
  }
  /* A ring gauge: the filled arc is the score. */
  .score {
    --fill: var(--accent);
    position: relative;
    flex: none;
    display: flex;
    align-items: baseline;
    justify-content: center;
    width: 92px;
    height: 92px;
    padding-top: 26px;
    border-radius: 50%;
    background: conic-gradient(var(--fill) calc(var(--p) * 1%), var(--surface-hover) 0);
  }
  .score::before {
    content: "";
    position: absolute;
    inset: 9px;
    border-radius: 50%;
    background: var(--surface);
    box-shadow: inset 0 1px 3px rgb(0 0 0 / 0.06);
  }
  .score > * {
    position: relative;
  }
  .score.ok {
    --fill: var(--chart-ok);
  }
  .score.warn {
    --fill: var(--chart-warn);
  }
  .score.danger {
    --fill: var(--chart-danger);
  }
  .num {
    font-size: 26px;
    font-weight: 700;
  }
  .of {
    color: var(--muted);
    font-size: 11px;
  }
  .head-text {
    flex: 1;
  }
  h2 {
    margin: 0 0 3px;
    font-size: 22px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .head-text p {
    margin: 0;
    color: var(--text-2);
  }
  .card {
    overflow: hidden;
  }
  .card header {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 16px 18px 12px;
  }
  header.danger .card-icon {
    --c: var(--danger);
  }
  header.warn .card-icon {
    --c: var(--warn);
  }
  h3 {
    margin: 0;
    font-size: 14.5px;
    font-weight: 650;
  }
  header p {
    margin: 1px 0 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 10px 18px;
    border: 0;
    border-top: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
    background: transparent;
    text-align: left;
    cursor: pointer;
    transition: background var(--speed) var(--ease);
  }
  .row:hover {
    background: var(--surface-2);
  }
  .title {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-weight: 550;
  }
  .detail {
    color: var(--muted);
    font-size: 12.5px;
    text-align: right;
  }
  .detail.danger {
    color: var(--danger);
  }
  .detail.warn {
    color: var(--warn);
  }
  .detail.ok {
    color: var(--ok);
  }
  .group + .group {
    border-top: 4px solid var(--surface-2);
  }
  .check {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 14px 18px;
    border-top: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
  }
  .check-text {
    flex: 1;
    display: grid;
    gap: 2px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .check-text strong {
    color: var(--text);
    font-size: 13.5px;
  }
  .results {
    background: var(--surface-2);
  }
  .results .row:hover {
    background: var(--surface-hover);
  }
  .good {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    padding: 10px 18px;
    color: var(--ok);
    font-size: 13px;
  }

  /* Phones: one column; the Refresh button goes under the summary. */
  @media (max-width: 719.98px) {
    .inner {
      grid-template-columns: minmax(0, 1fr);
      gap: 14px;
    }
    .head {
      display: grid;
      grid-template-columns: auto minmax(0, 1fr);
      gap: 10px 16px;
      padding: 18px 16px;
    }
    .score {
      grid-row: span 2;
      width: 84px;
      height: 84px;
      padding-top: 23px;
    }
    .num {
      font-size: 24px;
    }
    h2 {
      font-size: 20px;
    }
    .head-text p {
      font-size: 13px;
    }
    .head .btn {
      justify-self: start;
    }
    .card header {
      padding: 14px 16px 10px;
    }
    .row {
      min-height: 48px;
      padding: 10px 16px;
    }
    .detail {
      max-width: 55%;
    }
    .check {
      flex-wrap: wrap;
      gap: 10px;
      padding: 14px 16px;
    }
    .check .btn {
      flex: 1 1 100%;
    }
  }
</style>
