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
  }: {
    entries: EntrySummary[];
    onOpen: (id: string) => void;
    onError: (e: unknown) => void;
    onEntriesChanged: () => void;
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
    <span class="avatar" style:--c="var(--kind-{entry.kind})"><Icon name={kindInfo(entry.kind).icon} size={14} /></span>
    <span class="title">{entry.title}</span>
    <span class="detail {toneClass}">{detail}</span>
  </button>
{/snippet}

{#snippet card(icon: IconName, title: string, hint: string, toneClass: string, body: Snippet)}
  <section class="card">
    <header class={toneClass}>
      <span class="card-icon"><Icon name={icon} size={15} /></span>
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
    <div class="head">
      <div class="score {tone}">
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

    <section class="card online">
      <header>
        <span class="card-icon"><Icon name="globe" size={15} /></span>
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
  .pane {
    grid-column: 2 / 4;
    min-height: 0;
    overflow: auto;
    background: var(--bg);
  }
  .inner {
    max-width: 820px;
    display: grid;
    gap: 14px;
    padding: 26px 32px 40px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 18px;
    margin-bottom: 6px;
  }
  .score {
    display: flex;
    align-items: baseline;
    justify-content: center;
    width: 84px;
    height: 84px;
    padding-top: 22px;
    border-radius: 50%;
    border: 5px solid var(--border-strong);
  }
  .score.ok {
    border-color: var(--ok);
  }
  .score.warn {
    border-color: var(--warn);
  }
  .score.danger {
    border-color: var(--danger);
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
    font-size: 20px;
    font-weight: 650;
  }
  .head-text p {
    margin: 0;
    color: var(--text-2);
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
  }
  .card header {
    display: flex;
    gap: 12px;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
  }
  .card-icon {
    flex: none;
    display: grid;
    place-items: center;
    width: 30px;
    height: 30px;
    border-radius: 8px;
    background: var(--surface-2);
    color: var(--text-2);
  }
  header.danger .card-icon {
    background: var(--danger-soft);
    color: var(--danger);
  }
  header.warn .card-icon {
    background: var(--warn-soft);
    color: var(--warn);
  }
  h3 {
    margin: 0;
    font-size: 14px;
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
    padding: 9px 16px;
    border: 0;
    border-bottom: 1px solid var(--border);
    background: transparent;
    text-align: left;
    cursor: pointer;
  }
  .row:last-child {
    border-bottom: 0;
  }
  .row:hover {
    background: var(--surface-2);
  }
  .avatar {
    flex: none;
    display: grid;
    place-items: center;
    width: 24px;
    height: 24px;
    border-radius: 6px;
    color: var(--c);
    background: color-mix(in srgb, var(--c) 14%, transparent);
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
    border-top: 3px solid var(--surface-2);
  }
  .check {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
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
    border-bottom: 1px solid var(--border);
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
    padding: 10px 16px;
    color: var(--ok);
    font-size: 13px;
  }
  .online .results:last-child,
  .online .check:last-child {
    border-bottom: 0;
  }
</style>
