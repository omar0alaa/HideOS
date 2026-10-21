<script lang="ts">
  import { untrack } from "svelte";
  import {
    api,
    daysUntil,
    EXPIRING_SOON_DAYS,
    fieldKey,
    kindInfo,
    relativeTime,
    templateFor,
    type CustomField,
    type EntryDetail,
    type KeyCheck,
    type KeyTemplate,
    type SecretField,
  } from "$lib/api";
  import Icon from "./Icon.svelte";
  import TotpCode from "./TotpCode.svelte";

  let {
    detail,
    onCopy,
    onCopyText,
    onReveal,
    onEdit,
    onDelete,
    onFavorite,
    templates,
    onManage,
    onChanged,
  }: {
    detail: EntryDetail;
    templates: KeyTemplate[];
    onManage: (provider: string) => void;
    /** The entry was updated (e.g. an expiry reported by its provider). */
    onChanged: () => void;
    onCopy: (field: SecretField, label: string) => void;
    onCopyText: (value: string, label: string) => void;
    onReveal: (field: SecretField) => Promise<string | undefined>;
    onEdit: () => void;
    onDelete: () => void;
    onFavorite: () => void;
  } = $props();

  const REVEAL_FOR_MS = 30_000;
  let revealed = $state<Record<string, string>>({});
  let hideTimer: ReturnType<typeof setTimeout> | undefined;

  // Hide revealed values whenever another entry is selected.
  const id = $derived(detail.id);
  $effect(() => {
    void id;
    revealed = {};
    return () => clearTimeout(hideTimer);
  });

  async function toggle(field: SecretField) {
    const key = fieldKey(field);
    if (revealed[key] !== undefined) {
      const { [key]: _, ...rest } = revealed;
      revealed = rest;
      return;
    }
    const value = await onReveal(field);
    if (value === undefined) return;
    revealed = { ...revealed, [key]: value };
    clearTimeout(hideTimer);
    hideTimer = setTimeout(() => (revealed = {}), REVEAL_FOR_MS);
  }

  const info = $derived(kindInfo(detail.kind));
  const secretLabel = $derived(
    { password: "Password", api_key: "API key", token: "Token", totp: "Secret key", note: "Note" }[detail.kind],
  );
  const days = $derived(daysUntil(detail.expiresAt));
  const template = $derived(templateFor(templates, detail.provider));

  // Key validity check, offered for providers HideOS knows how to ask.
  let keySupported = $state(false);
  let keyResult = $state<KeyCheck | null>(null);
  let keyBusy = $state(false);
  $effect(() => {
    void id;
    // Only re-run for a different entry, not when this one reloads after a check.
    const { kind, provider } = untrack(() => detail);
    keyResult = null;
    keySupported = false;
    if ((kind === "api_key" || kind === "token") && provider) {
      api.keyCheckSupported(provider).then((ok) => (keySupported = ok)).catch(() => {});
    }
  });

  async function checkKey() {
    keyBusy = true;
    try {
      keyResult = await api.checkKey(detail.id);
      if (keyResult.updated) onChanged();
    } catch (e) {
      keyResult = { status: "unknown", reason: (e as Error).message, updated: false };
    } finally {
      keyBusy = false;
    }
  }

  const keyText = $derived.by(() => {
    const r = keyResult;
    if (!r) return null;
    if (r.status === "valid") {
      const parts = ["Works"];
      if (r.detail) parts.push(r.detail);
      if (r.scopes?.length) parts.push(r.scopes.join(", "));
      if (r.updated) parts.push("expiry updated");
      return { text: parts.join(" · "), tone: "ok" };
    }
    if (r.status === "invalid") {
      return { text: `Rejected by the provider (HTTP ${r.httpStatus}). It may be revoked or expired.`, tone: "danger" };
    }
    return { text: `Couldn't check: ${r.reason}`, tone: "muted" };
  });

  const fmtDate = (iso: string) =>
    new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
  const relative = relativeTime;
</script>

{#snippet secretRow(label: string, field: SecretField, multiline = false)}
  {@const shown = revealed[fieldKey(field)]}
  <div class="row">
    <div class="label">{label}</div>
    <div class="value">
      {#if shown !== undefined}
        {#if multiline}
          <pre class="mono revealed">{shown}</pre>
        {:else}
          <span class="mono revealed">{shown}</span>
        {/if}
      {:else}
        <span class="dots" aria-label="Hidden">••••••••••••</span>
      {/if}
    </div>
    <div class="actions">
      <button class="icon-btn" onclick={() => toggle(field)} title={shown !== undefined ? "Hide" : "Reveal"}>
        <Icon name={shown !== undefined ? "eye-off" : "eye"} />
      </button>
      <button class="icon-btn" onclick={() => onCopy(field, label)} title="Copy"><Icon name="copy" /></button>
    </div>
  </div>
{/snippet}

{#snippet customRow(f: CustomField)}
  {#if f.secret}
    {@render secretRow(f.name, { custom: f.name })}
  {:else}
    {@render textRow(f.name, f.value ?? "", () => onCopyText(f.value ?? "", f.name), true)}
  {/if}
{/snippet}

{#snippet codeRow(label: string)}
  <div class="row">
    <div class="label">{label}</div>
    <div class="value wide">
      <TotpCode id={detail.id} onCopy={() => onCopy("code", label)} />
    </div>
  </div>
{/snippet}

{#snippet textRow(label: string, value: string, copyAs: (() => void) | null = null, mono = false)}
  <div class="row">
    <div class="label">{label}</div>
    <div class="value" class:mono>{value}</div>
    <div class="actions">
      {#if copyAs}
        <button class="icon-btn" onclick={copyAs} title="Copy"><Icon name="copy" /></button>
      {/if}
    </div>
  </div>
{/snippet}

<article>
  <header>
    <span class="avatar" style:--c="var(--kind-{detail.kind})"><Icon name={info.icon} size={22} /></span>
    <div class="heading">
      <h1>{detail.title}</h1>
      <div class="meta-line">
        <span class="chip">{info.label}</span>
        {#if days !== null}
          {#if days < 0}
            <span class="chip danger"><Icon name="alert" size={11} /> Expired {fmtDate(detail.expiresAt!)}</span>
          {:else if days <= EXPIRING_SOON_DAYS}
            <span class="chip warn"><Icon name="clock" size={11} /> Expires {days === 0 ? "today" : `in ${days} day${days === 1 ? "" : "s"}`}</span>
          {:else}
            <span class="chip"><Icon name="clock" size={11} /> Expires {fmtDate(detail.expiresAt!)}</span>
          {/if}
        {/if}
        {#each detail.tags as tag (tag)}<span class="chip">#{tag}</span>{/each}
      </div>
    </div>
    <div class="head-actions">
      <button class="icon-btn fav" class:on={detail.favorite} onclick={onFavorite} title={detail.favorite ? "Remove from favorites" : "Add to favorites"}>
        <Icon name="star" />
      </button>
      <button class="btn small" onclick={onEdit}><Icon name="pencil" size={13} /> Edit</button>
      <button class="icon-btn danger" onclick={onDelete} title="Delete"><Icon name="trash" /></button>
    </div>
  </header>

  <section class="card">
    {#if detail.kind === "password"}
      {#if detail.username}
        {@render textRow("Username", detail.username, () => onCopy("username", "Username"))}
      {/if}
      {@render secretRow(secretLabel, "primary")}
      {#each detail.urls as url, i (url)}
        {@render textRow(i === 0 ? "Website" : "", url, () => onCopyText(url, "Website"))}
      {/each}
      {#if detail.hasTotp}
        {@render codeRow("2FA code")}
        {@render secretRow("2FA secret", "totp")}
      {/if}
    {:else if detail.kind === "api_key" || detail.kind === "token"}
      {@render secretRow(secretLabel, "primary")}
      {#if detail.provider}
        <div class="row">
          <div class="label">Provider</div>
          <div class="value">{template?.name ?? detail.provider}</div>
          <div class="actions">
            {#if keySupported}
              <button class="btn small ghost" onclick={checkKey} disabled={keyBusy} title="Ask the provider whether this key still works">
                {keyBusy ? "Checking…" : "Check key"}
              </button>
            {/if}
            {#if template}
              <button class="btn small ghost" onclick={() => onManage(detail.provider!)} title={template.manageUrl}>
                Manage keys <Icon name="external" size={12} />
              </button>
            {/if}
          </div>
        </div>
        {#if keyText}
          <div class="row">
            <div class="label">Status</div>
            <div class="value wide key-{keyText.tone}">
              <Icon name={keyText.tone === "ok" ? "check" : "alert"} size={13} />
              {keyText.text}
            </div>
          </div>
        {/if}
      {/if}
      {#if detail.envVar}
        {@render textRow("Env var", detail.envVar, () => onCopyText(detail.envVar!, "Env var name"), true)}
      {/if}
      {#if detail.scopes.length}
        {@render textRow("Scopes", detail.scopes.join(", "))}
      {/if}
    {:else if detail.kind === "totp"}
      {@render codeRow("Code")}
      {@render secretRow(secretLabel, "primary")}
      {#if detail.issuer}{@render textRow("Issuer", detail.issuer)}{/if}
      {#if detail.account}{@render textRow("Account", detail.account)}{/if}
      {@render textRow("Settings", `${detail.digits} digits · every ${detail.period} s`)}
    {:else}
      {@render secretRow(secretLabel, "primary", true)}
    {/if}

    {#each detail.fields as f (f.name)}
      {@render customRow(f)}
    {/each}
  </section>

  {#if detail.hasNotes}
    <section class="card">
      {@render secretRow("Notes", "notes", true)}
    </section>
  {/if}

  <section class="facts">
    <div><span>Created</span>{fmtDate(detail.created)}</div>
    <div><span>Modified</span>{relative(detail.updated)}</div>
    <div><span>Last used</span>{detail.lastUsed ? relative(detail.lastUsed) : "Never"}</div>
    {#if detail.historyCount}
      <div><span>History</span>{detail.historyCount} previous value{detail.historyCount === 1 ? "" : "s"}</div>
    {/if}
  </section>
</article>

<style>
  article {
    max-width: 760px;
    padding: 28px 32px 40px;
  }
  header {
    display: flex;
    align-items: flex-start;
    gap: 16px;
    margin-bottom: 22px;
  }
  .avatar {
    flex: none;
    display: grid;
    place-items: center;
    width: 48px;
    height: 48px;
    border-radius: 13px;
    color: var(--c);
    background: color-mix(in srgb, var(--c) 14%, transparent);
  }
  .heading {
    flex: 1;
    min-width: 0;
  }
  h1 {
    margin: 2px 0 7px;
    font-size: 21px;
    font-weight: 650;
    letter-spacing: -0.01em;
    overflow-wrap: anywhere;
    user-select: text;
  }
  .meta-line {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .head-actions {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .fav.on :global(svg) {
    fill: currentColor;
  }
  .icon-btn.danger:hover {
    color: var(--danger);
    background: var(--danger-soft);
  }
  .card {
    margin-bottom: 14px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
  }
  .row {
    display: grid;
    grid-template-columns: 112px 1fr auto;
    align-items: center;
    gap: 12px;
    min-height: 50px;
    padding: 8px 10px 8px 18px;
  }
  .row + .row {
    border-top: 1px solid var(--border);
  }
  .label {
    color: var(--muted);
    font-size: 12.5px;
    font-weight: 550;
  }
  .value.wide {
    grid-column: 2 / 4;
  }
  .key-ok,
  .key-danger,
  .key-muted {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
  }
  .key-ok {
    color: var(--ok);
  }
  .key-danger {
    color: var(--danger);
  }
  .key-muted {
    color: var(--muted);
  }
  .value {
    min-width: 0;
    overflow-wrap: anywhere;
    user-select: text;
  }
  .dots {
    color: var(--text-2);
    letter-spacing: 0.12em;
  }
  .revealed {
    color: var(--text);
  }
  pre.revealed {
    margin: 0;
    white-space: pre-wrap;
    font-family: var(--mono);
  }
  .actions {
    display: flex;
    gap: 2px;
    opacity: 0.85;
  }
  .row:hover .actions {
    opacity: 1;
  }
  .facts {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(150px, 1fr));
    gap: 14px;
    padding: 6px 4px;
    color: var(--text-2);
    font-size: 13px;
  }
  .facts span {
    display: block;
    margin-bottom: 2px;
    color: var(--muted);
    font-size: 11.5px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }

  /* Phones: the label sits above its value, the buttons stay on the right. */
  @media (max-width: 719.98px) {
    article {
      padding: 8px 16px 28px;
    }
    header {
      gap: 12px;
      margin-bottom: 18px;
    }
    h1 {
      font-size: 19px;
    }
    .head-actions {
      gap: 0;
      margin-right: -6px;
    }
    .row {
      grid-template-columns: minmax(0, 1fr) auto;
      gap: 2px 6px;
      min-height: 64px;
      padding: 10px 6px 10px 16px;
    }
    .label {
      grid-column: 1;
      grid-row: 1;
      font-size: 12px;
    }
    .value {
      grid-column: 1;
      grid-row: 2;
    }
    .value.wide {
      grid-column: 1 / 3;
    }
    .actions {
      grid-column: 2;
      grid-row: 1 / 3;
      opacity: 1;
    }
    .facts {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      padding: 6px 4px;
    }
  }
</style>
