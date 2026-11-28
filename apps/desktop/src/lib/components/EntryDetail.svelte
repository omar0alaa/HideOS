<script lang="ts">
  import { untrack } from "svelte";
  import {
    api,
    ApiError,
    brandName,
    daysUntil,
    EXPIRING_SOON_DAYS,
    fieldKey,
    formatSize,
    kindInfo,
    MAX_ATTACHMENTS_PER_ENTRY,
    relativeTime,
    templateFor,
    type Attachment,
    type CustomField,
    type EntryDetail,
    type IdentityInfo,
    type KeyCheck,
    type KeyTemplate,
    type Kind,
    type SecretField,
  } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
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
    onDecryptFile,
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
    /** A file key: open the Files tool with this key (desktop only). */
    onDecryptFile?: () => void;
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
  const SECRET_LABELS: Record<Kind, string> = {
    password: "Password",
    api_key: "API key",
    token: "Token",
    totp: "Secret key",
    note: "Note",
    card: "Card number",
    ssh_key: "Private key",
    identity: "",
    passkey: "",
    file_key: "",
  };
  const secretLabel = $derived(SECRET_LABELS[detail.kind]);
  // A card counts as expired after its expiry month, whatever the entry's own date.
  const expiry = $derived(detail.validUntil ?? detail.expiresAt);
  const days = $derived(daysUntil(expiry));

  const IDENTITY_ROWS: { key: keyof IdentityInfo; label: string }[] = [
    { key: "fullName", label: "Name" },
    { key: "email", label: "Email" },
    { key: "phone", label: "Phone" },
    { key: "company", label: "Company" },
    { key: "address1", label: "Address" },
    { key: "address2", label: "Address line 2" },
    { key: "city", label: "City" },
    { key: "region", label: "State or region" },
    { key: "postalCode", label: "Postal code" },
    { key: "country", label: "Country" },
  ];

  /** "4242 4242 4242 4242": a revealed card number, in groups of four. */
  const groupDigits = (n: string) => n.replace(/(\d{4})(?=\d)/g, "$1 ");

  /** "Ed25519", "RSA", "ECDSA" for an SSH key type. */
  function keyTypeName(t: string): string {
    if (t.includes("ed25519")) return t.startsWith("sk-") ? "Ed25519 (security key)" : "Ed25519";
    if (t.includes("ecdsa")) return t.startsWith("sk-") ? "ECDSA (security key)" : "ECDSA";
    if (t === "ssh-rsa") return "RSA";
    if (t === "ssh-dss") return "DSA";
    return t;
  }

  // Attachments: Rust reads and writes the files; only names and sizes come here.
  const attachments = $derived(detail.attachments ?? []);
  let attachBusy = $state(false);
  let confirmRemove = $state<string | null>(null);
  $effect(() => {
    void id;
    confirmRemove = null;
  });

  function failed(e: unknown) {
    // A locked vault is noticed by the next load, which goes back to the unlock screen.
    if (e instanceof ApiError && e.kind === "locked") onChanged();
    else toast((e as Error).message, "error");
  }

  async function addAttachment() {
    attachBusy = true;
    try {
      const added = await api.attachmentAdd(detail.id);
      if (added) {
        toast(`Attached “${added.name}”`);
        onChanged();
      }
    } catch (e) {
      failed(e);
    } finally {
      attachBusy = false;
    }
  }

  async function saveAttachment(a: Attachment) {
    try {
      const name = await api.attachmentSave(detail.id, a.id);
      if (name) toast(`Saved a copy as “${name}”`);
    } catch (e) {
      failed(e);
    }
  }

  async function removeAttachment(a: Attachment) {
    confirmRemove = null;
    try {
      await api.attachmentRemove(detail.id, a.id);
      toast(`Removed “${a.name}”`);
      onChanged();
    } catch (e) {
      failed(e);
    }
  }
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

{#snippet cardNumberRow(brand: string, last4: string)}
  {@const shown = revealed[fieldKey("primary")]}
  <div class="row">
    <div class="label">Card number</div>
    <div class="value">
      {#if brand}<span class="brand">{brandName(brand)}</span>{/if}
      {#if shown !== undefined}
        <span class="mono revealed">{groupDigits(shown)}</span>
      {:else}
        <span class="mono"><span class="dots" aria-label="Hidden">•••• •••• ••••</span> {last4}</span>
      {/if}
    </div>
    <div class="actions">
      <button class="icon-btn" onclick={() => toggle("primary")} title={shown !== undefined ? "Hide" : "Reveal"}>
        <Icon name={shown !== undefined ? "eye-off" : "eye"} />
      </button>
      <button class="icon-btn" onclick={() => onCopy("primary", "Card number")} title="Copy"><Icon name="copy" /></button>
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
        {#if days !== null && expiry}
          {#if days < 0}
            <span class="chip danger"><Icon name="alert" size={11} /> Expired {detail.card?.expiry && expiry !== detail.expiresAt ? detail.card.expiry : fmtDate(expiry)}</span>
          {:else if days <= EXPIRING_SOON_DAYS}
            <span class="chip warn"><Icon name="clock" size={11} /> Expires {days === 0 ? "today" : `in ${days} day${days === 1 ? "" : "s"}`}</span>
          {:else if !detail.card}
            <!-- A card's expiry month is in its details already. -->
            <span class="chip"><Icon name="clock" size={11} /> Expires {fmtDate(expiry)}</span>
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
    {:else if detail.card}
      {@const c = detail.card}
      {#if c.holder}{@render textRow("Name on card", c.holder, () => onCopyText(c.holder, "Name"))}{/if}
      {@render cardNumberRow(c.brand, c.last4)}
      {#if c.expiry}{@render textRow("Expiry", c.expiry, () => onCopyText(c.expiry, "Expiry"), true)}{/if}
      {#if c.hasCvv}{@render secretRow("Security code", "cvv")}{/if}
      {#if c.hasPin}{@render secretRow("PIN", "pin")}{/if}
    {:else if detail.identity}
      {@const person = detail.identity}
      {#each IDENTITY_ROWS.filter((r) => person[r.key]) as r (r.key)}
        {@render textRow(r.label, person[r.key], () => onCopyText(person[r.key], r.label))}
      {:else}
        {@render textRow("Details", "Nothing filled in yet")}
      {/each}
    {:else if detail.sshKey}
      {@const k = detail.sshKey}
      {@render textRow("Type", keyTypeName(k.keyType))}
      {@render textRow("Fingerprint", k.fingerprint, () => onCopyText(k.fingerprint, "Fingerprint"), true)}
      <div class="row">
        <div class="label">Public key</div>
        <div class="value mono key">{k.publicKey}</div>
        <div class="actions">
          <button class="btn small ghost" onclick={() => onCopyText(k.publicKey, "Public key")}>
            <Icon name="copy" size={13} /> Copy public key
          </button>
        </div>
      </div>
      {@render secretRow(secretLabel, "primary", true)}
    {:else if detail.passkey}
      {@const p = detail.passkey}
      {@render textRow("Website", p.rpName && p.rpName !== p.rpId ? `${p.rpName} (${p.rpId})` : p.rpId)}
      {@render textRow("User name", p.userName, () => onCopyText(p.userName, "User name"))}
      {#if p.userDisplayName && p.userDisplayName !== p.userName}{@render textRow("Display name", p.userDisplayName)}{/if}
      {@render textRow("Created", fmtDate(detail.created))}
    {:else if detail.fileKey}
      {@const f = detail.fileKey}
      {@render textRow("File", f.fileName)}
      {@render textRow("Size", formatSize(f.fileSize))}
    {:else}
      {@render secretRow(secretLabel, "primary", true)}
    {/if}

    {#each detail.fields as f (f.name)}
      {@render customRow(f)}
    {/each}

    {#each detail.warnings ?? [] as w (w)}
      <div class="row warning" role="status">
        <div class="label"><Icon name="alert" size={14} /></div>
        <div class="value wide">{w}</div>
      </div>
    {/each}
  </section>

  {#if detail.passkey || detail.fileKey}
    <p class="kept-note">
      <Icon name="lock" size={13} />
      {detail.passkey ? "The passkey's key never leaves HideOS: it's used to sign in, not shown or copied." : "The key stays in HideOS and is used to open the file."}
    </p>
  {/if}
  {#if detail.fileKey}
    {#if onDecryptFile}
      <button class="btn decrypt-btn" type="button" onclick={onDecryptFile}><Icon name="file-lock" size={14} /> Decrypt a file with this key…</button>
    {/if}
    <p class="kept-note top">
      <Icon name="alert" size={13} />
      This key is the only way to open its file. Delete the entry and, once it leaves the Trash, the file can't be opened by anyone.
    </p>
  {/if}

  {#if detail.hasNotes}
    <section class="card">
      {@render secretRow("Notes", "notes", true)}
    </section>
  {/if}

  <section class="card attachments" aria-label="Attachments">
    <div class="att-head">
      <span class="att-title"><Icon name="paperclip" size={14} /> Attachments</span>
      <button
        class="btn small"
        onclick={addAttachment}
        disabled={attachBusy || attachments.length >= MAX_ATTACHMENTS_PER_ENTRY}
        title={attachments.length >= MAX_ATTACHMENTS_PER_ENTRY ? `An entry can hold ${MAX_ATTACHMENTS_PER_ENTRY} files` : "Attach a file up to 1 MB"}
      >
        <Icon name="plus" size={13} /> {attachBusy ? "Adding…" : "Add file"}
      </button>
    </div>
    {#each attachments as a (a.id)}
      <div class="row att">
        <div class="att-name">
          <span class="att-file">{a.name}</span>
          <span class="att-meta">{formatSize(a.size)} · added {fmtDate(a.added)}</span>
        </div>
        <div class="actions">
          {#if confirmRemove === a.id}
            <button class="btn small danger" onclick={() => removeAttachment(a)}>Remove</button>
            <button class="btn small ghost" onclick={() => (confirmRemove = null)}>Keep</button>
          {:else}
            <button class="icon-btn" onclick={() => saveAttachment(a)} title="Save a copy"><Icon name="download" /></button>
            <button class="icon-btn danger" onclick={() => (confirmRemove = a.id)} title="Remove"><Icon name="trash" /></button>
          {/if}
        </div>
      </div>
    {:else}
      <p class="att-empty">Keep small files with this entry, like a scan or a recovery sheet. Up to 1 MB each.</p>
    {/each}
  </section>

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
  .brand {
    margin-right: 8px;
    color: var(--text-2);
    font-size: 12.5px;
    font-weight: 600;
  }
  .value.key {
    font-size: 12px;
    word-break: break-all;
  }
  .warning,
  .warning .label {
    color: var(--warn);
  }
  .warning .label {
    display: flex;
  }
  .kept-note {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: -4px 4px 14px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .kept-note.top {
    align-items: flex-start;
  }
  .kept-note.top :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .decrypt-btn {
    width: 100%;
    margin: 0 0 12px;
  }
  .att-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 10px 10px 10px 18px;
  }
  .att-head + .row {
    border-top: 1px solid var(--border);
  }
  .att-title {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    color: var(--muted);
    font-size: 12.5px;
    font-weight: 550;
  }
  .row.att {
    grid-template-columns: minmax(0, 1fr) auto;
  }
  .att-name {
    display: grid;
    gap: 1px;
    min-width: 0;
  }
  .att-file {
    font-weight: 550;
    overflow-wrap: anywhere;
    user-select: text;
  }
  .att-meta {
    color: var(--muted);
    font-size: 12px;
  }
  .att-empty {
    margin: 0;
    padding: 0 18px 14px;
    color: var(--muted);
    font-size: 13px;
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
    .row.att {
      min-height: 56px;
    }
    .att-head {
      padding: 10px 6px 10px 16px;
    }
    .att-empty {
      padding: 0 16px 14px;
    }
    .facts {
      grid-template-columns: repeat(2, minmax(0, 1fr));
      padding: 6px 4px;
    }
  }
</style>
