<script lang="ts">
  import { untrack } from "svelte";
  import {
    api,
    brandName,
    detectTemplate,
    KINDS,
    inSentence,
    kindInfo,
    MAX_CUSTOM_FIELDS,
    templateFor,
    type CustomFieldInput,
    type EntryDetail,
    type EntryInput,
    type EntryRef,
    type IdentityInfo,
    type KeyTemplate,
    type Kind,
    type SecretField,
  } from "$lib/api";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import { CameraDenied, canScan, openAppSettings, scanQrCode } from "$lib/scan.svelte";

  let {
    kind: initialKind,
    entry,
    onSave,
    onReveal,
    onClose,
    templates,
  }: {
    kind: Kind;
    entry: EntryDetail | null;
    onSave: (input: EntryInput) => Promise<string | null>;
    onReveal: (field: SecretField) => Promise<string | undefined>;
    onClose: () => void;
    templates: KeyTemplate[];
  } = $props();

  // The form edits a snapshot; later prop changes don't overwrite what's typed.
  const init = untrack(() => ({ entry, kind: initialKind }));
  const editing = init.entry !== null;

  let kind = $state<Kind>(init.kind);
  let title = $state(init.entry?.title ?? "");
  let username = $state(init.entry?.username ?? "");
  let urls = $state(init.entry?.urls.join("\n") ?? "");
  let provider = $state(init.entry?.provider ?? "");
  let envVar = $state(init.entry?.envVar ?? "");
  let scopes = $state(init.entry?.scopes.join(", ") ?? "");
  let issuer = $state(init.entry?.issuer ?? "");
  let account = $state(init.entry?.account ?? "");
  let tags = $state(init.entry?.tags.join(", ") ?? "");
  let favorite = $state(init.entry?.favorite ?? false);
  let expires = $state(init.entry?.expiresAt?.slice(0, 10) ?? "");
  let secret = $state("");
  let showSecret = $state(false);
  let notes = $state("");
  let notesTouched = $state(false);
  let notesHidden = $state(init.entry?.hasNotes ?? false);
  let noteBodyHidden = $state(editing && init.kind === "note");
  let showGenerator = $state(false);
  // A login's 2FA: keep what's stored, set a new one, or remove it.
  let totpMode = $state<"keep" | "set" | "remove">(init.entry?.hasTotp ? "keep" : "set");
  let totp = $state("");
  let scanning = $state(false);
  const camera = canScan();
  let cameraDenied = $state(false);
  let saving = $state(false);
  let error = $state<string | null>(null);

  // A card's parts beside its number (which is `secret`).
  let holder = $state(init.entry?.card?.holder ?? "");
  let cardExpiry = $state(init.entry?.card?.expiry ?? "");
  let cvv = $state("");
  let pin = $state("");
  // An identity: nothing in it is secret.
  const blankIdentity: IdentityInfo = {
    fullName: "", email: "", phone: "", company: "", address1: "", address2: "",
    city: "", region: "", postalCode: "", country: "",
  };
  let identity = $state<IdentityInfo>({ ...blankIdentity, ...init.entry?.identity });
  const IDENTITY_FIELDS: { key: keyof IdentityInfo; label: string; type?: string; wide?: boolean }[] = [
    { key: "fullName", label: "Full name" },
    { key: "company", label: "Company" },
    { key: "email", label: "Email", type: "email" },
    { key: "phone", label: "Phone", type: "tel" },
    { key: "address1", label: "Address", wide: true },
    { key: "address2", label: "Address line 2", wide: true },
    { key: "city", label: "City" },
    { key: "region", label: "State or region" },
    { key: "postalCode", label: "Postal code" },
    { key: "country", label: "Country" },
  ];
  // An SSH key's public half; the private key is `secret`.
  const initialPublicKey = init.entry?.sshKey?.publicKey ?? "";
  let publicKey = $state(initialPublicKey);
  /** A new SSH key made by HideOS (Ed25519), so no private key passes through here. */
  let generateKey = $state(false);
  let keyComment = $state<string | null>(null);
  /** Follows the title until edited. */
  const sshComment = $derived(keyComment ?? title.trim());
  /** Passkeys and file keys are made by HideOS: only their title, tags, notes and fields change. */
  const madeByHideos = $derived(kind === "passkey" || kind === "file_key");

  const cardDigits = $derived(secret.replace(/[\s-]/g, ""));
  const typedBrand = $derived(kind === "card" && /^\d{4,}$/.test(cardDigits) ? brandOf(cardDigits) : "");
  const checksumMiss = $derived(
    kind === "card" && /^\d{12,19}$/.test(cardDigits) && !luhn(cardDigits),
  );

  /** The card network from the first digits, as hide-core works it out. */
  function brandOf(d: string): string {
    const n = (len: number) => Number(d.slice(0, len));
    const within = (len: number, lo: number, hi: number) => n(len) >= lo && n(len) <= hi;
    if (within(2, 34, 34) || within(2, 37, 37)) return "amex";
    if (within(4, 2200, 2204)) return "mir";
    if (within(2, 51, 55) || within(4, 2221, 2720)) return "mastercard";
    if (d[0] === "4") return "visa";
    if (within(4, 6011, 6011) || within(3, 644, 649) || within(2, 65, 65)) return "discover";
    if (within(4, 3528, 3589)) return "jcb";
    if (within(3, 300, 305) || within(2, 36, 36) || within(2, 38, 39)) return "diners";
    if (within(2, 62, 62)) return "unionpay";
    if (within(2, 50, 50) || within(2, 56, 58) || within(2, 63, 63) || within(2, 67, 67)) return "maestro";
    return "";
  }

  /** The checksum real card numbers pass; a miss is usually a typo. */
  function luhn(d: string): boolean {
    let sum = 0;
    for (let i = 0; i < d.length; i++) {
      let digit = Number(d[d.length - 1 - i]);
      if (i % 2 === 1) digit = digit * 2 > 9 ? digit * 2 - 9 : digit * 2;
      sum += digit;
    }
    return sum % 10 === 0;
  }

  /** "0827" → "08/27" while typing an expiry. */
  function onExpiryInput() {
    const d = cardExpiry.replace(/\D/g, "");
    if (/^\d{3,4}$/.test(d) && !cardExpiry.includes("/")) cardExpiry = `${d.slice(0, 2)}/${d.slice(2)}`;
  }

  /** One extra named value. `existing` rows keep their stored secret if left blank. */
  interface FieldRow {
    name: string;
    secret: boolean;
    value: string;
    existing: boolean;
    show: boolean;
  }
  let fields = $state<FieldRow[]>(
    (init.entry?.fields ?? []).map((f) => ({
      name: f.name,
      secret: f.secret,
      value: f.value ?? "",
      existing: true,
      show: false,
    })),
  );

  function addField(name = "", secret = true) {
    if (fields.length >= MAX_CUSTOM_FIELDS) return;
    fields = [...fields, { name, secret, value: "", existing: false, show: !secret }];
  }

  const taken = (name: string) => fields.some((f) => f.name.trim().toLowerCase() === name.toLowerCase());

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
  const secretLabel = $derived(SECRET_LABELS[kind]);
  const isKey = $derived(kind === "api_key" || kind === "token");

  // Warn when this key is already saved in another entry. Only titles come back.
  let duplicates = $state<EntryRef[]>([]);
  $effect(() => {
    const value = secret.trim();
    if (!isKey || value.length < 8) {
      duplicates = [];
      return;
    }
    const timer = setTimeout(() => {
      api
        .findDuplicateKey(value, init.entry?.id ?? null)
        .then((found) => (duplicates = found))
        .catch(() => (duplicates = []));
    }, 300);
    return () => clearTimeout(timer);
  });
  const quoteTitles = (refs: EntryRef[]) => refs.map((r) => `“${r.title}”`).join(", ");
  const detected = $derived(isKey ? detectTemplate(templates, secret) : null);
  const known = $derived(isKey ? templateFor(templates, provider) : null);
  /** Companion values this provider issues that aren't on the entry yet. */
  const suggested = $derived((known ?? detected)?.extraFields.filter((f) => !taken(f.name)) ?? []);

  // Recognise known key formats and fill in provider + env var if empty.
  function onSecretInput() {
    if (kind === "totp") return fillFromUri(secret);
    if (!detected) return;
    if (!provider.trim()) provider = detected.id;
    if (!envVar.trim()) envVar = detected.envVar;
  }

  function onProviderInput() {
    const t = templateFor(templates, provider);
    if (t && !envVar.trim()) envVar = t.envVar;
  }

  /** Pre-fills issuer/account from an otpauth:// URI so the user sees them. */
  function fillFromUri(value: string) {
    if (!value.trim().startsWith("otpauth://")) return;
    try {
      const url = new URL(value.trim());
      const label = decodeURIComponent(url.pathname.replace(/^\/+/, ""));
      const [labelIssuer, labelAccount] = label.includes(":") ? label.split(/:(.*)/s) : ["", label];
      if (!issuer.trim()) issuer = url.searchParams.get("issuer") ?? labelIssuer.trim();
      if (!account.trim()) account = labelAccount.trim();
      if (!title.trim()) title = issuer;
    } catch {
      // The backend validates the URI on save.
    }
  }

  async function pasteQr(target: "secret" | "totp") {
    scanning = true;
    error = null;
    cameraDenied = false;
    try {
      // The phone reads the code with its camera; the PC from a screenshot on the clipboard.
      let scanned: Awaited<ReturnType<typeof api.parseTotpQr>>;
      if (camera) {
        const content = await scanQrCode("totp");
        if (content === null) return;
        scanned = await api.parseTotpQr(content);
      } else {
        scanned = await api.scanQrFromClipboard();
      }
      if (target === "secret") {
        secret = scanned.uri;
        if (!issuer.trim()) issuer = scanned.issuer;
        if (!account.trim()) account = scanned.account;
        if (!title.trim()) title = scanned.issuer;
      } else {
        totp = scanned.uri;
        totpMode = "set";
      }
    } catch (e) {
      error = (e as Error).message;
      cameraDenied = e instanceof CameraDenied;
    } finally {
      scanning = false;
    }
  }

  function normaliseEnv() {
    envVar = envVar.trim().toUpperCase().replace(/[^A-Z0-9_]/g, "_");
  }

  async function quickGenerate() {
    try {
      const g = await api.generatePassword({
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        avoid_ambiguous: false,
      });
      secret = g.value;
      showSecret = true;
    } catch (e) {
      error = (e as Error).message;
    }
  }

  async function loadNotes() {
    const value = await onReveal("notes");
    if (value !== undefined) {
      notes = value;
      notesHidden = false;
    }
  }

  async function loadNoteBody() {
    const value = await onReveal("primary");
    if (value !== undefined) {
      secret = value;
      noteBodyHidden = false;
    }
  }

  const list = (s: string, sep: RegExp) => s.split(sep).map((x) => x.trim()).filter(Boolean);

  async function submit(e: SubmitEvent) {
    e.preventDefault();
    error = null;
    if (!title.trim()) {
      error = "Give it a title.";
      return;
    }
    if (!editing && !secret && secretLabel && !(kind === "ssh_key" && generateKey)) {
      error = kind === "ssh_key" ? "Paste the private key." : `Enter the ${secretLabel.toLowerCase()}.`;
      return;
    }
    const named = fields.map((f) => f.name.trim());
    if (named.some((n) => !n)) {
      error = "Give every extra field a name.";
      return;
    }
    const clash = named.find((n, i) => named.findIndex((m) => m.toLowerCase() === n.toLowerCase()) !== i);
    if (clash) {
      error = `There are two fields called \u201c${clash}\u201d.`;
      return;
    }
    const blank = fields.find((f) => !f.existing && !f.value);
    if (blank) {
      error = `Enter a value for \u201c${blank.name.trim()}\u201d.`;
      return;
    }
    const input: EntryInput = {
      id: init.entry?.id ?? null,
      kind,
      title,
      tags: list(tags, /,/),
      favorite,
      expiresAt: expires ? `${expires}T23:59:59Z` : null,
      // Blank means "keep the current value" when editing.
      secret: secret || null,
      notes: editing ? (notesTouched ? notes : null) : notes || null,
      username: kind === "password" ? username : null,
      urls: kind === "password" ? list(urls, /\n/) : [],
      provider: isKey ? provider : null,
      envVar: isKey ? envVar : null,
      scopes: isKey ? list(scopes, /,/) : [],
      issuer: kind === "totp" ? issuer : null,
      account: kind === "totp" ? account : null,
      fields: fields.map(
        (f): CustomFieldInput => ({
          name: f.name.trim(),
          secret: f.secret,
          // Blank on an existing secret means "keep what's stored".
          value: f.existing && f.value === "" ? null : f.value,
        }),
      ),
      totp:
        kind !== "password" || totpMode === "keep"
          ? null
          : totpMode === "remove"
            ? ""
            : totp.trim() || (editing ? "" : null),
      // Blank CVV or PIN keeps what's stored when editing.
      card: kind === "card" ? { holder, expiry: cardExpiry, cvv: cvv || (editing ? null : ""), pin: pin || (editing ? null : "") } : null,
      identity: kind === "identity" ? identity : null,
      // A new private key with the old public key left as it was: work the new one out.
      publicKey: kind === "ssh_key" ? (editing && secret && publicKey === initialPublicKey ? "" : publicKey) : null,
    };
    if (kind === "ssh_key" && !editing && generateKey) {
      input.secret = null;
      input.publicKey = null;
      input.sshGenerate = sshComment;
    }
    if (madeByHideos) input.secret = null;
    saving = true;
    error = await onSave(input);
    saving = false;
  }
</script>

<Modal title={editing ? `Edit ${inSentence(kindInfo(kind).label)}` : `New ${inSentence(kindInfo(kind).label)}`} {onClose} width={540}>
  <form id="entry-form" class="form" onsubmit={submit}>
    {#if !editing}
      <div class="kinds" role="radiogroup" aria-label="Type">
        {#each KINDS.filter((k) => k.byHand) as k (k.kind)}
          <button
            type="button"
            role="radio"
            aria-checked={kind === k.kind}
            class:active={kind === k.kind}
            style:--c="var(--kind-{k.kind})"
            onclick={() => (kind = k.kind)}
          >
            <Icon name={k.icon} size={15} />
            <span>{k.label}</span>
          </button>
        {/each}
      </div>
    {/if}

    <label class="field">
      <span>Title</span>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="input"
        bind:value={title}
        placeholder={isKey
          ? "e.g. Claude API"
          : ({ password: "e.g. GitHub", card: "e.g. Travel card", identity: "e.g. Personal", ssh_key: "e.g. Laptop key" } as Partial<Record<Kind, string>>)[kind] ?? ""}
        autofocus
      />
    </label>

    {#if kind === "password"}
      <label class="field">
        <span>Username or email</span>
        <input class="input" bind:value={username} autocomplete="off" spellcheck="false" />
      </label>
    {/if}

    {#if kind === "note"}
      <label class="field">
        <span>Note</span>
        {#if noteBodyHidden}
          <button type="button" class="btn reveal-btn" onclick={loadNoteBody}><Icon name="eye" size={14} /> Show and edit note</button>
        {:else}
          <textarea class="input mono" rows="7" bind:value={secret} spellcheck="false"></textarea>
        {/if}
      </label>
    {:else if kind === "card"}
      <label class="field">
        <span>Name on card</span>
        <input class="input" bind:value={holder} autocomplete="off" spellcheck="false" />
      </label>
      <label class="field">
        <span>Card number</span>
        <div class="secret">
          <input
            class="input mono"
            type={showSecret ? "text" : "password"}
            inputmode="numeric"
            bind:value={secret}
            placeholder={editing ? "Leave blank to keep the current number" : "1234 5678 9012 3456"}
            autocomplete="off"
            spellcheck="false"
          />
          <button type="button" class="icon-btn" onclick={() => (showSecret = !showSecret)} title={showSecret ? "Hide" : "Show"}>
            <Icon name={showSecret ? "eye-off" : "eye"} />
          </button>
        </div>
        {#if checksumMiss}
          <small class="duplicate" role="status">
            <Icon name="alert" size={12} /> This number doesn't pass the card checksum. Check it for typos.
          </small>
        {:else if typedBrand}
          <small class="detected"><Icon name="check" size={12} /> {brandName(typedBrand)}</small>
        {:else if editing}
          <small>The previous number is kept in the entry's history.</small>
        {/if}
      </label>
      <div class="three">
        <label class="field">
          <span>Expiry</span>
          <input class="input mono" bind:value={cardExpiry} oninput={onExpiryInput} placeholder="MM/YY" inputmode="numeric" autocomplete="off" />
        </label>
        <label class="field">
          <span>Security code</span>
          <input
            class="input mono"
            type="password"
            inputmode="numeric"
            maxlength="4"
            bind:value={cvv}
            placeholder={editing && init.entry?.card?.hasCvv ? "Unchanged" : "CVV"}
            autocomplete="off"
          />
        </label>
        <label class="field">
          <span>PIN</span>
          <input
            class="input mono"
            type="password"
            inputmode="numeric"
            maxlength="12"
            bind:value={pin}
            placeholder={editing && init.entry?.card?.hasPin ? "Unchanged" : "Optional"}
            autocomplete="off"
          />
        </label>
      </div>
    {:else if kind === "identity"}
      <div class="identity">
        {#each IDENTITY_FIELDS as f (f.key)}
          <label class="field" class:wide={f.wide}>
            <span>{f.label}</span>
            <input class="input" type={f.type ?? "text"} bind:value={identity[f.key]} autocomplete="off" />
          </label>
        {/each}
      </div>
    {:else if kind === "ssh_key" && !editing && generateKey}
      <div class="pill-tabs key-source" role="radiogroup" aria-label="Key">
        <button type="button" class="pill-tab" role="radio" aria-checked="false" onclick={() => (generateKey = false)}>Paste a key</button>
        <button type="button" class="pill-tab active" role="radio" aria-checked="true">Generate a new key</button>
      </div>
      <p class="made-by">
        <Icon name="sparkles" size={13} /> HideOS makes a new Ed25519 key when you save. The private key is made and kept
        in the vault; copy the public key from the entry afterwards.
      </p>
      <label class="field">
        <span>Comment</span>
        <input
          class="input"
          value={sshComment}
          oninput={(e) => (keyComment = e.currentTarget.value)}
          placeholder="e.g. you@laptop"
          autocomplete="off"
          spellcheck="false"
        />
        <small>Goes at the end of the public key, so you can tell your keys apart on GitHub or a server.</small>
      </label>
    {:else if kind === "ssh_key"}
      {#if !editing}
        <div class="pill-tabs key-source" role="radiogroup" aria-label="Key">
          <button type="button" class="pill-tab active" role="radio" aria-checked="true">Paste a key</button>
          <button type="button" class="pill-tab" role="radio" aria-checked="false" onclick={() => (generateKey = true)}>Generate a new key</button>
        </div>
      {/if}
      <label class="field">
        <span>Private key</span>
        <textarea
          class="input mono key"
          rows="6"
          bind:value={secret}
          placeholder={editing
            ? "Leave blank to keep the current key"
            : "-----BEGIN OPENSSH PRIVATE KEY-----"}
          spellcheck="false"
          autocomplete="off"
        ></textarea>
        <small>
          {editing
            ? "The previous key is kept in the entry's history."
            : "Paste the key file, e.g. id_ed25519. A key with a passphrase needs it removed first (ssh-keygen -p)."}
        </small>
      </label>
      <label class="field">
        <span>Public key</span>
        <textarea
          class="input mono key"
          rows="3"
          bind:value={publicKey}
          placeholder="ssh-ed25519 AAAA… you@laptop"
          spellcheck="false"
          autocomplete="off"
        ></textarea>
        <small>Optional for OpenSSH keys: HideOS works it out, and the fingerprint, from the private key.</small>
      </label>
    {:else if madeByHideos}
      <p class="made-by">
        <Icon name="lock" size={13} /> HideOS made this {inSentence(kindInfo(kind).label)}. You can change its title, tags,
        notes and extra fields.
      </p>
    {:else}
      <label class="field">
        <span>{secretLabel}</span>
        <div class="secret">
          <input
            class="input mono"
            type={showSecret ? "text" : "password"}
            bind:value={secret}
            oninput={onSecretInput}
            placeholder={editing
              ? "Leave blank to keep the current value"
              : kind === "totp"
                ? "Base32 secret or otpauth:// URI"
                : ""}
            autocomplete="new-password"
            spellcheck="false"
          />
          <button type="button" class="icon-btn" onclick={() => (showSecret = !showSecret)} title={showSecret ? "Hide" : "Show"}>
            <Icon name={showSecret ? "eye-off" : "eye"} />
          </button>
          {#if kind === "totp"}
            <button
              type="button"
              class="btn small"
              onclick={() => pasteQr("secret")}
              disabled={scanning}
              title={camera ? "Scan the setup QR code with the camera" : "Read a QR code screenshot from the clipboard"}
            >
              <Icon name="qr" size={13} /> {scanning ? (camera ? "Scanning…" : "Reading…") : camera ? "Scan QR" : "Paste QR"}
            </button>
          {/if}
          {#if kind === "password"}
            <button type="button" class="btn small" onclick={quickGenerate} title="Generate a 24-character password">
              <Icon name="dice" size={13} /> Generate
            </button>
            <button type="button" class="icon-btn" class:on-accent={showGenerator} onclick={() => (showGenerator = !showGenerator)} title="Generator options">
              <Icon name="settings" />
            </button>
          {/if}
        </div>
        {#if duplicates.length}
          <small class="duplicate" role="status">
            <Icon name="alert" size={12} /> This {inSentence(secretLabel)} is already saved as {quoteTitles(duplicates)}.
          </small>
        {/if}
        {#if detected}
          <small class="detected"><Icon name="check" size={12} /> Recognised: {detected.name} key</small>
        {:else if editing}
          <small>The previous value is kept in the entry's history.</small>
        {:else if kind === "totp"}
          <small>
            {camera
              ? "Tap Scan QR and point the camera at the setup QR code, or type the setup key."
              : "Copy a screenshot of the setup QR code (Win+Shift+S), then click Paste QR."}
          </small>
        {/if}
      </label>
      {#if showGenerator}
        <div class="inline-gen">
          <Generator
            onUse={(v) => {
              secret = v;
              showSecret = true;
              showGenerator = false;
            }}
          />
        </div>
      {/if}
    {/if}

    {#if kind === "password"}
      <label class="field">
        <span>Websites</span>
        <textarea class="input" rows="2" bind:value={urls} placeholder="https://example.com — one per line" spellcheck="false"></textarea>
      </label>

      <div class="field">
        <span>Two-factor (2FA)</span>
        {#if totpMode === "keep"}
          <div class="totp-state">
            <span class="chip"><Icon name="check" size={11} /> Set up</span>
            <button type="button" class="btn small" onclick={() => (totpMode = "set")}>Replace</button>
            <button type="button" class="btn small danger" onclick={() => (totpMode = "remove")}>Remove</button>
          </div>
        {:else if totpMode === "remove"}
          <div class="totp-state">
            <span class="chip danger">Will be removed</span>
            <button type="button" class="btn small" onclick={() => (totpMode = "keep")}>Undo</button>
          </div>
        {:else}
          <div class="secret">
            <input
              class="input mono"
              type="password"
              bind:value={totp}
              placeholder="Optional: 2FA secret or otpauth:// URI"
              autocomplete="off"
              spellcheck="false"
            />
            <button type="button" class="btn small" onclick={() => pasteQr("totp")} disabled={scanning}>
              <Icon name="qr" size={13} /> {scanning ? (camera ? "Scanning…" : "Reading…") : camera ? "Scan QR" : "Paste QR"}
            </button>
            {#if init.entry?.hasTotp}
              <button type="button" class="btn small" onclick={() => (totpMode = "keep")}>Cancel</button>
            {/if}
          </div>
          <small>HideOS then shows the 6-digit codes, so you don't need a phone app for this account.</small>
        {/if}
      </div>
    {/if}

    {#if isKey}
      <div class="two">
        <label class="field">
          <span>Provider</span>
          <input
            class="input"
            bind:value={provider}
            oninput={onProviderInput}
            list="known-providers"
            placeholder="anthropic"
            spellcheck="false"
          />
          <datalist id="known-providers">
            {#each templates as t (t.id)}<option value={t.id}>{t.name}</option>{/each}
          </datalist>
          {#if known}<small>{known.name} · default {known.envVar}</small>{/if}
        </label>
        <label class="field">
          <span>Env var name</span>
          <input class="input mono" bind:value={envVar} onblur={normaliseEnv} placeholder="ANTHROPIC_API_KEY" spellcheck="false" />
        </label>
      </div>
      <label class="field">
        <span>Scopes</span>
        <input class="input" bind:value={scopes} placeholder="repo, workflow" spellcheck="false" />
      </label>
    {/if}

    {#if kind === "totp"}
      <div class="two">
        <label class="field">
          <span>Issuer</span>
          <input class="input" bind:value={issuer} placeholder="AWS" />
        </label>
        <label class="field">
          <span>Account</span>
          <input class="input" bind:value={account} placeholder="root" />
        </label>
      </div>
    {/if}

    <div class="field">
      <span>Extra fields</span>
      {#if fields.length}
        <div class="fields">
          {#each fields as f, i (i)}
            <div class="field-row">
              <input
                class="input name"
                bind:value={f.name}
                placeholder="Client ID"
                aria-label="Field name"
                spellcheck="false"
              />
              <div class="secret">
                <input
                  class="input mono"
                  type={f.secret && !f.show ? "password" : "text"}
                  bind:value={f.value}
                  placeholder={f.existing && f.secret ? "Leave blank to keep" : "Value"}
                  aria-label="Field value"
                  autocomplete="off"
                  spellcheck="false"
                />
                {#if f.secret}
                  <button type="button" class="icon-btn" onclick={() => (f.show = !f.show)} title={f.show ? "Hide" : "Show"}>
                    <Icon name={f.show ? "eye-off" : "eye"} />
                  </button>
                {/if}
                <button
                  type="button"
                  class="icon-btn"
                  class:on-accent={f.secret}
                  onclick={() => (f.secret = !f.secret)}
                  title={f.secret ? "Hidden: click to show it in the list" : "Shown in plain text: click to hide it"}
                  aria-pressed={f.secret}
                >
                  <Icon name={f.secret ? "lock" : "eye"} />
                </button>
                <button
                  type="button"
                  class="icon-btn"
                  onclick={() => (fields = fields.filter((_, j) => j !== i))}
                  title="Remove this field"
                >
                  <Icon name="x" />
                </button>
              </div>
            </div>
          {/each}
        </div>
      {/if}
      <div class="add-field">
        <button type="button" class="btn small" onclick={() => addField()} disabled={fields.length >= MAX_CUSTOM_FIELDS}>
          <Icon name="plus" size={13} /> Add field
        </button>
        {#each suggested as sf (sf.name)}
          <button type="button" class="btn small ghost" onclick={() => addField(sf.name, sf.secret)}>
            <Icon name="plus" size={12} /> {sf.name}
          </button>
        {/each}
      </div>
      <small>
        For credentials with more than one value, like an OAuth client ID beside its client secret. The lock
        decides whether a value is masked in the entry.
      </small>
    </div>

    <div class:two={kind !== "card"}>
      <label class="field">
        <span>Tags</span>
        <input class="input" bind:value={tags} placeholder="work, dev" spellcheck="false" />
      </label>
      <!-- A card expires with its expiry month. -->
      {#if kind !== "card"}
        <label class="field">
          <span>Expires</span>
          <input class="input" type="date" bind:value={expires} />
        </label>
      {/if}
    </div>

    <label class="field">
      <span>Notes</span>
      {#if notesHidden}
        <button type="button" class="btn reveal-btn" onclick={loadNotes}><Icon name="eye" size={14} /> Show and edit notes</button>
      {:else}
        <textarea class="input" rows="3" bind:value={notes} oninput={() => (notesTouched = true)}></textarea>
      {/if}
    </label>

    <label class="check"><input type="checkbox" bind:checked={favorite} /> Favorite</label>

    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    {#if cameraDenied}
      <button class="link" type="button" onclick={() => openAppSettings()}>Open Android settings</button>
    {/if}
  </form>

  {#snippet footer()}
    <button class="btn" type="button" onclick={onClose}>Cancel</button>
    <button class="btn primary" type="submit" form="entry-form" disabled={saving}>
      {saving ? "Saving…" : editing ? "Save" : "Add"}
    </button>
  {/snippet}
</Modal>

<style>
  .form {
    display: grid;
    gap: 14px;
  }
  .kinds {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 6px;
  }
  .three {
    display: grid;
    grid-template-columns: 1fr 1fr 1fr;
    gap: 12px;
  }
  .identity {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px 12px;
  }
  .identity .wide {
    grid-column: 1 / -1;
  }
  textarea.key {
    font-size: 12px;
    word-break: break-all;
  }
  .key-source .pill-tab {
    height: 30px;
    font-size: 12.5px;
  }
  .made-by {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 0;
    color: var(--text-2);
    font-size: 13px;
  }
  .kinds button {
    display: grid;
    justify-items: center;
    gap: 4px;
    padding: 9px 4px 7px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--text-2);
    font-size: 11.5px;
    cursor: pointer;
  }
  .kinds button:hover {
    background: var(--surface-2);
  }
  .kinds button.active {
    border-color: var(--c);
    color: var(--c);
    background: color-mix(in srgb, var(--c) 10%, transparent);
    font-weight: 600;
  }
  .secret {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .secret .input {
    flex: 1;
  }
  .on-accent {
    color: var(--accent);
    background: var(--accent-soft);
  }
  .inline-gen {
    padding: 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .two {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 12px;
  }
  .reveal-btn {
    justify-self: start;
  }
  .duplicate {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--warn) !important;
  }
  .detected {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    color: var(--ok) !important;
  }
  .totp-state {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .fields {
    display: grid;
    gap: 6px;
  }
  .field-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1.6fr);
    gap: 6px;
  }
  .field-row .name {
    font-weight: 550;
  }
  .add-field {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .error-text {
    margin: 0;
  }

  /* Phones: one column, and the buttons beside a secret wrap under it. */
  @media (max-width: 719.98px) {
    .kinds button {
      min-height: 58px;
      align-content: center;
    }
    .secret {
      flex-wrap: wrap;
    }
    .secret .input {
      flex: 1 1 calc(100% - 56px);
      min-width: 0;
    }
    .two,
    .field-row,
    .identity {
      grid-template-columns: minmax(0, 1fr);
    }
    .three {
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 8px;
    }
    .totp-state {
      flex-wrap: wrap;
    }
  }
</style>
