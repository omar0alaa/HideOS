<script lang="ts">
  import { untrack } from "svelte";
  import { api, KINDS, kindInfo, type EntryDetail, type EntryInput, type Kind, type SecretField } from "$lib/api";
  import Generator from "./Generator.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let {
    kind: initialKind,
    entry,
    onSave,
    onReveal,
    onClose,
  }: {
    kind: Kind;
    entry: EntryDetail | null;
    onSave: (input: EntryInput) => Promise<string | null>;
    onReveal: (field: SecretField) => Promise<string | undefined>;
    onClose: () => void;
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
  let saving = $state(false);
  let error = $state<string | null>(null);

  const secretLabel = $derived(
    { password: "Password", api_key: "API key", token: "Token", totp: "Secret key", note: "Note" }[kind],
  );
  const isKey = $derived(kind === "api_key" || kind === "token");

  // Recognise common key formats and fill in provider + env var if empty.
  const KEY_PATTERNS: [RegExp, string, string][] = [
    [/^sk-ant-/, "anthropic", "ANTHROPIC_API_KEY"],
    [/^(ghp_|gho_|ghu_|ghs_|github_pat_)/, "github", "GITHUB_TOKEN"],
    [/^glpat-/, "gitlab", "GITLAB_TOKEN"],
    [/^sk-(proj-)?/, "openai", "OPENAI_API_KEY"],
    [/^xox[abposr]-/, "slack", "SLACK_TOKEN"],
    [/^AKIA[0-9A-Z]{12,}/, "aws", "AWS_ACCESS_KEY_ID"],
    [/^hf_/, "huggingface", "HF_TOKEN"],
    [/^npm_/, "npm", "NPM_TOKEN"],
    [/^AIza/, "google", "GOOGLE_API_KEY"],
    [/^(sk|rk)_(live|test)_/, "stripe", "STRIPE_SECRET_KEY"],
  ];

  function detectProvider() {
    if (!isKey) return;
    const match = KEY_PATTERNS.find(([re]) => re.test(secret.trim()));
    if (!match) return;
    if (!provider.trim()) provider = match[1];
    if (!envVar.trim()) envVar = match[2];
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
    if (!editing && !secret) {
      error = `Enter the ${secretLabel.toLowerCase()}.`;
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
    };
    saving = true;
    error = await onSave(input);
    saving = false;
  }
</script>

<Modal title={editing ? `Edit ${kindInfo(kind).label.toLowerCase()}` : `New ${kindInfo(kind).label.toLowerCase()}`} {onClose} width={540}>
  <form id="entry-form" class="form" onsubmit={submit}>
    {#if !editing}
      <div class="kinds" role="radiogroup" aria-label="Type">
        {#each KINDS as k (k.kind)}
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
        placeholder={isKey ? "e.g. Claude API" : kind === "password" ? "e.g. GitHub" : ""}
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
    {:else}
      <label class="field">
        <span>{secretLabel}</span>
        <div class="secret">
          <input
            class="input mono"
            type={showSecret ? "text" : "password"}
            bind:value={secret}
            oninput={detectProvider}
            placeholder={editing ? "Leave blank to keep the current value" : ""}
            autocomplete="new-password"
            spellcheck="false"
          />
          <button type="button" class="icon-btn" onclick={() => (showSecret = !showSecret)} title={showSecret ? "Hide" : "Show"}>
            <Icon name={showSecret ? "eye-off" : "eye"} />
          </button>
          {#if kind === "password"}
            <button type="button" class="btn small" onclick={quickGenerate} title="Generate a 24-character password">
              <Icon name="dice" size={13} /> Generate
            </button>
            <button type="button" class="icon-btn" class:on-accent={showGenerator} onclick={() => (showGenerator = !showGenerator)} title="Generator options">
              <Icon name="settings" />
            </button>
          {/if}
        </div>
        {#if editing}<small>The previous value is kept in the entry's history.</small>{/if}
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
    {/if}

    {#if isKey}
      <div class="two">
        <label class="field">
          <span>Provider</span>
          <input class="input" bind:value={provider} placeholder="anthropic" spellcheck="false" />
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

    <div class="two">
      <label class="field">
        <span>Tags</span>
        <input class="input" bind:value={tags} placeholder="work, dev" spellcheck="false" />
      </label>
      <label class="field">
        <span>Expires</span>
        <input class="input" type="date" bind:value={expires} />
      </label>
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
    grid-template-columns: repeat(5, 1fr);
    gap: 6px;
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
  .error-text {
    margin: 0;
  }
</style>
