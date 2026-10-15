<script lang="ts">
  import { onMount } from "svelte";
  import { api, KINDS, kindInfo, type EntrySummary, type Profile, type ProfileInput } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let {
    entries,
    onError,
    onCopyText,
  }: {
    entries: EntrySummary[];
    onError: (e: unknown) => void;
    onCopyText: (value: string, label: string) => void;
  } = $props();

  let profiles = $state<Profile[]>([]);
  let loaded = $state(false);
  let selectedId = $state<string | null>(null);
  let newName = $state("");
  let creating = $state(false);
  let confirmDelete = $state(false);

  // Editor state for the selected profile.
  let name = $state("");
  let description = $state("");
  /** Either `<entryId>` for the main secret, or `<entryId>::<field name>`. */
  let addTarget = $state("");
  let addEnvVar = $state("");
  let envAutoFilled = $state(true);

  const splitTarget = (t: string): { entryId: string; field: string | null } => {
    const at = t.indexOf("::");
    return at < 0 ? { entryId: t, field: null } : { entryId: t.slice(0, at), field: t.slice(at + 2) };
  };

  const selected = $derived(profiles.find((p) => p.id === selectedId) ?? null);
  const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
  const NAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

  async function load(selectId: string | null = selectedId) {
    try {
      profiles = await api.listProfiles();
      loaded = true;
      const next = profiles.find((p) => p.id === selectId) ?? profiles[0] ?? null;
      if (next) select(next.id);
      else selectedId = null;
    } catch (e) {
      onError(e);
    }
  }

  function select(id: string) {
    const p = profiles.find((x) => x.id === id);
    if (!p) return;
    if (id !== selectedId) {
      addTarget = "";
      addEnvVar = "";
      envAutoFilled = true;
    }
    selectedId = id;
    name = p.name;
    description = p.description;
  }

  function inputFor(p: Profile, patch: Partial<ProfileInput> = {}): ProfileInput {
    return {
      id: p.id,
      name: p.name,
      description: p.description,
      vars: p.vars.map((v) => ({ envVar: v.envVar, entryId: v.entryId, field: v.field })),
      ...patch,
    };
  }

  async function save(input: ProfileInput): Promise<boolean> {
    try {
      const id = await api.saveProfile(input);
      await load(id);
      return true;
    } catch (e) {
      onError(e);
      return false;
    }
  }

  async function create(e: SubmitEvent) {
    e.preventDefault();
    const n = newName.trim();
    if (!n) return;
    if (!NAME_RE.test(n)) {
      toast("Use letters, digits, '.', '_' and '-' so the name works on the command line.", "error");
      return;
    }
    if (await save({ id: null, name: n, description: "", vars: [] })) {
      newName = "";
      creating = false;
    }
  }

  async function saveDetails() {
    if (!selected) return;
    if (name.trim() === selected.name && description.trim() === selected.description) return;
    if (!(await save(inputFor(selected, { name: name.trim(), description: description.trim() })))) {
      name = selected.name;
      description = selected.description;
    }
  }

  const toEnvName = (s: string) =>
    s
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .replace(/^(\d)/, "_$1");

  // Suggest the entry's own env var name, or derive one from the chosen value.
  function onPickEntry() {
    const { entryId, field } = splitTarget(addTarget);
    const e = entries.find((x) => x.id === entryId);
    if (!e || (!envAutoFilled && addEnvVar)) return;
    addEnvVar = field ? toEnvName(field) : (e.envVar ?? toEnvName(e.title));
    envAutoFilled = true;
  }

  async function addVar(e: SubmitEvent) {
    e.preventDefault();
    if (!selected || !addTarget) return;
    const envVar = addEnvVar.trim();
    if (!ENV_RE.test(envVar)) {
      toast(`“${envVar}” isn't a valid variable name.`, "error");
      return;
    }
    const vars = selected.vars
      .filter((v) => v.envVar !== envVar)
      .map((v) => ({ envVar: v.envVar, entryId: v.entryId, field: v.field }));
    vars.push({ envVar, ...splitTarget(addTarget) });
    if (await save(inputFor(selected, { vars }))) {
      addTarget = "";
      addEnvVar = "";
      envAutoFilled = true;
    }
  }

  async function removeVar(envVar: string) {
    if (!selected) return;
    await save(
      inputFor(selected, {
        vars: selected.vars
          .filter((v) => v.envVar !== envVar)
          .map((v) => ({ envVar: v.envVar, entryId: v.entryId, field: v.field })),
      }),
    );
  }

  async function remove() {
    confirmDelete = false;
    if (!selected) return;
    try {
      await api.deleteProfile(selected.id);
      toast(`Deleted profile “${selected.name}”`);
      await load(null);
    } catch (e) {
      onError(e);
    }
  }

  const grouped = $derived(
    KINDS.map((k) => ({
      ...k,
      entries: entries
        .filter((e) => e.kind === k.kind)
        .sort((a, b) => a.title.localeCompare(b.title, undefined, { sensitivity: "base" })),
    })).filter((g) => g.entries.length),
  );

  const runCommand = $derived(selected ? `hide run --profile ${selected.name} -- <command>` : "");
  const projectFile = $derived(selected ? `profile = "${selected.name}"` : "");

  onMount(() => {
    load();
  });
</script>

<div class="pane">
  <section class="list-col">
    <header>
      <h2>Profiles</h2>
      <button class="btn primary small" onclick={() => (creating = !creating)}>
        <Icon name="plus" size={14} /> New
      </button>
    </header>

    {#if creating}
      <form class="create" onsubmit={create}>
        <!-- svelte-ignore a11y_autofocus -->
        <input class="input mono" bind:value={newName} placeholder="hideos-dev" autofocus spellcheck="false" />
        <button class="btn primary" type="submit" disabled={!newName.trim()}>Create</button>
      </form>
    {/if}

    <div class="list">
      {#each profiles as p (p.id)}
        <button class="item" class:selected={p.id === selectedId} onclick={() => select(p.id)}>
          <span class="avatar"><Icon name="terminal" size={15} /></span>
          <span class="text">
            <span class="title mono">{p.name}</span>
            <span class="sub">
              {p.vars.length === 0 ? "No variables" : p.vars.map((v) => v.envVar).join(", ")}
            </span>
          </span>
        </button>
      {:else}
        {#if loaded}
          <div class="empty">
            <p class="empty-title">No profiles yet</p>
            <p>A profile groups keys for a project, so <code>hide run</code> can inject them all at once.</p>
            {#if !creating}
              <button class="btn small" onclick={() => (creating = true)}><Icon name="plus" size={14} /> New profile</button>
            {/if}
          </div>
        {/if}
      {/each}
    </div>
  </section>

  <section class="editor">
    {#if selected}
      <div class="head">
        <label class="field grow">
          <span>Name</span>
          <input
            class="input mono"
            bind:value={name}
            onblur={saveDetails}
            onkeydown={(e) => e.key === "Enter" && (e.currentTarget as HTMLInputElement).blur()}
            spellcheck="false"
          />
        </label>
        <button class="icon-btn danger" onclick={() => (confirmDelete = true)} title="Delete profile">
          <Icon name="trash" />
        </button>
      </div>
      <label class="field">
        <span>Description</span>
        <input
          class="input"
          bind:value={description}
          onblur={saveDetails}
          onkeydown={(e) => e.key === "Enter" && (e.currentTarget as HTMLInputElement).blur()}
          placeholder="What it's for"
        />
      </label>

      <div class="card">
        <div class="card-head">Variables</div>
        {#each selected.vars as v (v.envVar)}
          <div class="var">
            <span class="mono env">{v.envVar}</span>
            <span class="arrow">←</span>
            {#if v.entryTitle && v.entryKind}
              <span class="target" class:missing={v.missingField}>
                <span class="dot" style:--c="var(--kind-{v.entryKind})"><Icon name={kindInfo(v.entryKind).icon} size={12} /></span>
                <span class="target-name">
                  {v.entryTitle}{#if v.field}<span class="field-part"> &middot; {v.field}</span>{/if}
                </span>
                {#if v.missingField}<span class="chip danger">No such field</span>{/if}
              </span>
            {:else}
              <span class="target missing">Deleted entry</span>
            {/if}
            <button class="icon-btn" onclick={() => removeVar(v.envVar)} title="Remove {v.envVar}"><Icon name="x" /></button>
          </div>
        {:else}
          <p class="none">No variables yet. Add the keys this project needs below.</p>
        {/each}

        <form class="add" onsubmit={addVar}>
          <select class="input" bind:value={addTarget} onchange={onPickEntry} aria-label="Value to inject">
            <option value="" disabled>Choose a value…</option>
            {#each grouped as g (g.kind)}
              <optgroup label={g.plural}>
                {#each g.entries as e (e.id)}
                  <option value={e.id}>{e.title}</option>
                  {#each e.fieldNames as name (name)}
                    <option value="{e.id}::{name}">{e.title} → {name}</option>
                  {/each}
                {/each}
              </optgroup>
            {/each}
          </select>
          <input
            class="input mono"
            bind:value={addEnvVar}
            oninput={() => (envAutoFilled = false)}
            placeholder="ENV_VAR_NAME"
            spellcheck="false"
            aria-label="Variable name"
          />
          <button class="btn" type="submit" disabled={!addTarget || !addEnvVar.trim()}>
            <Icon name="plus" size={14} /> Add
          </button>
        </form>
      </div>

      <div class="card usage">
        <div class="card-head">Use it</div>
        <div class="snippet">
          <div>
            <span class="label">From a terminal</span>
            <code>{runCommand}</code>
          </div>
          <button class="icon-btn" onclick={() => onCopyText(runCommand, "Command")} title="Copy"><Icon name="copy" /></button>
        </div>
        <div class="snippet">
          <div>
            <span class="label">Or commit a <code class="inline">.hideos</code> file, then just <code class="inline">hide run -- &lt;command&gt;</code></span>
            <code>{projectFile}</code>
          </div>
          <button class="icon-btn" onclick={() => onCopyText(projectFile, ".hideos line")} title="Copy"><Icon name="copy" /></button>
        </div>
        <p class="note">Each run asks for your approval here while HideOS is unlocked. Otherwise the CLI asks for your master password.</p>
      </div>
    {:else if loaded}
      <div class="placeholder">
        <Icon name="terminal" size={36} />
        <p>Create a profile to inject keys into your dev tools.</p>
      </div>
    {/if}
  </section>
</div>

{#if confirmDelete && selected}
  <Modal title="Delete profile?" onClose={() => (confirmDelete = false)} width={400}>
    <p class="confirm">
      <strong class="mono">{selected.name}</strong> will be deleted. The entries it points to are kept.
    </p>
    {#snippet footer()}
      <button class="btn" onclick={() => (confirmDelete = false)}>Cancel</button>
      <button class="btn danger solid" onclick={remove}><Icon name="trash" size={14} /> Delete</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .pane {
    grid-column: 2 / 4;
    display: grid;
    grid-template-columns: minmax(280px, 340px) 1fr;
    min-height: 0;
  }
  .list-col {
    display: flex;
    flex-direction: column;
    min-height: 0;
    background: var(--surface);
    border-right: 1px solid var(--border);
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 14px 10px 18px;
  }
  h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 650;
  }
  .create {
    display: flex;
    gap: 6px;
    padding: 0 12px 10px;
  }
  .list {
    flex: 1;
    overflow: auto;
    padding: 0 8px 12px;
  }
  .item {
    display: flex;
    align-items: center;
    gap: 11px;
    width: 100%;
    padding: 8px 10px;
    border: 0;
    border-radius: var(--radius);
    background: transparent;
    text-align: left;
    cursor: pointer;
  }
  .item:hover {
    background: var(--surface-2);
  }
  .item.selected {
    background: var(--accent-soft);
  }
  .avatar {
    flex: none;
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
    border-radius: 9px;
    color: var(--accent);
    background: var(--accent-soft);
  }
  .item.selected .avatar {
    background: var(--surface);
  }
  .text {
    flex: 1;
    min-width: 0;
    display: grid;
  }
  .title,
  .sub {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .title {
    font-weight: 600;
  }
  .sub {
    color: var(--muted);
    font-size: 12px;
  }
  .empty {
    padding: 30px 18px;
    text-align: center;
    color: var(--muted);
  }
  .empty p {
    margin: 4px 0 12px;
  }
  .empty-title {
    color: var(--text);
    font-weight: 600;
  }
  .editor {
    min-width: 0;
    overflow: auto;
    display: grid;
    align-content: start;
    gap: 14px;
    padding: 24px 32px 40px;
    max-width: 820px;
  }
  .head {
    display: flex;
    align-items: flex-end;
    gap: 8px;
  }
  .grow {
    flex: 1;
  }
  .icon-btn.danger {
    margin-bottom: 3px;
  }
  .icon-btn.danger:hover {
    color: var(--danger);
    background: var(--danger-soft);
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    overflow: hidden;
  }
  .card-head {
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    color: var(--muted);
    font-size: 11.5px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .var {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr) auto;
    align-items: center;
    gap: 12px;
    min-height: 46px;
    padding: 6px 8px 6px 16px;
    border-bottom: 1px solid var(--border);
  }
  .env {
    overflow-wrap: anywhere;
  }
  .arrow {
    color: var(--muted);
  }
  .target {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    font-weight: 550;
  }
  .target.missing {
    color: var(--danger);
  }
  .target-name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .field-part {
    color: var(--muted);
    font-weight: 400;
  }
  .dot {
    flex: none;
    display: grid;
    place-items: center;
    width: 22px;
    height: 22px;
    border-radius: 6px;
    color: var(--c);
    background: color-mix(in srgb, var(--c) 14%, transparent);
  }
  .none {
    margin: 0;
    padding: 14px 16px;
    border-bottom: 1px solid var(--border);
    color: var(--muted);
  }
  .add {
    display: grid;
    grid-template-columns: minmax(0, 1.2fr) minmax(0, 1fr) auto;
    gap: 8px;
    padding: 12px;
    background: var(--surface-2);
  }
  .snippet {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 8px 10px 16px;
    border-bottom: 1px solid var(--border);
  }
  .snippet > div {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 4px;
  }
  .label {
    color: var(--muted);
    font-size: 12px;
  }
  code {
    font-family: var(--mono);
    font-size: 12.5px;
    overflow-wrap: anywhere;
    user-select: text;
  }
  code.inline {
    font-size: 11.5px;
    padding: 0 4px;
    border-radius: 4px;
    background: var(--surface-2);
  }
  .note {
    margin: 0;
    padding: 10px 16px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .placeholder {
    display: grid;
    justify-items: center;
    gap: 8px;
    margin-top: 18vh;
    color: var(--muted);
  }
  .confirm {
    margin: 0;
    color: var(--text-2);
  }
</style>
