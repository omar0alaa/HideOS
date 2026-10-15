<script lang="ts">
  import { onMount, tick } from "svelte";
  import {
    api,
    ApiError,
    daysUntil,
    EXPIRING_SOON_DAYS,
    KINDS,
    kindInfo,
    type EntryDetail as Detail,
    type EntryInput,
    type EntrySummary,
    type IconName,
    type KeyTemplate,
    type Kind,
    type SecretField,
    type Status,
  } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import EntryDetail from "./EntryDetail.svelte";
  import EntryForm from "./EntryForm.svelte";
  import Generator from "./Generator.svelte";
  import ImportDialog from "./ImportDialog.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import ProfilesPane from "./ProfilesPane.svelte";
  import SecurityView from "./SecurityView.svelte";
  import Settings from "./Settings.svelte";

  let {
    status,
    onLocked,
  }: { status: Status; onLocked: (reason: "idle" | "manual" | "expired") => void } = $props();

  type Filter =
    | { type: "all" }
    | { type: "favorites" }
    | { type: "expiring" }
    | { type: "kind"; kind: Kind }
    | { type: "tag"; tag: string }
    | { type: "profiles" }
    | { type: "security" };

  let entries = $state<EntrySummary[]>([]);
  let loaded = $state(false);
  let filter = $state<Filter>({ type: "all" });
  let query = $state("");
  let selectedId = $state<string | null>(null);
  let detail = $state<Detail | null>(null);
  let form = $state<{ kind: Kind; entry: Detail | null } | null>(null);
  let showGenerator = $state(false);
  let showSettings = $state(false);
  let showImport = $state(false);
  let confirmDelete = $state<Detail | null>(null);
  let newMenuOpen = $state(false);
  let searchEl = $state<HTMLInputElement>();
  let templates = $state<KeyTemplate[]>([]);

  const modalOpen = $derived(!!form || showGenerator || showSettings || showImport || !!confirmDelete);

  function handle(e: unknown) {
    if (e instanceof ApiError && e.kind === "locked") onLocked("expired");
    else toast((e as Error).message, "error");
  }

  async function load() {
    try {
      entries = await api.listEntries();
      loaded = true;
      if (selectedId && !entries.some((e) => e.id === selectedId)) {
        selectedId = null;
        detail = null;
      } else if (selectedId) {
        detail = await api.getEntry(selectedId);
      }
    } catch (e) {
      handle(e);
    }
  }

  async function select(id: string) {
    try {
      detail = await api.getEntry(id);
      selectedId = id;
    } catch (e) {
      handle(e);
    }
  }

  const isExpiring = (e: { expiresAt: string | null }) => {
    const d = daysUntil(e.expiresAt);
    return d !== null && d <= EXPIRING_SOON_DAYS;
  };

  function matchesFilter(e: EntrySummary, f: Filter) {
    switch (f.type) {
      case "all":
        return true;
      case "favorites":
        return e.favorite;
      case "expiring":
        return isExpiring(e);
      case "kind":
        return e.kind === f.kind;
      case "tag":
        return e.tags.includes(f.tag);
      case "profiles":
      case "security":
        return false;
    }
  }

  function matchesQuery(e: EntrySummary, q: string) {
    q = q.trim().toLowerCase();
    if (!q) return true;
    return [e.title, e.subtitle, kindInfo(e.kind).label, ...e.tags].some((s) =>
      s.toLowerCase().includes(q),
    );
  }

  const tags = $derived([...new Set(entries.flatMap((e) => e.tags))].sort((a, b) => a.localeCompare(b)));
  const visible = $derived(
    entries
      .filter((e) => matchesFilter(e, filter) && matchesQuery(e, query))
      .sort(
        (a, b) =>
          Number(b.favorite) - Number(a.favorite) ||
          a.title.localeCompare(b.title, undefined, { sensitivity: "base" }),
      ),
  );
  const count = (f: Filter) => entries.filter((e) => matchesFilter(e, f)).length;
  const isActive = (f: Filter) => JSON.stringify(f) === JSON.stringify(filter);
  const filterTitle = $derived(
    filter.type === "all"
      ? "All items"
      : filter.type === "favorites"
        ? "Favorites"
        : filter.type === "expiring"
          ? "Expiring soon"
          : filter.type === "kind"
            ? kindInfo(filter.kind).plural
            : filter.type === "tag"
              ? `#${filter.tag}`
              : filter.type === "security"
                ? "Security"
                : "Profiles",
  );

  async function copy(field: SecretField, label: string) {
    if (!detail) return;
    try {
      await api.copySecret(detail.id, field);
      toast(`${label} copied · clears in 30 s`);
    } catch (e) {
      handle(e);
    }
  }

  async function copyText(value: string, label: string) {
    try {
      await api.copyText(value);
      toast(`${label} copied · clears in 30 s`);
    } catch (e) {
      handle(e);
    }
  }

  async function reveal(field: SecretField): Promise<string | undefined> {
    if (!detail) return;
    try {
      return await api.revealSecret(detail.id, field);
    } catch (e) {
      handle(e);
    }
  }

  function inputFrom(d: Detail): EntryInput {
    return {
      id: d.id,
      kind: d.kind,
      title: d.title,
      tags: d.tags,
      favorite: d.favorite,
      expiresAt: d.expiresAt,
      secret: null,
      notes: null,
      username: d.username,
      urls: d.urls,
      provider: d.provider,
      envVar: d.envVar,
      scopes: d.scopes,
      issuer: d.issuer,
      account: d.account,
      totp: null,
      // Resend the field list unchanged; a null value keeps the stored secret.
      fields: d.fields.map((f) => ({ name: f.name, secret: f.secret, value: f.value })),
    };
  }

  async function toggleFavorite() {
    if (!detail) return;
    try {
      await api.saveEntry({ ...inputFrom(detail), favorite: !detail.favorite });
      await load();
    } catch (e) {
      handle(e);
    }
  }

  /** Returns an error message for the form, or null on success. */
  async function save(input: EntryInput): Promise<string | null> {
    try {
      const id = await api.saveEntry(input);
      form = null;
      toast(input.id ? "Saved" : "Added");
      selectedId = id;
      await load();
      // Make sure a new entry isn't hidden by the current filter or search.
      if (!visible.some((e) => e.id === id)) {
        filter = { type: "all" };
        query = "";
      }
      return null;
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") {
        onLocked("expired");
        return null;
      }
      return (e as Error).message;
    }
  }

  async function remove() {
    const target = confirmDelete;
    confirmDelete = null;
    if (!target) return;
    try {
      await api.deleteEntry(target.id);
      toast(`Deleted “${target.title}”`);
      await load();
    } catch (e) {
      handle(e);
    }
  }

  async function lock() {
    await api.lock().catch(() => {});
    onLocked("manual");
  }

  function startNew(kind: Kind) {
    newMenuOpen = false;
    form = { kind, entry: null };
  }

  async function move(delta: number) {
    if (!visible.length) return;
    const i = visible.findIndex((e) => e.id === selectedId);
    const next = visible[Math.max(0, Math.min(visible.length - 1, i < 0 ? 0 : i + delta))];
    await select(next.id);
    await tick();
    document.querySelector(`[data-id="${next.id}"]`)?.scrollIntoView({ block: "nearest" });
  }

  function onSearchKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      move(e.key === "ArrowDown" ? 1 : -1);
    } else if (e.key === "Enter" && detail) {
      e.preventDefault();
      copy("primary", "Secret");
    } else if (e.key === "Escape" && query) {
      query = "";
    }
  }

  function onGlobalKey(e: KeyboardEvent) {
    if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
    const key = e.key.toLowerCase();
    if (key === "l") {
      e.preventDefault();
      lock();
    } else if (modalOpen) {
      return;
    } else if (key === "f" || key === "k") {
      e.preventDefault();
      searchEl?.focus();
      searchEl?.select();
    } else if (key === "n") {
      e.preventDefault();
      startNew(filter.type === "kind" ? filter.kind : "password");
    } else if (key === "g") {
      e.preventDefault();
      showGenerator = true;
    }
  }

  async function manage(provider: string) {
    try {
      await api.openManagePage(provider);
    } catch (e) {
      handle(e);
    }
  }

  onMount(() => {
    load();
    api.keyTemplates().then((t) => (templates = t)).catch(() => {});
    let last = 0;
    const activity = () => {
      const now = Date.now();
      if (now - last < 15_000) return;
      last = now;
      api
        .touch()
        .then((unlocked) => !unlocked && onLocked("idle"))
        .catch(() => {});
    };
    // Picks up changes made by the CLI while the window was in the background.
    const onFocus = () => load();
    const closeMenu = () => (newMenuOpen = false);
    window.addEventListener("pointerdown", activity);
    window.addEventListener("keydown", activity);
    window.addEventListener("focus", onFocus);
    window.addEventListener("click", closeMenu);
    return () => {
      window.removeEventListener("pointerdown", activity);
      window.removeEventListener("keydown", activity);
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("click", closeMenu);
    };
  });
</script>

<svelte:window onkeydown={onGlobalKey} />

{#snippet navItem(f: Filter, icon: IconName, label: string)}
  <button class="nav" class:active={isActive(f)} onclick={() => (filter = f)}>
    <Icon name={icon} size={15} />
    <span class="label">{label}</span>
    <span class="count">{count(f) || ""}</span>
  </button>
{/snippet}

<div class="shell">
  <aside class="sidebar">
    <div class="brand">
      <span class="mark"><Icon name="shield" size={16} /></span>
      HideOS
    </div>

    <nav>
      {@render navItem({ type: "all" }, "layers", "All items")}
      {@render navItem({ type: "favorites" }, "star", "Favorites")}
      {@render navItem({ type: "security" }, "shield", "Security")}
      {#if count({ type: "expiring" })}
        {@render navItem({ type: "expiring" }, "alert", "Expiring soon")}
      {/if}

      <div class="section">Types</div>
      {#each KINDS as k (k.kind)}
        {@render navItem({ type: "kind", kind: k.kind }, k.icon, k.plural)}
      {/each}

      <div class="section">Developer</div>
      {@render navItem({ type: "profiles" }, "terminal", "Profiles")}

      {#if tags.length}
        <div class="section">Tags</div>
        {#each tags as tag (tag)}
          {@render navItem({ type: "tag", tag }, "tag", tag)}
        {/each}
      {/if}
    </nav>

    <div class="sidebar-foot">
      <button class="nav" onclick={() => (showGenerator = true)} title="Ctrl+G">
        <Icon name="dice" size={15} /><span class="label">Generator</span>
      </button>
      <button class="nav" onclick={() => (showSettings = true)}>
        <Icon name="settings" size={15} /><span class="label">Settings</span>
      </button>
      <button class="nav" onclick={lock} title="Ctrl+L">
        <Icon name="lock" size={15} /><span class="label">Lock</span>
      </button>
    </div>
  </aside>

  {#if filter.type === "profiles"}
    <ProfilesPane {entries} onError={handle} onCopyText={copyText} />
  {:else if filter.type === "security"}
    <SecurityView
      {entries}
      onError={handle}
      onEntriesChanged={load}
      onOpen={(id) => {
        filter = { type: "all" };
        query = "";
        select(id);
      }}
    />
  {:else}
  <section class="list-pane">
    <header class="list-head">
      <div class="search">
        <Icon name="search" size={15} />
        <input
          bind:this={searchEl}
          bind:value={query}
          onkeydown={onSearchKey}
          placeholder="Search"
          spellcheck="false"
          aria-label="Search entries"
        />
        <kbd>Ctrl F</kbd>
      </div>
      <div class="new-wrap">
        <button
          class="btn primary new"
          onclick={(e) => {
            e.stopPropagation();
            newMenuOpen = !newMenuOpen;
          }}
          aria-haspopup="menu"
          aria-expanded={newMenuOpen}
        >
          <Icon name="plus" size={15} /> New
        </button>
        {#if newMenuOpen}
          <div class="menu" role="menu">
            {#each KINDS as k (k.kind)}
              <button role="menuitem" onclick={() => startNew(k.kind)}>
                <span class="avatar sm" style:--c="var(--kind-{k.kind})"><Icon name={k.icon} size={13} /></span>
                {k.label}
              </button>
            {/each}
          </div>
        {/if}
      </div>
    </header>

    <div class="list-title">
      {filterTitle}
      <span>{visible.length}</span>
    </div>

    <div class="list" role="listbox" aria-label="Entries">
      {#each visible as e (e.id)}
        {@const days = daysUntil(e.expiresAt)}
        <button
          class="item"
          class:selected={e.id === selectedId}
          data-id={e.id}
          role="option"
          aria-selected={e.id === selectedId}
          onclick={() => select(e.id)}
        >
          <span class="avatar" style:--c="var(--kind-{e.kind})"><Icon name={kindInfo(e.kind).icon} size={16} /></span>
          <span class="text">
            <span class="title">
              {e.title}
              {#if e.favorite}<span class="fav"><Icon name="star" size={11} /></span>{/if}
            </span>
            <span class="sub">
              {#if e.hasTotp && e.kind !== "totp"}<span class="has-2fa" title="Has 2FA">2FA</span>{/if}
              {e.subtitle || kindInfo(e.kind).label}
            </span>
          </span>
          {#if days !== null && days <= EXPIRING_SOON_DAYS}
            <span class="chip" class:danger={days < 0} class:warn={days >= 0}>
              {days < 0 ? "Expired" : days === 0 ? "Today" : `${days}d`}
            </span>
          {/if}
        </button>
      {:else}
        {#if loaded && entries.length === 0}
          <div class="empty">
            <p class="empty-title">Your vault is empty</p>
            <p>Add the first thing you want to keep safe.</p>
            <div class="starters">
              {#each KINDS.slice(0, 3) as k (k.kind)}
                <button class="btn small" onclick={() => startNew(k.kind)}>
                  <Icon name={k.icon} size={14} /> {k.label}
                </button>
              {/each}
            </div>
          </div>
        {:else if loaded}
          <div class="empty"><p>No matches{query ? ` for “${query}”` : ""}.</p></div>
        {/if}
      {/each}
    </div>
  </section>

  <section class="detail-pane">
    {#if detail}
      <EntryDetail
        {detail}
        onCopy={copy}
        onCopyText={copyText}
        onReveal={reveal}
        onEdit={() => detail && (form = { kind: detail.kind, entry: detail })}
        onDelete={() => (confirmDelete = detail)}
        onFavorite={toggleFavorite}
        {templates}
        onManage={manage}
        onChanged={load}
      />
    {:else}
      <div class="placeholder">
        <Icon name="shield" size={40} />
        <p>Select an item to see its details</p>
        <dl>
          <dt><kbd>Ctrl N</kbd></dt><dd>New entry</dd>
          <dt><kbd>↑ ↓</kbd></dt><dd>Move through the list</dd>
          <dt><kbd>Enter</kbd></dt><dd>Copy the selected secret</dd>
          <dt><kbd>Ctrl G</kbd></dt><dd>Password generator</dd>
          <dt><kbd>Ctrl L</kbd></dt><dd>Lock</dd>
        </dl>
      </div>
    {/if}
  </section>
  {/if}
</div>

{#if form}
  {#key form}
    <EntryForm
      kind={form.kind}
      entry={form.entry}
      onSave={save}
      onReveal={reveal}
      {templates}
      onClose={() => (form = null)}
    />
  {/key}
{/if}

{#if showGenerator}
  <Modal title="Password generator" onClose={() => (showGenerator = false)} width={460}>
    <Generator onCopy={(v) => copyText(v, "Password")} />
  </Modal>
{/if}

{#if showSettings}
  <Settings
    {status}
    onClose={() => (showSettings = false)}
    onCopyText={copyText}
    onError={handle}
    onImport={() => {
      showSettings = false;
      showImport = true;
    }}
  />
{/if}

{#if showImport}
  <ImportDialog onClose={() => (showImport = false)} onImported={load} />
{/if}

{#if confirmDelete}
  <Modal title="Delete entry?" onClose={() => (confirmDelete = null)} width={400}>
    <p class="confirm">
      <strong>{confirmDelete.title}</strong> will be removed from your vault. Older copies stay in the
      vault's encrypted backups for a while.
    </p>
    {#snippet footer()}
      <button class="btn" onclick={() => (confirmDelete = null)}>Cancel</button>
      <button class="btn danger solid" onclick={remove}><Icon name="trash" size={14} /> Delete</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .shell {
    display: grid;
    grid-template-columns: 216px minmax(280px, 340px) 1fr;
    height: 100vh;
  }

  /* Sidebar */
  .sidebar {
    display: flex;
    flex-direction: column;
    min-height: 0;
    padding: 14px 10px 10px;
    background: var(--surface-2);
    border-right: 1px solid var(--border);
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 9px;
    padding: 2px 8px 14px;
    font-weight: 700;
    font-size: 15px;
    letter-spacing: -0.01em;
  }
  .mark {
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    border-radius: 8px;
    background: var(--accent);
    color: var(--accent-text);
  }
  nav {
    flex: 1;
    overflow: auto;
    display: grid;
    align-content: start;
    gap: 1px;
  }
  .section {
    padding: 14px 10px 5px;
    color: var(--muted);
    font-size: 11px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .nav {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    height: 32px;
    padding: 0 10px;
    border: 0;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text-2);
    text-align: left;
    cursor: pointer;
  }
  .nav:hover {
    background: var(--surface-hover);
    color: var(--text);
  }
  .nav.active {
    background: var(--accent-soft);
    color: var(--accent);
    font-weight: 600;
  }
  .nav .label {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nav .count {
    color: var(--muted);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .sidebar-foot {
    display: grid;
    gap: 1px;
    padding-top: 8px;
    border-top: 1px solid var(--border);
  }

  /* List */
  .list-pane {
    display: flex;
    flex-direction: column;
    min-height: 0;
    background: var(--surface);
    border-right: 1px solid var(--border);
  }
  .list-head {
    display: flex;
    gap: 8px;
    padding: 12px 12px 8px;
  }
  .search {
    flex: 1;
    display: flex;
    align-items: center;
    gap: 8px;
    height: 34px;
    padding: 0 10px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius-sm);
    background: var(--surface);
    color: var(--muted);
  }
  .search:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--accent-soft);
  }
  .search input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: transparent;
    color: var(--text);
  }
  kbd {
    padding: 1px 5px;
    border: 1px solid var(--border);
    border-bottom-width: 2px;
    border-radius: 5px;
    color: var(--muted);
    font: 11px var(--font);
    white-space: nowrap;
  }
  .new-wrap {
    position: relative;
  }
  .new {
    padding: 0 12px;
  }
  .menu {
    position: absolute;
    right: 0;
    top: 40px;
    z-index: 20;
    width: 190px;
    padding: 5px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
  }
  .menu button {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 7px 8px;
    border: 0;
    border-radius: var(--radius-sm);
    background: transparent;
    text-align: left;
    cursor: pointer;
  }
  .menu button:hover {
    background: var(--surface-hover);
  }
  .list-title {
    display: flex;
    justify-content: space-between;
    padding: 6px 18px 6px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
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
    color: var(--c);
    background: color-mix(in srgb, var(--c) 14%, transparent);
  }
  .avatar.sm {
    width: 24px;
    height: 24px;
    border-radius: 6px;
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
    display: flex;
    align-items: center;
    gap: 5px;
    font-weight: 550;
  }
  .fav {
    display: inline-flex;
    color: var(--warn);
  }
  .fav :global(svg) {
    fill: currentColor;
  }
  .sub {
    color: var(--muted);
    font-size: 12.5px;
  }
  .has-2fa {
    margin-right: 4px;
    padding: 0 4px;
    border-radius: 4px;
    background: var(--surface-hover);
    color: var(--text-2);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.03em;
  }
  .empty {
    padding: 36px 16px;
    text-align: center;
    color: var(--muted);
  }
  .empty p {
    margin: 4px 0;
  }
  .empty-title {
    color: var(--text);
    font-weight: 600;
  }
  .starters {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: 6px;
    margin-top: 14px;
  }

  /* Detail */
  .detail-pane {
    min-width: 0;
    min-height: 0;
    overflow: auto;
    background: var(--bg);
  }
  .placeholder {
    height: 100%;
    display: grid;
    place-content: center;
    justify-items: center;
    gap: 10px;
    color: var(--muted);
  }
  .placeholder p {
    margin: 0 0 8px;
  }
  .placeholder dl {
    display: grid;
    grid-template-columns: auto auto;
    gap: 7px 12px;
    margin: 0;
    font-size: 12.5px;
  }
  .placeholder dt {
    text-align: right;
  }
  .placeholder dd {
    margin: 0;
  }
  .confirm {
    margin: 0;
    color: var(--text-2);
  }
</style>
