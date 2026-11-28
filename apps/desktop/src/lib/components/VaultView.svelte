<script lang="ts">
  import { onMount, tick } from "svelte";
  import {
    api,
    ApiError,
    daysUntil,
    EXPIRING_SOON_DAYS,
    expiryStatus,
    KINDS,
    kindInfo,
    primaryCopy,
    relativeTime,
    type EntryDetail as Detail,
    type EntryInput,
    type BreachResult,
    type EntrySummary,
    type HealthReport,
    type IconName,
    type KeyTemplate,
    type Kind,
    type PhoneSyncStatus,
    type SecretField,
    type Status,
    type TrashItem,
  } from "$lib/api";
  import { platform, viewport } from "$lib/platform.svelte";
  import { prefs } from "$lib/prefs.svelte";
  import { toast } from "$lib/toast.svelte";
  import Dashboard from "./Dashboard.svelte";
  import Drawer from "./Drawer.svelte";
  import EntryDetail from "./EntryDetail.svelte";
  import EntryForm from "./EntryForm.svelte";
  import EntryTable from "./EntryTable.svelte";
  import ActivityView from "./ActivityView.svelte";
  import AuthenticatorView from "./AuthenticatorView.svelte";
  import Generator from "./Generator.svelte";
  import ImportDialog from "./ImportDialog.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";
  import ProfilesPane from "./ProfilesPane.svelte";
  import SecurityView from "./SecurityView.svelte";
  import Settings, { type SettingsTab } from "./Settings.svelte";
  import TrashView from "./TrashView.svelte";
  import FilesView from "./FilesView.svelte";
  import KeyFileNeeded from "./KeyFileNeeded.svelte";

  let {
    status,
    onLocked,
    onStatusChanged,
  }: {
    status: Status;
    onLocked: (reason: "idle" | "manual" | "expired") => void;
    /** Settings changed something `status` reports, e.g. the timeouts. */
    onStatusChanged: () => void;
  } = $props();

  type View = "home" | "items" | "codes" | "profiles" | "security" | "activity" | "settings" | "trash" | "files";
  type Scope = "all" | "favorites" | "expiring";

  let entries = $state<EntrySummary[]>([]);
  let report = $state<HealthReport | null>(null);
  /** Deleted or removed-by-sync entries, kept 30 days on this device. */
  let trash = $state<TrashItem[]>([]);
  let trashLoaded = $state(false);
  let loaded = $state(false);
  let view = $state<View>("home");
  /** Files was opened from a file key's "Decrypt a file with this key…". */
  let decryptWith = $state<{ id: string; title: string } | null>(null);
  function showFiles(key: { id: string; title: string } | null = null) {
    decryptWith = key;
    drawerOpen = false;
    go("files");
  }
  let scope = $state<Scope>("all");
  let kindTab = $state<Kind | "all">("all");
  let tagTab = $state("");
  let query = $state("");
  let selectedId = $state<string | null>(null);
  let detail = $state<Detail | null>(null);
  let drawerOpen = $state(false);
  let form = $state<{ kind: Kind; entry: Detail | null } | null>(null);
  let showGenerator = $state(false);
  let settingsTab = $state<SettingsTab>("general");
  let showImport = $state(false);
  let showHelp = $state(false);
  let confirmDelete = $state<Detail | null>(null);
  let newMenuOpen = $state(false);
  let bellOpen = $state(false);
  let searchEl = $state<HTMLInputElement>();
  let templates = $state<KeyTemplate[]>([]);
  let breach = $state<{ result: BreachResult | null; at: number | null; busy: boolean; error: string | null }>({
    result: null,
    at: null,
    busy: false,
    error: null,
  });

  /** Sidebar "All items" submenu; remembered per device. */
  const TYPES_KEY = "hideos.nav.types";
  let typesOpen = $state(readFlag(TYPES_KEY, true));
  function readFlag(key: string, fallback: boolean) {
    try {
      const v = localStorage.getItem(key);
      return v === null ? fallback : v === "1";
    } catch {
      return fallback;
    }
  }
  function toggleTypes() {
    typesOpen = !typesOpen;
    try {
      localStorage.setItem(TYPES_KEY, typesOpen ? "1" : "0");
    } catch {
      /* private mode: just don't remember it */
    }
  }
  /** Profiles and the terminal tips are for the CLI, which the phone doesn't have. */
  const devMode = $derived(prefs.devMode && !platform.mobile);

  // The phone's sync with the PC, for the small "Synced 2 minutes ago" line on Home.
  let phoneSync = $state<PhoneSyncStatus | null>(null);
  const syncNote = $derived.by(() => {
    const s = phoneSync;
    if (!s?.paired) return null;
    const pc = s.desktopName ?? "your PC";
    if (s.syncing) return { text: `Syncing with ${pc}…`, tone: "busy" as const };
    if (s.removed) return { text: `Removed on ${pc}`, tone: "bad" as const };
    if (s.lastError) return { text: "Last sync didn't work", tone: "bad" as const };
    if (s.lastSyncAt) return { text: `Synced ${relativeTime(s.lastSyncAt)}`, tone: "ok" as const };
    return { text: `Paired with ${pc}`, tone: "ok" as const };
  });

  /** Types listed under "All items"; 2FA has its own tab, and file keys show once there are some. */
  /** Always in the sidebar; the other kinds show up once the vault has one (or while it's open). */
  const CORE_KINDS: Kind[] = ["password", "api_key", "token", "note"];
  const NAV_KINDS = $derived(
    KINDS.filter(
      (k) =>
        k.kind !== "totp" &&
        (CORE_KINDS.includes(k.kind) || kindCount(k.kind) > 0 || isNav("items", "all", k.kind)),
    ),
  );
  /** What "New entry" offers. */
  const NEW_KINDS = KINDS.filter((k) => k.byHand);

  const modalOpen = $derived(
    !!form || showGenerator || showImport || showHelp || !!confirmDelete,
  );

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
        drawerOpen = false;
      } else if (selectedId) {
        detail = await api.getEntry(selectedId);
      }
    } catch (e) {
      handle(e);
      return;
    }
    trash = await api.trashList().catch(() => trash);
    trashLoaded = true;
    // The dashboard can live without it, so a failure here stays quiet.
    report = await api.healthReport().catch(() => null);
  }

  async function select(id: string) {
    try {
      detail = await api.getEntry(id);
      selectedId = id;
    } catch (e) {
      handle(e);
    }
  }

  async function open(id: string) {
    await select(id);
    if (detail?.id === id) drawerOpen = true;
  }

  const isDue = (e: { expiresAt: string | null }) => {
    const d = daysUntil(e.expiresAt);
    return d !== null && d <= EXPIRING_SOON_DAYS;
  };

  function inScope(e: EntrySummary, s: Scope) {
    return s === "all" || (s === "favorites" ? e.favorite : isDue(e));
  }

  function matchesQuery(e: EntrySummary, q: string) {
    q = q.trim().toLowerCase();
    if (!q) return true;
    return [e.title, e.subtitle, kindInfo(e.kind).label, ...e.tags, ...e.fieldNames].some((s) =>
      s.toLowerCase().includes(q),
    );
  }

  const byName = (a: EntrySummary, b: EntrySummary) =>
    Number(b.favorite) - Number(a.favorite) ||
    a.title.localeCompare(b.title, undefined, { sensitivity: "base" });
  const byRecent = (a: EntrySummary, b: EntrySummary) => b.updated.localeCompare(a.updated);

  const listed = $derived(entries.filter((e) => inScope(e, scope) && matchesQuery(e, query)).sort(byName));
  const recent = $derived([...entries].sort(byRecent));
  const count = (s: Scope) => entries.filter((e) => inScope(e, s)).length;
  const dueEntries = $derived(
    entries.filter(isDue).sort((a, b) => (daysUntil(a.expiresAt) ?? 0) - (daysUntil(b.expiresAt) ?? 0)),
  );

  /** Phones are tapped, not clicked. */
  const tapify = (s: string) => (platform.mobile ? s.replace(/\bClick\b/g, "Tap") : s);

  const scopeTitle: Record<Scope, string> = { all: "All items", favorites: "Favorites", expiring: "Expiring soon" };
  const scopeHint: Record<Scope, string> = {
    all: "Everything in your vault. Click an item to view, copy or edit it.",
    favorites: "The items you starred, kept close at hand.",
    expiring: `Keys and passwords that expire within ${EXPIRING_SOON_DAYS} days, or already have.`,
  };

  function go(v: View, s: Scope = "all", kind: Kind | "all" = "all") {
    view = v;
    scope = s;
    kindTab = kind;
    if (v !== "items" && v !== "codes") query = "";
    bellOpen = newMenuOpen = false;
  }
  const isNav = (v: View, s: Scope = "all", kind: Kind | "all" = "all") =>
    view === v && (v !== "items" || (scope === s && kindTab === kind));
  const kindCount = (k: Kind) => entries.filter((e) => e.kind === k).length;
  const codeCount = $derived(entries.filter((e) => e.kind === "totp" || e.hasTotp).length);

  // ---------------------------------------------------------------- actions

  async function copy(field: SecretField, label: string) {
    if (!detail) return;
    try {
      await api.copySecret(detail.id, field);
      toast(`${label} copied · clears in ${status.clipboardClearSecs} s`);
    } catch (e) {
      handle(e);
    }
  }

  async function copyRow(e: EntrySummary) {
    const main = primaryCopy(e.kind);
    if (!main) return;
    const { field, label } = main;
    try {
      await api.copySecret(e.id, field);
      toast(`${label} copied · clears in ${status.clipboardClearSecs} s`);
    } catch (err) {
      handle(err);
    }
  }

  async function copyCode(id: string, label: string) {
    try {
      await api.copySecret(id, "code");
      toast(`${label} copied · clears in ${status.clipboardClearSecs} s`);
    } catch (e) {
      handle(e);
    }
  }

  async function runBreachCheck() {
    breach.busy = true;
    breach.error = null;
    try {
      breach.result = await api.breachCheck();
      breach.at = Date.now();
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") onLocked("expired");
      else breach.error = (e as Error).message;
    } finally {
      breach.busy = false;
    }
  }

  async function copyText(value: string, label: string) {
    try {
      await api.copyText(value);
      toast(`${label} copied · clears in ${status.clipboardClearSecs} s`);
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
      card: d.card ? { holder: d.card.holder, expiry: d.card.expiry, cvv: null, pin: null } : null,
      identity: d.identity ?? null,
      publicKey: d.sshKey?.publicKey ?? null,
    };
  }

  async function toggleFavorite(id: string) {
    try {
      const d = detail?.id === id ? detail : await api.getEntry(id);
      await api.saveEntry({ ...inputFrom(d), favorite: !d.favorite });
      await load();
    } catch (e) {
      handle(e);
    }
  }

  async function edit(id: string) {
    try {
      const d = detail?.id === id ? detail : await api.getEntry(id);
      form = { kind: d.kind, entry: d };
    } catch (e) {
      handle(e);
    }
  }

  async function askDelete(id: string) {
    try {
      confirmDelete = detail?.id === id ? detail : await api.getEntry(id);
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
      // Make sure a new entry isn't hidden by the current filters.
      if (view === "items" && !listed.some((e) => e.id === id)) {
        scope = "all";
        query = "";
      }
      kindTab = kindTab === "all" || kindTab === input.kind ? kindTab : "all";
      tagTab = "";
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
      toast(`Moved “${target.title}” to the Trash`);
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

  /** Moves the highlight through whatever table is on screen, in its order. */
  async function move(delta: number) {
    const ids = [...document.querySelectorAll<HTMLElement>(".tr[data-id]")].map((el) => el.dataset.id!);
    if (!ids.length) return;
    const i = ids.indexOf(selectedId ?? "");
    const next = ids[Math.max(0, Math.min(ids.length - 1, i < 0 ? 0 : i + delta))];
    await select(next);
    await tick();
    document.querySelector(`[data-id="${next}"]`)?.scrollIntoView({ block: "nearest" });
  }

  function onSearchInput() {
    if (query.trim() && view !== "items" && view !== "codes") {
      view = "items";
      scope = "all";
    }
  }

  function onSearchKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      move(e.key === "ArrowDown" ? 1 : -1);
    } else if (e.key === "Enter" && detail) {
      e.preventDefault();
      const main = primaryCopy(detail.kind);
      if (main) copy(main.field, main.label);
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
      drawerOpen = false;
      searchEl?.focus();
      searchEl?.select();
    } else if (key === "n") {
      e.preventDefault();
      startNew(kindTab !== "all" && kindInfo(kindTab).byHand ? kindTab : "password");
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
    const closeMenus = () => (newMenuOpen = bellOpen = false);
    window.addEventListener("pointerdown", activity);
    window.addEventListener("keydown", activity);
    window.addEventListener("focus", onFocus);
    window.addEventListener("click", closeMenus);
    // A phone synced: show what it brought, and say so if it removed or replaced entries.
    const offSynced = api.onVaultSynced((e) => {
      load();
      if (e.notice) toast(e.notice);
    });
    let offPhone = () => {};
    if (platform.mobile) {
      api.phoneSyncStatus().then((s) => (phoneSync = s)).catch(() => {});
      offPhone = api.onPhoneSyncStatus((s) => (phoneSync = s));
    }
    return () => {
      offSynced();
      offPhone();
      window.removeEventListener("pointerdown", activity);
      window.removeEventListener("keydown", activity);
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("click", closeMenus);
    };
  });

  // Profiles are a developer tool; leaving developer mode leaves the page too.
  $effect(() => {
    if (!devMode && view === "profiles") go("home");
  });

  const lockMinutes = $derived(Math.max(1, Math.round(status.autoLockSecs / 60)));
</script>

<svelte:window onkeydown={onGlobalKey} />

{#snippet navItem(icon: IconName, label: string, active: boolean, onclick: () => void, badge = 0, title = "", alert = false)}
  <button class="nav" class:active {onclick} {title} aria-current={active ? "page" : undefined}>
    <Icon name={icon} size={17} />
    <span class="label">{label}</span>
    {#if badge}<span class={alert ? "badge" : "count"}>{badge}</span>{/if}
  </button>
{/snippet}

{#snippet tab(icon: IconName, label: string, active: boolean, onclick: () => void)}
  <button class="tab" class:active {onclick} aria-current={active ? "page" : undefined}>
    <span class="pip"><Icon name={icon} size={20} /></span>
    <span class="tab-label">{label}</span>
  </button>
{/snippet}

{#snippet table(home: boolean)}
  <EntryTable
    entries={home ? recent : listed}
    title={home ? "Your vault" : scope === "all" && kindTab !== "all" ? kindInfo(kindTab).plural : scopeTitle[scope]}
    hint={tapify(
      home
        ? "Recently changed items. Click one to view, copy or edit it."
        : scope === "all" && kindTab === "password"
          ? "Your website logins. Group them by site or see them all in one list."
          : scopeHint[scope],
    )}
    bind:kind={kindTab}
    bind:tag={tagTab}
    limit={home ? 6 : null}
    {selectedId}
    {loaded}
    emptyVault={entries.length === 0}
    {query}
    onOpen={open}
    onCopy={copyRow}
    onEdit={edit}
    onFavorite={toggleFavorite}
    onDelete={askDelete}
    onNew={startNew}
    onViewAll={() => go("items")}
  />
{/snippet}

{#snippet homeTable()}{@render table(true)}{/snippet}

<div class="shell">
  <aside class="sidebar glass">
    <div class="brand">
      <span class="mark"><Icon name="shield" size={18} /></span>
      <span class="brand-text">
        <span class="name">HideOS</span>
        <span class="tag">Secure vault</span>
      </span>
    </div>

    <nav>
      {@render navItem("grid", "Home", isNav("home"), () => go("home"))}
      <div class="nav-group">
        {@render navItem("layers", "All items", isNav("items", "all"), () => go("items", "all"), entries.length)}
        <button
          class="expander"
          class:open={typesOpen}
          onclick={toggleTypes}
          aria-expanded={typesOpen}
          aria-label={typesOpen ? "Hide types" : "Show types"}
        >
          <Icon name="chevron-down" size={14} />
        </button>
      </div>
      {#if typesOpen}
        <div class="subnav">
          {#each NAV_KINDS as k (k.kind)}
            <button
              class="nav sub"
              class:active={isNav("items", "all", k.kind)}
              onclick={() => go("items", "all", k.kind)}
              aria-current={isNav("items", "all", k.kind) ? "page" : undefined}
              title={k.plural}
            >
              <Icon name={k.icon} size={15} />
              <span class="label">{k.plural}</span>
              <span class="count">{kindCount(k.kind) || ""}</span>
            </button>
          {/each}
        </div>
      {/if}
      {@render navItem("smartphone", "2FA codes", isNav("codes"), () => go("codes"))}
      {@render navItem("star", "Favorites", isNav("items", "favorites"), () => go("items", "favorites"))}
      {@render navItem("clock", "Expiring soon", isNav("items", "expiring"), () => go("items", "expiring"), count("expiring"), "", true)}
      {#if devMode}
        {@render navItem("terminal", "Profiles", isNav("profiles"), () => go("profiles"))}
      {/if}
      {@render navItem("shield", "Security", isNav("security"), () => go("security"))}
      {@render navItem("activity", "Activity", isNav("activity"), () => go("activity"))}
      {@render navItem("trash", "Trash", isNav("trash"), () => go("trash"), trash.length)}
      <div class="sep"></div>
      {@render navItem("dice", "Generator", false, () => (showGenerator = true), 0, "Ctrl+G")}
      {#if !platform.mobile}
        {@render navItem("file-lock", "Files", isNav("files"), () => showFiles())}
      {/if}
      {@render navItem("settings", "Settings", isNav("settings"), () => go("settings"))}
    </nav>

    <div class="me">
      <span class="me-avatar"><Icon name="user" size={16} /></span>
      <span class="me-text">
        <span class="me-name">My vault</span>
        <span class="me-sub">Locks after {lockMinutes} min idle</span>
      </span>
      <button class="icon-btn" onclick={lock} title="Lock (Ctrl+L)" aria-label="Lock"><Icon name="lock" size={16} /></button>
    </div>
  </aside>

  <main>
    <header class="topbar">
      <div class="search glass">
        <Icon name="search" size={17} />
        <input
          bind:this={searchEl}
          bind:value={query}
          oninput={onSearchInput}
          onkeydown={onSearchKey}
          placeholder={viewport.narrow ? "Search your vault" : "Search by name, username, provider or tag…"}
          spellcheck="false"
          aria-label="Search entries"
        />
        {#if !platform.mobile}<kbd>Ctrl F</kbd>{/if}
      </div>

      <div class="pop-wrap">
        <button
          class="round-btn"
          onclick={(e) => {
            e.stopPropagation();
            bellOpen = !bellOpen;
            newMenuOpen = false;
          }}
          aria-label="Notifications"
          aria-expanded={bellOpen}
        >
          <Icon name="bell" size={18} />
          {#if dueEntries.length}<span class="dot"></span>{/if}
        </button>
        {#if bellOpen}
          <!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
          <div class="popover notes" onclick={(e) => e.stopPropagation()}>
            <p class="pop-title">Notifications</p>
            {#each dueEntries as e (e.id)}
              {@const st = expiryStatus(e.expiresAt)}
              <button
                class="note"
                onclick={() => {
                  bellOpen = false;
                  open(e.id);
                }}
              >
                <span class="tile raised round" style:--c="var(--kind-{e.kind})"><Icon name={kindInfo(e.kind).icon} size={14} /></span>
                <span class="note-text">
                  <span class="note-title">{e.title}</span>
                  <span class="note-sub">{st.tone === "danger" ? "Has expired. Rotate it and update the entry." : "Expires soon. Create a replacement."}</span>
                </span>
                <span class="chip {st.tone}">{st.label}</span>
              </button>
            {:else}
              <p class="pop-empty"><Icon name="check" size={14} /> You're all caught up.</p>
            {/each}
          </div>
        {/if}
      </div>

      {#if !platform.mobile}
        <button class="round-btn wide-only" onclick={() => (showHelp = true)} aria-label="Keyboard shortcuts">
          <Icon name="help" size={18} />
        </button>
      {/if}

      <div class="pop-wrap">
        <button
          class="btn primary pill big new-btn"
          onclick={(e) => {
            e.stopPropagation();
            newMenuOpen = !newMenuOpen;
            bellOpen = false;
          }}
          aria-haspopup="menu"
          aria-expanded={newMenuOpen}
        >
          <Icon name="plus" size={16} /> <span class="new-label">New entry</span>
        </button>
        {#if newMenuOpen}
          <div class="popover menu" role="menu">
            {#each NEW_KINDS as k (k.kind)}
              <button role="menuitem" onclick={() => startNew(k.kind)}>
                <span class="tile raised round sm" style:--c="var(--kind-{k.kind})"><Icon name={k.icon} size={13} /></span>
                {k.label}
              </button>
            {/each}
          </div>
        {/if}
      </div>

      <!-- Phones: the sidebar's lock button lives in the header. -->
      <button class="round-btn narrow-only" onclick={lock} aria-label="Lock">
        <Icon name="lock" size={18} />
      </button>
    </header>

    <div class="content" class:fill={view === "profiles"}>
      {#if view === "home"}
        <Dashboard
          {entries}
          {report}
          {breach}
          onBreachCheck={runBreachCheck}
          table={homeTable}
          onOpen={open}
          onNew={startNew}
          onImport={() => (showImport = true)}
          onGenerator={() => (showGenerator = true)}
          onShowItems={(s) => go("items", s)}
          onShowSecurity={() => go("security")}
          onShowProfiles={() => go("profiles")}
          onFiles={platform.mobile ? undefined : () => showFiles()}
          {devMode}
          {syncNote}
          onShowSync={() => {
            settingsTab = "sync";
            go("settings");
          }}
        />
      {:else if view === "items"}
        {@render table(false)}
        <!-- Phones have no sidebar: the Trash is reached from the item list. -->
        {#if viewport.narrow}
          <button class="glass trash-link" onclick={() => go("trash")}>
            <span class="tile raised round sm"><Icon name="trash" size={13} /></span>
            <span class="trash-label">Trash</span>
            <span class="trash-count">{trash.length ? `${trash.length} item${trash.length === 1 ? "" : "s"}` : "Empty"}</span>
            <Icon name="chevron-right" size={15} />
          </button>
        {/if}
      {:else if view === "trash"}
        <TrashView items={trash} loaded={trashLoaded} onChanged={load} onError={handle} />
      {:else if view === "codes"}
        <AuthenticatorView
          {entries}
          {query}
          onCopy={copyCode}
          onOpen={open}
          onNew={() => startNew("totp")}
          onError={handle}
          clearSecs={status.clipboardClearSecs}
        />
      {:else if view === "settings"}
        <Settings
          {status}
          {entries}
          bind:tab={settingsTab}
          onCopyText={copyText}
          onError={handle}
          onImport={() => (showImport = true)}
          {onStatusChanged}
          onRestored={load}
        />
      {:else if view === "profiles"}
        <ProfilesPane {entries} onError={handle} onCopyText={copyText} />
      {:else if view === "activity"}
        <ActivityView onError={handle} />
      {:else if view === "files"}
        {#key decryptWith}
          <FilesView {decryptWith} onError={handle} onOpenEntry={open} onEntriesChanged={load} />
        {/key}
      {:else}
        <SecurityView {entries} onError={handle} onEntriesChanged={load} onOpen={open} onShowActivity={() => go("activity")} />
      {/if}
    </div>
  </main>

  <!-- Phones: bottom navigation instead of the sidebar. -->
  <nav class="tabbar narrow-only" aria-label="Sections">
    {@render tab("grid", "Home", view === "home", () => go("home"))}
    {@render tab("layers", "Items", view === "items", () => go("items"))}
    {@render tab("smartphone", "2FA", view === "codes", () => go("codes"))}
    {@render tab("shield", "Security", view === "security" || view === "activity", () => go("security"))}
    {@render tab("settings", "Settings", view === "settings", () => go("settings"))}
  </nav>
</div>

{#if drawerOpen && detail}
  <Drawer label={detail.title} onClose={() => (drawerOpen = false)}>
    <EntryDetail
      {detail}
      onCopy={copy}
      onCopyText={copyText}
      onReveal={reveal}
      onEdit={() => detail && edit(detail.id)}
      onDelete={() => (confirmDelete = detail)}
      onFavorite={() => detail && toggleFavorite(detail.id)}
      {templates}
      onManage={manage}
      onChanged={load}
      onDecryptFile={platform.mobile ? undefined : () => detail && showFiles({ id: detail.id, title: detail.title })}
    />
  </Drawer>
{/if}

<KeyFileNeeded />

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

{#if showImport}
  <ImportDialog onClose={() => (showImport = false)} onImported={load} />
{/if}

{#if showHelp}
  <Modal title="Keyboard shortcuts" onClose={() => (showHelp = false)} width={400}>
    <dl class="keys">
      <dt><kbd>Ctrl F</kbd></dt><dd>Search</dd>
      <dt><kbd>↑ ↓</kbd></dt><dd>Move through the list while searching</dd>
      <dt><kbd>Enter</kbd></dt><dd>Copy the highlighted item's secret</dd>
      <dt><kbd>Ctrl N</kbd></dt><dd>New entry</dd>
      <dt><kbd>Ctrl G</kbd></dt><dd>Password generator</dd>
      <dt><kbd>Ctrl L</kbd></dt><dd>Lock</dd>
      <dt><kbd>Ctrl Shift Space</kbd></dt><dd>Quick search from anywhere</dd>
      <dt><kbd>Esc</kbd></dt><dd>Close a panel or dialog</dd>
    </dl>
  </Modal>
{/if}

{#if confirmDelete}
  <Modal title="Delete entry?" onClose={() => (confirmDelete = null)} width={400}>
    <p class="confirm">
      <strong>{confirmDelete.title}</strong> goes to the Trash, where you can restore it for 30 days. It's deleted on
      your other devices too.{#if confirmDelete.kind === "file_key"}
        Once it leaves the Trash, the file this key opens can't be opened by anyone, ever.{/if}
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
    grid-template-columns: 236px minmax(0, 1fr);
    gap: 18px;
    height: 100vh;
    padding: 16px;
  }

  /* Sidebar */
  .sidebar {
    display: flex;
    flex-direction: column;
    min-height: 0;
    padding: 20px 14px 14px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 11px;
    padding: 0 8px 22px;
  }
  .mark {
    display: grid;
    place-items: center;
    flex: none;
    width: 36px;
    height: 36px;
    border-radius: 12px;
    color: var(--accent-text);
    background: linear-gradient(135deg, color-mix(in srgb, var(--accent) 75%, #fff), var(--accent));
    box-shadow: var(--glow);
  }
  .brand-text {
    display: grid;
    line-height: 1.2;
  }
  .name {
    font-weight: 750;
    font-size: 16px;
    letter-spacing: -0.015em;
  }
  .brand-text .tag {
    color: var(--muted);
    font-size: 12px;
  }
  nav {
    flex: 1;
    min-height: 0;
    overflow: auto;
    display: grid;
    align-content: start;
    gap: 4px;
  }
  .sep {
    height: 1px;
    margin: 8px 10px;
    background: var(--border);
  }
  .nav {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    height: 42px;
    padding: 0 14px;
    border: 0;
    border-radius: var(--radius);
    background: transparent;
    color: var(--text-2);
    font-weight: 500;
    text-align: left;
    cursor: pointer;
    transition:
      background var(--speed) var(--ease),
      color var(--speed) var(--ease);
  }
  .nav:hover {
    background: color-mix(in srgb, var(--surface-hover) 70%, transparent);
    color: var(--text);
  }
  .nav.active {
    background: linear-gradient(90deg, var(--accent-soft), color-mix(in srgb, var(--accent-soft) 55%, transparent));
    color: var(--accent);
    font-weight: 650;
    box-shadow: inset 0 0 0 1px color-mix(in srgb, var(--accent) 12%, transparent);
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
    font-weight: 500;
    font-variant-numeric: tabular-nums;
  }
  .nav.active .count {
    color: var(--accent);
  }
  .nav-group {
    position: relative;
  }
  .nav-group .nav {
    padding-right: 40px;
  }
  .expander {
    position: absolute;
    top: 50%;
    right: 6px;
    display: grid;
    place-items: center;
    width: 26px;
    height: 26px;
    border: 0;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--muted);
    transform: translateY(-50%) rotate(-90deg);
    cursor: pointer;
    transition:
      transform var(--speed) var(--ease),
      background var(--speed) var(--ease);
  }
  .expander.open {
    transform: translateY(-50%);
  }
  .expander:hover {
    background: var(--surface-hover);
    color: var(--text);
  }
  .subnav {
    position: relative;
    display: grid;
    gap: 2px;
    margin: 0 0 4px 22px;
    padding-left: 12px;
    border-left: 1px solid var(--border);
  }
  .nav.sub {
    height: 34px;
    padding: 0 10px;
    gap: 10px;
    font-size: 13px;
  }
  .me {
    margin-top: 12px;
  }
  .me {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 12px 4px 0 6px;
    border-top: 1px solid var(--border);
  }
  .me-avatar {
    display: grid;
    place-items: center;
    flex: none;
    width: 36px;
    height: 36px;
    border-radius: 50%;
    color: var(--accent);
    background: linear-gradient(150deg, var(--surface), var(--accent-soft));
    box-shadow: inset 0 0 0 1px var(--glass-edge), var(--shadow-sm);
  }
  .me-text {
    flex: 1;
    min-width: 0;
    display: grid;
    line-height: 1.25;
  }
  .me-name {
    font-weight: 600;
    font-size: 13px;
  }
  .me-sub {
    color: var(--muted);
    font-size: 11.5px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* Main column */
  main {
    display: flex;
    flex-direction: column;
    gap: 16px;
    min-width: 0;
    min-height: 0;
  }
  .topbar {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .search {
    flex: 1;
    max-width: 640px;
    margin-right: auto;
    display: flex;
    align-items: center;
    gap: 10px;
    height: 46px;
    padding: 0 16px 0 18px;
    border-radius: var(--radius-pill);
    color: var(--muted);
  }
  .search:focus-within {
    border-color: color-mix(in srgb, var(--accent) 45%, transparent);
    box-shadow:
      0 0 0 4px var(--ring),
      var(--card-shadow);
  }
  .search input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: transparent;
    color: var(--text);
  }
  .search input::placeholder {
    color: var(--muted);
  }
  kbd {
    padding: 1px 6px;
    border: 1px solid var(--border);
    border-bottom-width: 2px;
    border-radius: 6px;
    background: var(--surface);
    color: var(--muted);
    font: 11px var(--font);
    white-space: nowrap;
  }

  .pop-wrap {
    position: relative;
  }
  .popover {
    position: absolute;
    right: 0;
    top: calc(100% + 8px);
    z-index: 30;
    padding: 6px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    box-shadow: var(--shadow);
    animation: drop 0.14s var(--ease);
  }
  @keyframes drop {
    from {
      opacity: 0;
      transform: translateY(-4px);
    }
  }
  .menu {
    width: 200px;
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
  .notes {
    width: 340px;
    max-height: 420px;
    overflow: auto;
  }
  .pop-title {
    margin: 6px 10px 6px;
    font-weight: 650;
  }
  .pop-empty {
    display: flex;
    align-items: center;
    gap: 6px;
    margin: 4px 10px 10px;
    color: var(--ok);
    font-size: 13px;
  }
  .note {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 8px;
    border: 0;
    border-radius: var(--radius);
    background: transparent;
    text-align: left;
    cursor: pointer;
  }
  .note:hover {
    background: var(--surface-2);
  }
  .note-text {
    flex: 1;
    min-width: 0;
    display: grid;
  }
  .note-title {
    font-weight: 600;
    font-size: 13px;
  }
  .note-sub {
    color: var(--muted);
    font-size: 11.5px;
  }

  .content {
    flex: 1;
    min-height: 0;
    overflow: auto;
    /* Room for card shadows, which a scroll container would otherwise clip. */
    margin: -6px -10px -16px;
    padding: 6px 10px 24px;
  }
  .content.fill {
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  .content.fill > :global(*) {
    flex: 1;
    min-height: 0;
  }

  .confirm {
    margin: 0;
    color: var(--text-2);
  }
  .trash-link {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    min-height: 52px;
    margin-top: 14px;
    padding: 0 16px;
    color: var(--muted);
    text-align: left;
    cursor: pointer;
  }
  .trash-label {
    flex: 1;
    color: var(--text);
    font-weight: 600;
  }
  .trash-count {
    font-size: 13px;
  }
  .keys {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: 10px 14px;
    margin: 0;
    font-size: 13px;
  }
  .keys dt {
    text-align: right;
  }
  .keys dd {
    margin: 0;
    color: var(--text-2);
  }

  /* Short windows: tighter nav rows. */
  @media (max-height: 800px) {
    .nav {
      height: 38px;
    }
    .nav.sub {
      height: 32px;
    }
  }

  /* Narrow windows: icon-only sidebar. */
  @media (max-width: 1040px) {
    .shell {
      grid-template-columns: 76px minmax(0, 1fr);
      gap: 14px;
      padding: 12px;
    }
    .sidebar {
      padding: 16px 10px 12px;
      align-items: center;
    }
    .brand {
      padding: 0 0 18px;
    }
    .brand-text,
    .nav .label,
    .nav .count,
    .expander,
    .me-text,
    .me-avatar {
      display: none;
    }
    .subnav {
      margin: 0;
      padding: 0;
      border: 0;
    }
    .nav-group .nav {
      padding-right: 0;
    }
    .nav {
      position: relative;
      justify-content: center;
      width: 48px;
      padding: 0;
    }
    .nav .badge {
      position: absolute;
      top: 2px;
      right: 0;
      transform: scale(0.85);
    }
    .me {
      justify-content: center;
      padding: 10px 0 0;
    }
    .search kbd {
      display: none;
    }
  }

  /* Phones: header with search, cards in one column, bottom navigation. */
  .narrow-only {
    display: none;
  }
  @media (max-width: 719.98px) {
    .shell {
      display: flex;
      flex-direction: column;
      gap: 0;
      height: 100vh;
      height: 100dvh;
      padding: 0;
    }
    .sidebar,
    .wide-only {
      display: none;
    }
    .narrow-only {
      display: inline-grid;
    }
    main {
      flex: 1;
      gap: 0;
    }
    .topbar {
      gap: 8px;
      padding: calc(env(safe-area-inset-top, 0px) + 10px) max(14px, env(safe-area-inset-right, 0px)) 10px
        max(14px, env(safe-area-inset-left, 0px));
    }
    .search {
      min-width: 0;
      max-width: none;
      height: 44px;
      margin-right: 0;
      padding: 0 14px;
      gap: 8px;
    }
    .search input {
      font-size: 16px;
    }
    .round-btn {
      width: 44px;
      height: 44px;
    }
    .btn.new-btn {
      width: 44px;
      height: 44px;
      padding: 0;
    }
    .new-label {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
      white-space: nowrap;
    }
    .popover.notes {
      position: fixed;
      top: calc(env(safe-area-inset-top, 0px) + 62px);
      left: 12px;
      right: 12px;
      width: auto;
      max-height: 65vh;
    }
    .menu {
      width: 220px;
    }
    .menu button,
    .note {
      min-height: 48px;
    }
    .content {
      margin: 0;
      padding: 2px max(14px, env(safe-area-inset-right, 0px)) calc(var(--tabbar-h) + env(safe-area-inset-bottom, 0px) + 18px)
        max(14px, env(safe-area-inset-left, 0px));
      overscroll-behavior-y: contain;
    }

    .tabbar {
      position: fixed;
      z-index: 35;
      left: 0;
      right: 0;
      bottom: 0;
      display: grid;
      grid-template-columns: repeat(5, minmax(0, 1fr));
      gap: 2px;
      min-height: 0;
      overflow: visible;
      padding: 6px max(6px, env(safe-area-inset-right, 0px)) calc(6px + env(safe-area-inset-bottom, 0px))
        max(6px, env(safe-area-inset-left, 0px));
      border-top: 1px solid var(--border);
      background: color-mix(in srgb, var(--surface) 90%, transparent);
      backdrop-filter: blur(18px) saturate(1.2);
      box-shadow: 0 -10px 28px -20px rgb(0 0 0 / 0.35);
    }
    .tab {
      display: grid;
      justify-items: center;
      align-content: center;
      gap: 3px;
      min-width: 0;
      min-height: 56px;
      padding: 0;
      border: 0;
      background: transparent;
      color: var(--muted);
      font-size: 11.5px;
      font-weight: 600;
      cursor: pointer;
      -webkit-tap-highlight-color: transparent;
    }
    .pip {
      display: grid;
      place-items: center;
      width: 56px;
      height: 30px;
      border-radius: var(--radius-pill);
      transition: background var(--speed) var(--ease);
    }
    .tab-label {
      max-width: 100%;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .tab.active {
      color: var(--text);
    }
    .tab.active .pip {
      background: var(--accent-soft);
      color: var(--accent);
    }
    .tab:active .pip {
      background: var(--surface-hover);
    }
  }
</style>
