<script lang="ts">
  import {
    expiryStatus,
    inSentence,
    KINDS,
    kindInfo,
    primaryCopy,
    relativeTime,
    type EntrySummary,
    type Kind,
  } from "$lib/api";
  import Icon from "./Icon.svelte";

  let {
    entries,
    title,
    hint,
    kind = $bindable("all"),
    tag = $bindable(""),
    limit = null,
    selectedId,
    loaded,
    emptyVault,
    query,
    onOpen,
    onCopy,
    onEdit,
    onFavorite,
    onDelete,
    onNew,
    onViewAll,
  }: {
    /** Already narrowed by the sidebar scope and the search box, not by tab or tag. */
    entries: EntrySummary[];
    title: string;
    hint: string;
    kind?: Kind | "all";
    tag?: string;
    /** Show at most this many rows, with a "View all" footer. */
    limit?: number | null;
    selectedId: string | null;
    loaded: boolean;
    emptyVault: boolean;
    query: string;
    onOpen: (id: string) => void;
    onCopy: (e: EntrySummary) => void;
    onEdit: (id: string) => void;
    onFavorite: (id: string) => void;
    onDelete: (id: string) => void;
    onNew: (kind: Kind) => void;
    onViewAll?: () => void;
  } = $props();

  let menuFor = $state<string | null>(null);
  let menuUp = $state(false);

  const tags = $derived([...new Set(entries.flatMap((e) => e.tags))].sort((a, b) => a.localeCompare(b)));
  const tagged = $derived(tag ? entries.filter((e) => e.tags.includes(tag)) : entries);
  const counts = $derived(
    Object.fromEntries(KINDS.map((k) => [k.kind, tagged.filter((e) => e.kind === k.kind).length])) as Record<
      Kind,
      number
    >,
  );
  const rows = $derived(kind === "all" ? tagged : tagged.filter((e) => e.kind === kind));
  const shown = $derived(limit ? rows.slice(0, limit) : rows);

  // Logins can be listed flat or grouped by website; remembered per device.
  const GROUP_KEY = "hideos.logins.bySite";
  let bySite = $state(readGroup());
  function readGroup() {
    try {
      return localStorage.getItem(GROUP_KEY) === "1";
    } catch {
      return false;
    }
  }
  function setBySite(on: boolean) {
    bySite = on;
    try {
      localStorage.setItem(GROUP_KEY, on ? "1" : "0");
    } catch {
      /* not remembered, still works */
    }
  }
  const grouped = $derived(kind === "password" && bySite);
  const NO_SITE = "No website";
  const groups = $derived.by(() => {
    const map = new Map<string, EntrySummary[]>();
    for (const e of shown) {
      const key = e.site ?? NO_SITE;
      map.set(key, [...(map.get(key) ?? []), e]);
    }
    return [...map.entries()]
      .map(([site, items]) => ({ site, items }))
      .sort((a, b) =>
        a.site === NO_SITE ? 1 : b.site === NO_SITE ? -1 : a.site.localeCompare(b.site, undefined, { sensitivity: "base" }),
      );
  });

  // A tag that vanished (last entry with it deleted) shouldn't leave the table empty.
  $effect(() => {
    if (tag && !tags.includes(tag)) tag = "";
  });

  function openMenu(e: MouseEvent, id: string) {
    e.stopPropagation();
    if (menuFor === id) {
      menuFor = null;
      return;
    }
    const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
    menuUp = rect.bottom + 190 > window.innerHeight;
    menuFor = id;
  }

  function act(e: MouseEvent, fn: () => void) {
    e.stopPropagation();
    menuFor = null;
    fn();
  }

  function onRowKey(e: KeyboardEvent, id: string) {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      onOpen(id);
    }
  }
</script>

<svelte:window onclick={() => (menuFor = null)} onkeydown={(e) => e.key === "Escape" && (menuFor = null)} />

{#snippet row(e: EntrySummary)}
      {@const st = expiryStatus(e.expiresAt)}
      {@const info = kindInfo(e.kind)}
      {@const main = primaryCopy(e.kind)}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div
        class="tr"
        class:selected={e.id === selectedId}
        data-id={e.id}
        role="row"
        tabindex="0"
        aria-selected={e.id === selectedId}
        onclick={() => onOpen(e.id)}
        onkeydown={(ev) => onRowKey(ev, e.id)}
      >
        <span class="item" role="cell">
          <span class="tile raised thumb" style:--c="var(--kind-{e.kind})"><Icon name={info.icon} size={18} /></span>
          <span class="text">
            <span class="title">
              {e.title}
              {#if e.favorite}<span class="fav" title="Favorite"><Icon name="star" size={11} /></span>{/if}
              {#if e.hasTotp && e.kind !== "totp"}<span class="mini" title="Has 2FA">2FA</span>{/if}
              {#if e.attachmentCount}
                <span class="clip" title="{e.attachmentCount} attachment{e.attachmentCount === 1 ? '' : 's'}"><Icon name="paperclip" size={11} /></span>
              {/if}
            </span>
            <span class="sub">{e.subtitle || info.label}</span>
          </span>
        </span>
        <span class="type c-type" role="cell">{info.label}</span>
        <span class="c-tags" role="cell">
          {#each e.tags.slice(0, 2) as t (t)}<span class="tag">#{t}</span>{/each}
          {#if e.tags.length > 2}<span class="tag more">+{e.tags.length - 2}</span>{/if}
          {#if !e.tags.length}<span class="none">—</span>{/if}
        </span>
        <span class="c-upd muted" role="cell">{relativeTime(e.updated)}</span>
        <span class="c-status" class:ok={st.tone === "ok"} role="cell"><span class="chip status {st.tone}">{st.label}</span></span>
        <!-- Phones: copying is one tap, without opening the menu. -->
        <span class="c-copy" role="cell">
          {#if main}
            <button
              class="round-btn sm"
              onclick={(ev) => {
                ev.stopPropagation();
                menuFor = null;
                onCopy(e);
              }}
              aria-label="Copy {inSentence(main.label)} for {e.title}"
            >
              <Icon name="copy" size={17} />
            </button>
          {/if}
        </span>
        <span class="c-act" role="cell">
          <button
            class="round-btn sm"
            onclick={(ev) => openMenu(ev, e.id)}
            aria-label="Actions for {e.title}"
            aria-haspopup="menu"
            aria-expanded={menuFor === e.id}
          >
            <Icon name="more" size={15} />
          </button>
          {#if menuFor === e.id}
            <div class="menu" class:up={menuUp} role="menu">
              {#if main}
                <button role="menuitem" onclick={(ev) => act(ev, () => onCopy(e))}>
                  <Icon name="copy" size={14} /> Copy {inSentence(main.label)}
                </button>
              {/if}
              <button role="menuitem" onclick={(ev) => act(ev, () => onEdit(e.id))}>
                <Icon name="pencil" size={14} /> Edit
              </button>
              <button role="menuitem" onclick={(ev) => act(ev, () => onFavorite(e.id))}>
                <Icon name="star" size={14} />
                {e.favorite ? "Remove from favorites" : "Add to favorites"}
              </button>
              <hr />
              <button role="menuitem" class="danger" onclick={(ev) => act(ev, () => onDelete(e.id))}>
                <Icon name="trash" size={14} /> Delete
              </button>
            </div>
          {/if}
        </span>
      </div>
{/snippet}

<section class="glass table-card">
  <header>
    <div>
      <h2 class="card-title">{title}</h2>
      <p class="card-hint">{hint}</p>
    </div>
    <div class="tools">
    {#if kind === "password"}
      <div class="seg" role="group" aria-label="Show logins">
        <button class:on={!bySite} aria-pressed={!bySite} onclick={() => setBySite(false)}>
          <Icon name="layers" size={13} /> List
        </button>
        <button class:on={bySite} aria-pressed={bySite} onclick={() => setBySite(true)}>
          <Icon name="globe" size={13} /> By website
        </button>
      </div>
    {/if}
    {#if tags.length}
      <label class="tag-select">
        <Icon name="tag" size={13} />
        <select bind:value={tag} aria-label="Filter by tag">
          <option value="">All tags</option>
          {#each tags as t (t)}<option value={t}>#{t}</option>{/each}
        </select>
        <Icon name="chevron-down" size={13} />
      </label>
    {/if}
    </div>
  </header>

  <div class="pill-tabs" role="tablist" aria-label="Type">
    <button class="pill-tab" class:active={kind === "all"} role="tab" aria-selected={kind === "all"} onclick={() => (kind = "all")}>
      All <span class="n">({tagged.length})</span>
    </button>
    {#each KINDS as k (k.kind)}
      {#if counts[k.kind] || kind === k.kind}
        <button
          class="pill-tab"
          class:active={kind === k.kind}
          role="tab"
          aria-selected={kind === k.kind}
          onclick={() => (kind = k.kind)}
        >
          {k.plural} <span class="n">({counts[k.kind]})</span>
        </button>
      {/if}
    {/each}
  </div>

  <div class="table" role="table" aria-label={title}>
    <div class="tr head" role="row">
      <span role="columnheader">Item</span>
      <span class="c-type" role="columnheader">Type</span>
      <span class="c-tags" role="columnheader">Tags</span>
      <span class="c-upd" role="columnheader">Modified</span>
      <span role="columnheader">Status</span>
      <span class="c-act" role="columnheader">Actions</span>
    </div>

    {#if !shown.length}
      {#if loaded && emptyVault}
        <div class="empty">
          <span class="tile raised round xl"><Icon name="shield" size={20} /></span>
          <p class="empty-title">Your vault is empty</p>
          <p>Add the first thing you want to keep safe.</p>
          <div class="starters">
            {#each KINDS.slice(0, 3) as k (k.kind)}
              <button class="btn small pill" onclick={() => onNew(k.kind)}>
                <Icon name={k.icon} size={14} /> {k.label}
              </button>
            {/each}
          </div>
        </div>
      {:else if loaded}
        <div class="empty"><p>Nothing here{query ? ` matches “${query}”` : ""}.</p></div>
      {/if}
    {:else if grouped}
      {#each groups as g (g.site)}
        <div class="group-head" role="row">
          <span class="site-badge" aria-hidden="true">{g.site === NO_SITE ? "?" : g.site[0].toUpperCase()}</span>
          <span class="site-name" role="cell">{g.site}</span>
          <span class="site-count">{g.items.length} login{g.items.length === 1 ? "" : "s"}</span>
        </div>
        {#each g.items as e (e.id)}
          {@render row(e)}
        {/each}
      {/each}
    {:else}
      {#each shown as e (e.id)}
        {@render row(e)}
      {/each}
    {/if}
  </div>

  {#if limit && onViewAll && rows.length > limit}
    <footer>
      <span class="muted">Showing {limit} of {rows.length}</span>
      <button class="link" onclick={onViewAll}>View all <Icon name="arrow-right" size={13} /></button>
    </footer>
  {/if}
</section>

<style>
  .table-card {
    container: table / inline-size;
    display: grid;
    gap: 16px;
    padding: 20px 20px 12px;
  }
  header {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .tools {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .seg {
    display: inline-flex;
    padding: 3px;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    background: var(--surface-2);
  }
  .seg button {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 26px;
    padding: 0 11px;
    border: 0;
    border-radius: var(--radius-pill);
    background: transparent;
    color: var(--text-2);
    font-size: 12.5px;
    font-weight: 550;
    cursor: pointer;
  }
  .seg button.on {
    background: var(--surface);
    color: var(--accent);
    box-shadow: var(--shadow-sm);
  }
  .group-head {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 14px 10px 6px;
    border-top: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
  }
  .site-badge {
    display: grid;
    place-items: center;
    width: 22px;
    height: 22px;
    border-radius: 50%;
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 11px;
    font-weight: 750;
  }
  .site-name {
    font-weight: 650;
    font-size: 13px;
  }
  .site-count {
    color: var(--muted);
    font-size: 12px;
  }
  .group-head + .tr {
    border-top-color: transparent;
  }
  .tag-select {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 34px;
    padding: 0 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius-pill);
    background: var(--surface);
    color: var(--muted);
    font-size: 13px;
  }
  .tag-select select {
    appearance: none;
    border: 0;
    outline: 0;
    background: transparent;
    color: var(--text-2);
    font-weight: 550;
    padding-right: 2px;
    cursor: pointer;
  }
  .tag-select:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--ring);
  }

  /* Rows */
  .table {
    display: grid;
  }
  .tr {
    position: relative;
    display: grid;
    grid-template-columns: minmax(0, 2.2fr) minmax(0, 0.8fr) minmax(0, 0.9fr) minmax(0, 0.9fr) 100px 44px;
    align-items: center;
    gap: 12px;
    min-height: 62px;
    padding: 8px 10px;
    border-top: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
    border-radius: var(--radius);
    cursor: pointer;
    transition: background var(--speed) var(--ease);
  }
  .tr.head {
    min-height: 0;
    padding-block: 0 10px;
    border-top: 0;
    color: var(--muted);
    font-size: 12px;
    font-weight: 600;
    cursor: default;
  }
  .tr:not(.head):hover {
    background: var(--surface-2);
  }
  .tr:not(.head):hover + .tr,
  .tr.selected + .tr {
    border-top-color: transparent;
  }
  .tr.selected {
    background: var(--accent-soft);
    border-top-color: transparent;
  }
  .tr:focus-visible {
    outline-offset: -2px;
  }
  .item {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .thumb {
    width: 42px;
    height: 42px;
  }
  .text {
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
    gap: 6px;
    font-weight: 600;
    font-size: 13.5px;
  }
  .sub {
    color: var(--muted);
    font-size: 12px;
  }
  .fav {
    display: inline-flex;
    color: var(--warn);
  }
  .fav :global(svg) {
    fill: currentColor;
  }
  .clip {
    display: inline-flex;
    color: var(--muted);
  }
  .mini {
    padding: 0 5px;
    border-radius: 5px;
    background: var(--surface-hover);
    color: var(--text-2);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.03em;
  }
  .type {
    color: var(--text-2);
    font-size: 13px;
  }
  .c-tags {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    min-width: 0;
  }
  .tag {
    padding: 1px 8px;
    border-radius: var(--radius-pill);
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--text-2);
    font-size: 11.5px;
    font-weight: 550;
  }
  .tag.more {
    color: var(--muted);
  }
  .none,
  .muted {
    color: var(--muted);
    font-size: 12.5px;
  }
  .c-act {
    position: relative;
    display: flex;
    justify-content: flex-end;
  }

  /* Row menu */
  .menu {
    position: absolute;
    right: 0;
    top: 36px;
    z-index: 30;
    width: 210px;
    padding: 6px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    cursor: default;
  }
  .menu.up {
    top: auto;
    bottom: 36px;
  }
  .menu button {
    display: flex;
    align-items: center;
    gap: 10px;
    width: 100%;
    padding: 8px 10px;
    border: 0;
    border-radius: var(--radius-sm);
    background: transparent;
    color: var(--text);
    font-size: 13px;
    text-align: left;
    cursor: pointer;
  }
  .menu button:hover {
    background: var(--surface-hover);
  }
  .menu button.danger {
    color: var(--danger);
  }
  .menu hr {
    margin: 4px 6px;
    border: 0;
    border-top: 1px solid var(--border);
  }

  footer {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 6px 10px 4px;
  }

  .empty {
    display: grid;
    justify-items: center;
    gap: 2px;
    padding: 40px 16px;
    text-align: center;
    color: var(--muted);
  }
  .empty p {
    margin: 2px 0;
  }
  .empty-title {
    margin-top: 10px !important;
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

  @container table (max-width: 640px) {
    .tr {
      grid-template-columns: minmax(0, 2.2fr) minmax(0, 0.8fr) minmax(0, 0.9fr) 100px 44px;
    }
    .c-tags {
      display: none;
    }
  }
  @container table (max-width: 540px) {
    .tr {
      grid-template-columns: minmax(0, 2fr) minmax(0, 0.9fr) 100px 44px;
    }
    .c-upd {
      display: none;
    }
  }
  @container table (max-width: 430px) {
    .tr {
      grid-template-columns: minmax(0, 1fr) 100px 44px;
    }
    .c-type {
      display: none;
    }
  }

  .c-copy {
    display: none;
  }

  /* Phones: a list of cards. Tap one for details; copy and the menu sit on the right. */
  @media (max-width: 719.98px) {
    .table-card {
      gap: 12px;
      padding: 16px 12px 10px;
    }
    header {
      padding: 0 4px;
    }
    .pill-tabs {
      flex-wrap: nowrap;
      overflow-x: auto;
      margin: 0 -12px;
      padding: 0 12px 2px;
      scrollbar-width: none;
    }
    .pill-tabs::-webkit-scrollbar {
      display: none;
    }
    .pill-tab {
      flex: none;
      height: 38px;
    }
    .table {
      gap: 8px;
    }
    .tr.head,
    .c-type,
    .c-tags,
    .c-upd,
    .c-status.ok {
      display: none;
    }
    .table .tr:not(.head) {
      grid-template-columns: minmax(0, 1fr) auto auto auto;
      gap: 2px;
      min-height: 68px;
      padding: 8px 2px 8px 10px;
      border: 1px solid var(--border);
      border-radius: var(--radius-lg);
      background: var(--surface);
    }
    .table .tr.selected {
      border-color: color-mix(in srgb, var(--accent) 35%, var(--border));
      background: var(--accent-soft);
    }
    .c-status {
      margin-right: 4px;
    }
    .c-copy {
      display: flex;
    }
    .c-copy .round-btn,
    .c-act .round-btn {
      width: 44px;
      height: 44px;
      border-color: transparent;
      background: transparent;
      color: var(--text-2);
    }
    .c-copy .round-btn:active,
    .c-act .round-btn:active {
      background: var(--surface-hover);
    }
    .menu {
      top: 48px;
      width: 230px;
    }
    .menu.up {
      bottom: 48px;
    }
    .menu button {
      min-height: 46px;
      font-size: 14px;
    }
    .group-head {
      padding: 12px 6px 2px;
      border-top: 0;
    }
    .seg button {
      height: 34px;
    }
    .tag-select {
      height: 40px;
    }
    footer {
      padding: 8px 6px 6px;
    }
  }
</style>
