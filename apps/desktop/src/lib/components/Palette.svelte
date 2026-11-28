<script lang="ts">
  import { onMount, tick } from "svelte";
  import { api, ApiError, kindInfo, primaryCopy, type EntrySummary, type SecretField } from "$lib/api";
  import Icon from "./Icon.svelte";

  let unlocked = $state<boolean | null>(null);
  let entries = $state<EntrySummary[]>([]);
  let query = $state("");
  let index = $state(0);
  let flash = $state<string | null>(null);
  let error = $state<string | null>(null);
  let input = $state<HTMLInputElement>();

  const MAX = 8;
  const results = $derived.by(() => {
    const q = query.trim().toLowerCase();
    const matches = q
      ? entries.filter((e) =>
          [e.title, e.subtitle, kindInfo(e.kind).label, ...e.tags].some((s) => s.toLowerCase().includes(q)),
        )
      : entries.filter((e) => e.favorite || e.hasTotp);
    // Titles that start with the query first, then favorites, then A–Z.
    return matches
      .sort(
        (a, b) =>
          Number(b.title.toLowerCase().startsWith(q)) - Number(a.title.toLowerCase().startsWith(q)) ||
          Number(b.favorite) - Number(a.favorite) ||
          a.title.localeCompare(b.title, undefined, { sensitivity: "base" }),
      )
      .slice(0, MAX);
  });
  const selected = $derived(results[Math.min(index, results.length - 1)] ?? null);

  /** The selected entry's main secret, or its current code for a 2FA entry. */
  function copyMain() {
    if (!selected) return;
    if (selected.kind === "totp") return copy("code", "2FA code");
    const main = primaryCopy(selected.kind);
    if (main) copy(main.field, main.label);
    else error = "Nothing to copy here. Open it in HideOS to see it.";
  }

  async function reset() {
    query = "";
    index = 0;
    flash = null;
    error = null;
    try {
      const status = await api.status();
      unlocked = status.unlocked;
      entries = unlocked ? await api.listEntries() : [];
    } catch (e) {
      unlocked = !(e instanceof ApiError && e.kind === "locked");
    }
    await tick();
    input?.focus();
  }

  async function copy(field: SecretField, label: string) {
    if (!selected) return;
    try {
      await api.copySecret(selected.id, field);
      flash = `${label} copied`;
      setTimeout(() => api.paletteHide(), 450);
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") unlocked = false;
      else error = (e as Error).message;
    }
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.preventDefault();
      api.paletteHide();
    } else if (!unlocked) {
      if (e.key === "Enter") api.showMain();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      index = Math.min(results.length - 1, index + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      index = Math.max(0, index - 1);
    } else if (e.key === "Enter" && selected) {
      e.preventDefault();
      if (e.shiftKey) {
        if (selected.kind === "password") copy("username", "Username");
      } else if (e.ctrlKey) {
        if (selected.hasTotp) copy("code", "2FA code");
      } else {
        copyMain();
      }
    }
  }

  $effect(() => {
    void query;
    index = 0;
  });

  onMount(() => {
    reset();
    return api.onPaletteShown(reset);
  });
</script>

<!-- Clicking anywhere outside the palette dismisses it. -->
<svelte:window onkeydown={onKey} onblur={() => api.paletteHide()} />

<div class="palette">
  {#if unlocked === false}
    <div class="locked">
      <Icon name="lock" size={28} />
      <p>HideOS is locked</p>
      <button class="btn primary" onclick={() => api.showMain()}>Open HideOS <kbd>Enter</kbd></button>
    </div>
  {:else}
    <div class="search">
      <Icon name="search" size={18} />
      <input bind:this={input} bind:value={query} placeholder="Search your vault…" spellcheck="false" aria-label="Search" />
      {#if flash}<span class="flash"><Icon name="check" size={14} /> {flash}</span>{/if}
    </div>

    <div class="results" role="listbox" aria-label="Results">
      {#each results as e, i (e.id)}
        <button
          class="row"
          class:selected={i === index}
          role="option"
          aria-selected={i === index}
          onmousemove={() => (index = i)}
          onclick={() => {
            index = i;
            copyMain();
          }}
        >
          <span class="avatar" style:--c="var(--kind-{e.kind})"><Icon name={kindInfo(e.kind).icon} size={15} /></span>
          <span class="text">
            <span class="title">{e.title}</span>
            <span class="sub">{e.subtitle || kindInfo(e.kind).label}</span>
          </span>
          {#if e.hasTotp}<span class="tag">2FA</span>{/if}
        </button>
      {:else}
        <p class="empty">
          {#if unlocked === null}
            &nbsp;
          {:else if query}
            No matches for “{query}”.
          {:else}
            Type to search. Favorites and 2FA codes show here.
          {/if}
        </p>
      {/each}
    </div>

    {#if error}<p class="error-text">{error}</p>{/if}

    <footer>
      <span><kbd>↵</kbd> copy</span>
      {#if selected?.kind === "password"}<span><kbd>⇧ ↵</kbd> username</span>{/if}
      {#if selected?.hasTotp && selected.kind !== "totp"}<span><kbd>Ctrl ↵</kbd> 2FA code</span>{/if}
      <span class="spacer"></span>
      <span><kbd>Esc</kbd> close</span>
    </footer>
  {/if}
</div>

<style>
  .palette {
    height: 100vh;
    display: flex;
    flex-direction: column;
    background: var(--surface);
    border: 1px solid var(--border-strong);
  }
  .search {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 16px 18px;
    border-bottom: 1px solid var(--border);
    color: var(--muted);
  }
  .search input {
    flex: 1;
    min-width: 0;
    border: 0;
    outline: 0;
    background: transparent;
    color: var(--text);
    font-size: 17px;
  }
  .flash {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    color: var(--ok);
    font-size: 13px;
    font-weight: 600;
  }
  .results {
    flex: 1;
    overflow: auto;
    padding: 6px;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    width: 100%;
    padding: 8px 10px;
    border: 0;
    border-radius: var(--radius);
    background: transparent;
    text-align: left;
    cursor: pointer;
  }
  .row.selected {
    background: var(--accent-soft);
  }
  .avatar {
    flex: none;
    display: grid;
    place-items: center;
    width: 32px;
    height: 32px;
    border-radius: 9px;
    color: var(--c);
    background: color-mix(in srgb, var(--c) 14%, transparent);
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
    font-size: 12.5px;
  }
  .tag {
    padding: 1px 6px;
    border-radius: 5px;
    background: var(--surface-hover);
    color: var(--text-2);
    font-size: 10.5px;
    font-weight: 700;
  }
  .empty {
    margin: 0;
    padding: 28px;
    text-align: center;
    color: var(--muted);
  }
  .error-text {
    margin: 0;
    padding: 0 18px 8px;
  }
  footer {
    display: flex;
    gap: 16px;
    padding: 9px 16px;
    border-top: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--muted);
    font-size: 12px;
  }
  .spacer {
    flex: 1;
  }
  kbd {
    padding: 0 5px;
    border: 1px solid var(--border-strong);
    border-bottom-width: 2px;
    border-radius: 4px;
    font: 11px var(--font);
  }
  .locked {
    flex: 1;
    display: grid;
    place-content: center;
    justify-items: center;
    gap: 10px;
    color: var(--muted);
  }
  .locked p {
    margin: 0 0 6px;
    color: var(--text);
    font-weight: 600;
  }
  .locked kbd {
    border-color: color-mix(in srgb, var(--accent-text) 35%, transparent);
  }
</style>
