<script lang="ts">
  import { theme, type Mode } from "$lib/theme.svelte";
  import Icon from "./Icon.svelte";
  import { platform } from "$lib/platform.svelte";

  const MODES: { value: Mode; label: string }[] = [
    { value: "light", label: "Light" },
    { value: "dark", label: "Dark" },
    { value: "system", label: "System" },
  ];
</script>

<div class="theme-picker">
  <div class="modes" role="group" aria-label="Appearance">
    {#each MODES as m (m.value)}
      <button
        type="button"
        class="mode"
        class:on={theme.mode === m.value}
        aria-pressed={theme.mode === m.value}
        onclick={() => theme.setMode(m.value)}
      >
        {m.label}
      </button>
    {/each}
  </div>

  <p class="lead">
    {theme.mode === "system" ? `Following ${platform.mobile ? "your phone" : "Windows"} — currently` : "Showing"}
    {theme.resolved} colours.
  </p>

  <div class="swatches" role="group" aria-label="{theme.resolved === 'dark' ? 'Dark' : 'Light'} colour preset">
    {#each theme.presets as p (p.id)}
      {@const active = theme.preset.id === p.id}
      <button
        type="button"
        class="swatch"
        class:on={active}
        aria-pressed={active}
        title={p.name}
        onclick={() => theme.setPreset(p.id)}
      >
        <span class="chips" aria-hidden="true">
          <span style:background={p.swatch[1]}></span>
          <span style:background={p.swatch[2]}></span>
          <span class="dot" style:background={p.swatch[0]}></span>
        </span>
        <span class="name">{p.name}</span>
        {#if active}<span class="tick"><Icon name="check" size={12} /></span>{/if}
      </button>
    {/each}
  </div>
</div>

<style>
  .theme-picker {
    display: grid;
    gap: 10px;
  }

  /* Segmented control */
  .modes {
    display: inline-flex;
    gap: 2px;
    padding: 3px;
    border-radius: var(--radius-pill);
    background: var(--surface-2);
    border: 1px solid var(--border);
    justify-self: start;
  }
  .mode {
    height: 28px;
    padding: 0 15px;
    border: 0;
    border-radius: var(--radius-pill);
    background: transparent;
    color: var(--text-2);
    font-size: 13px;
    font-weight: 550;
    cursor: pointer;
    transition:
      background var(--speed) var(--ease),
      color var(--speed) var(--ease);
  }
  .mode:hover:not(.on) {
    background: var(--surface-hover);
    color: var(--text);
  }
  .mode.on {
    background: var(--surface);
    color: var(--text);
    box-shadow: var(--shadow-sm);
  }

  .lead {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }

  /* Preset grid */
  .swatches {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(104px, 1fr));
    gap: 8px;
  }
  .swatch {
    position: relative;
    display: grid;
    gap: 7px;
    padding: 8px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface);
    box-shadow: var(--shadow-sm);
    text-align: left;
    cursor: pointer;
    transition:
      border-color var(--speed) var(--ease),
      box-shadow var(--speed) var(--ease),
      transform var(--speed) var(--ease);
  }
  .swatch:hover {
    border-color: var(--border-strong);
    transform: translateY(-1px);
  }
  .swatch:active {
    transform: none;
  }
  .swatch.on {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--ring);
  }

  .chips {
    position: relative;
    display: flex;
    height: 34px;
    border-radius: 8px;
    overflow: hidden;
    border: 1px solid var(--border);
  }
  .chips > span {
    flex: 1;
  }
  .chips .dot {
    position: absolute;
    right: 6px;
    bottom: 6px;
    flex: none;
    width: 14px;
    height: 14px;
    border-radius: var(--radius-pill);
    box-shadow: 0 0 0 2px var(--surface);
  }

  .name {
    color: var(--text-2);
    font-size: 12.5px;
    font-weight: 550;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .swatch.on .name {
    color: var(--text);
    font-weight: 650;
  }

  .tick {
    position: absolute;
    top: 14px;
    left: 14px;
    display: grid;
    place-items: center;
    width: 18px;
    height: 18px;
    border-radius: var(--radius-pill);
    background: var(--accent);
    color: var(--accent-text);
  }

  @media (max-width: 719.98px) {
    .modes {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      justify-self: stretch;
    }
    .mode {
      height: 40px;
    }
    .swatches {
      grid-template-columns: repeat(auto-fill, minmax(96px, 1fr));
    }
  }
</style>
