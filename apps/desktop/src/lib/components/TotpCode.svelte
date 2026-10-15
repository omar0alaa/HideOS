<script lang="ts">
  import { api, type TotpCode } from "$lib/api";
  import Icon from "./Icon.svelte";

  let { id, onCopy }: { id: string; onCopy: () => void } = $props();

  let current = $state<TotpCode | null>(null);
  let remaining = $state(0);
  let error = $state<string | null>(null);

  async function refresh() {
    try {
      current = await api.totpCode(id);
      remaining = current.remaining;
      error = null;
    } catch (e) {
      current = null;
      error = (e as Error).message;
    }
  }

  // Count down locally; fetch a new code when the period rolls over.
  $effect(() => {
    void id;
    refresh();
    const timer = setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) refresh();
    }, 1000);
    return () => clearInterval(timer);
  });

  const R = 9;
  const C = 2 * Math.PI * R;
  const formatted = $derived(
    current ? current.code.replace(/^(\d{3})(\d{3})$/, "$1 $2").replace(/^(\d{4})(\d{4})$/, "$1 $2") : "",
  );
  const urgent = $derived(remaining <= 5);
</script>

{#if error}
  <span class="error-text">{error}</span>
{:else if current}
  <div class="totp" class:urgent>
    <span class="code mono">{formatted}</span>
    <svg class="ring" viewBox="0 0 24 24" aria-label="{remaining} seconds left">
      <circle cx="12" cy="12" r={R} class="track" />
      <circle
        cx="12"
        cy="12"
        r={R}
        class="bar"
        stroke-dasharray={C}
        stroke-dashoffset={C * (1 - remaining / current.period)}
      />
    </svg>
    <span class="secs">{remaining}s</span>
    <button class="icon-btn" onclick={onCopy} title="Copy code"><Icon name="copy" /></button>
  </div>
{/if}

<style>
  .totp {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .code {
    font-size: 20px;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--text);
  }
  .ring {
    width: 20px;
    height: 20px;
    transform: rotate(-90deg);
  }
  .track {
    fill: none;
    stroke: var(--surface-hover);
    stroke-width: 3;
  }
  .bar {
    fill: none;
    stroke: var(--accent);
    stroke-width: 3;
    stroke-linecap: round;
    transition: stroke-dashoffset 1s linear;
  }
  .secs {
    min-width: 24px;
    color: var(--muted);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }
  .urgent .bar {
    stroke: var(--warn);
  }
  .urgent .code,
  .urgent .secs {
    color: var(--warn);
  }
  .icon-btn {
    margin-left: auto;
  }
</style>
