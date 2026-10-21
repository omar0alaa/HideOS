<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import Icon from "./Icon.svelte";
  import { anyModalOpen } from "./Modal.svelte";

  let { label, onClose, children }: { label: string; onClose: () => void; children: Snippet } = $props();

  let panel = $state<HTMLElement>();

  function onKeydown(e: KeyboardEvent) {
    // A form or confirm dialog opened from the drawer gets Escape first.
    if (e.key === "Escape" && !anyModalOpen()) {
      e.stopPropagation();
      onClose();
    }
  }

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    panel?.focus({ preventScroll: true });
    return () => before?.focus?.({ preventScroll: true });
  });
</script>

<svelte:window onkeydown={onKeydown} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="scrim" onmousedown={(e) => e.target === e.currentTarget && onClose()}>
  <div class="drawer glass" bind:this={panel} tabindex="-1" role="dialog" aria-modal="true" aria-label={label}>
    <div class="bar">
      <span>Item details</span>
      <button class="round-btn sm" onclick={onClose} aria-label="Close details"><Icon name="x" size={15} /></button>
    </div>
    <div class="body">{@render children()}</div>
  </div>
</div>

<style>
  .scrim {
    position: fixed;
    inset: 0;
    z-index: 40;
    display: flex;
    justify-content: flex-end;
    padding: 14px;
    background: color-mix(in srgb, var(--bg) 35%, rgb(8 10 20 / 0.25));
    animation: fade 0.16s ease-out;
  }
  .drawer {
    display: flex;
    flex-direction: column;
    width: min(600px, 100%);
    height: 100%;
    background: var(--surface-2);
    box-shadow: var(--shadow);
    outline: none;
    animation: slide 0.22s var(--ease);
  }
  .bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px 0 26px;
    color: var(--muted);
    font-size: 12px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.06em;
  }
  .body {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }
  @keyframes fade {
    from {
      opacity: 0;
    }
  }
  @keyframes slide {
    from {
      opacity: 0;
      transform: translateX(28px);
    }
  }

  /* Phones: a full-screen sheet that slides up. */
  @media (max-width: 719.98px) {
    .scrim {
      padding: 0;
    }
    .drawer {
      width: 100%;
      padding-top: env(safe-area-inset-top, 0px);
      border: 0;
      border-radius: 0;
      backdrop-filter: none;
      animation: up 0.26s var(--ease);
    }
    .bar {
      min-height: 56px;
      padding: 6px 8px 0 20px;
    }
    .bar .round-btn {
      width: 44px;
      height: 44px;
    }
    .body {
      padding-bottom: env(safe-area-inset-bottom, 0px);
      overscroll-behavior: contain;
    }
  }
  @keyframes up {
    from {
      opacity: 0;
      transform: translateY(48px);
    }
  }
</style>
