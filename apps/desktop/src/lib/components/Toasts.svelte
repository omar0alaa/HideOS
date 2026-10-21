<script lang="ts">
  import { toasts } from "$lib/toast.svelte";
</script>

<div class="toasts" aria-live="polite">
  {#each toasts as t (t.id)}
    <div class="toast" class:error={t.tone === "error"}>{t.text}</div>
  {/each}
</div>

<style>
  .toasts {
    position: fixed;
    left: 50%;
    bottom: 20px;
    z-index: 100;
    display: grid;
    gap: 8px;
    justify-items: center;
    transform: translateX(-50%);
    pointer-events: none;
  }
  .toast {
    padding: 9px 16px;
    border-radius: 999px;
    background: var(--text);
    color: var(--bg);
    font-size: 13px;
    font-weight: 500;
    box-shadow: var(--shadow);
    animation: pop 0.16s ease-out;
  }
  .toast.error {
    background: var(--danger);
    color: var(--danger-text);
  }
  /* Phones: above the bottom navigation and the gesture bar. */
  @media (max-width: 719.98px) {
    .toasts {
      bottom: calc(env(safe-area-inset-bottom, 0px) + 20px);
      width: calc(100% - 32px);
    }
    :global(body:has(.tabbar)) .toasts {
      bottom: calc(var(--tabbar-h) + env(safe-area-inset-bottom, 0px) + 12px);
    }
    .toast {
      max-width: 100%;
      padding: 11px 18px;
      font-size: 14px;
      text-align: center;
    }
  }
  @keyframes pop {
    from {
      opacity: 0;
      transform: translateY(6px);
    }
  }
</style>
