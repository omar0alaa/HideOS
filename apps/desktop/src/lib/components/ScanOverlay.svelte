<script lang="ts">
  import { cancelScan, scanner } from "$lib/scan.svelte";
  import Icon from "./Icon.svelte";

  /**
   * Drawn over the camera while scanning a QR code. The camera itself is
   * behind the (transparent) webview; `html.scanning` hides the rest of the app.
   */
  const inTauri = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

  function onKeydown(e: KeyboardEvent) {
    if (scanner.active && e.key === "Escape") {
      e.preventDefault();
      cancelScan();
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

{#if scanner.active}
  <div class="scan-overlay" class:mock={!inTauri} role="dialog" aria-modal="true" aria-label="Scan a QR code">
    <p class="hint">
      {#if scanner.purpose === "pair"}
        Point at the QR code on your PC:<br /><strong>Settings › Devices › Pair a phone</strong>
      {:else}
        Point at the 2FA QR code
      {/if}
    </p>
    <div class="frame" aria-hidden="true">
      <span class="c tl"></span><span class="c tr"></span><span class="c bl"></span><span class="c br"></span>
    </div>
    <button class="cancel" type="button" onclick={() => cancelScan()}>
      <Icon name="x" size={18} /> Cancel
    </button>
  </div>
{/if}

<style>
  .scan-overlay {
    position: fixed;
    inset: 0;
    z-index: 1000;
    display: grid;
    grid-template-rows: 1fr auto 1fr;
    justify-items: center;
    padding: calc(env(safe-area-inset-top, 0px) + 24px) 24px calc(env(safe-area-inset-bottom, 0px) + 28px);
    overflow: hidden;
    color: #fff;
    user-select: none;
  }
  /* The dev server has no camera: a dark stand-in, so the overlay can be previewed. */
  .scan-overlay.mock {
    background:
      radial-gradient(60% 40% at 50% 45%, #3a4150, transparent 70%),
      linear-gradient(160deg, #1d222c, #0b0d12);
  }
  .hint {
    align-self: end;
    margin: 0 0 28px;
    max-width: 320px;
    padding: 10px 16px;
    border-radius: 14px;
    background: rgb(0 0 0 / 0.55);
    font-size: 15px;
    line-height: 1.45;
    text-align: center;
  }
  .hint strong {
    font-weight: 650;
  }
  /* The square cut-out: everything around it is dimmed by the shadow. */
  .frame {
    position: relative;
    width: min(70vw, 300px);
    aspect-ratio: 1;
    border-radius: 24px;
    box-shadow: 0 0 0 100vmax rgb(0 0 0 / 0.5);
  }
  .c {
    position: absolute;
    width: 42px;
    height: 42px;
    border: 4px solid #fff;
  }
  .tl {
    top: 0;
    left: 0;
    border-right: 0;
    border-bottom: 0;
    border-top-left-radius: 24px;
  }
  .tr {
    top: 0;
    right: 0;
    border-left: 0;
    border-bottom: 0;
    border-top-right-radius: 24px;
  }
  .bl {
    bottom: 0;
    left: 0;
    border-right: 0;
    border-top: 0;
    border-bottom-left-radius: 24px;
  }
  .br {
    bottom: 0;
    right: 0;
    border-left: 0;
    border-top: 0;
    border-bottom-right-radius: 24px;
  }
  .cancel {
    position: relative;
    align-self: end;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 8px;
    width: min(100%, 320px);
    height: 54px;
    border: 1px solid rgb(255 255 255 / 0.35);
    border-radius: 999px;
    background: rgb(0 0 0 / 0.55);
    color: #fff;
    font-size: 16px;
    font-weight: 600;
    cursor: pointer;
  }
  .cancel:active {
    background: rgb(0 0 0 / 0.75);
  }
</style>
