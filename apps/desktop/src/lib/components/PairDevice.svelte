<script lang="ts">
  import type { DevicePairRequest } from "$lib/api";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  /** A phone that scanned the pairing QR code, waiting for the user's yes or no. */
  let { request, onDecide }: { request: DevicePairRequest; onDecide: (approve: boolean) => void } = $props();

  let denyButton = $state<HTMLButtonElement>();

  // Deny is the default: focusing it means Enter can't pair by accident.
  $effect(() => {
    void request.requestId;
    denyButton?.focus();
  });
</script>

<Modal title="Pair {request.name}?" onClose={() => onDecide(false)} width={470}>
  <div class="pair">
    <div class="who">
      <span class="tile raised round"><Icon name="smartphone" size={18} /></span>
      <div class="who-text">
        <strong>{request.name}</strong>
        <span>wants to sync with your vault · {request.address}</span>
      </div>
    </div>

    <div class="words-box">
      <span class="label">Make sure the phone shows</span>
      <div class="words" aria-label="Phone fingerprint {request.fingerprint.join(' ')}">
        {#each request.fingerprint as word, i (i)}
          <span class="word">{word}</span>
        {/each}
      </div>
      <span class="desktop">
        and this PC as <span class="mono">{request.desktopFingerprint.join(" ")}</span>
      </span>
    </div>

    <p class="explain">
      The phone gets a full copy of your vault and keeps it in sync over Wi-Fi, end-to-end encrypted. You can
      remove it any time in Settings → Devices.
    </p>

    <p class="warning">
      <Icon name="alert" size={14} />
      If the words don't match, or you didn't just scan the code on this PC, choose Deny.
    </p>

    <p class="hint">Unanswered requests are denied after 2 minutes.</p>
  </div>

  {#snippet footer()}
    <button class="btn pill" bind:this={denyButton} onclick={() => onDecide(false)}>Deny</button>
    <span class="spacer"></span>
    <button class="btn primary pill" onclick={() => onDecide(true)}>
      <Icon name="check" size={15} /> Pair
    </button>
  {/snippet}
</Modal>

<style>
  .pair {
    display: grid;
    gap: 14px;
  }
  .who {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .who .tile {
    flex: none;
  }
  .who-text {
    display: grid;
    min-width: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .who-text strong {
    color: var(--text);
    font-size: 15px;
    overflow-wrap: anywhere;
  }
  .words-box {
    display: grid;
    justify-items: center;
    gap: 8px;
    padding: 16px 12px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .label {
    color: var(--muted);
    font-size: 11.5px;
    font-weight: 650;
    text-transform: uppercase;
    letter-spacing: 0.05em;
  }
  .words {
    display: flex;
    flex-wrap: wrap;
    justify-content: center;
    gap: 6px 14px;
    font-size: 24px;
    font-weight: 650;
    line-height: 1.2;
    color: var(--text);
  }
  .desktop {
    color: var(--muted);
    font-size: 12px;
  }
  .explain {
    margin: 0;
    font-size: 13px;
    line-height: 1.5;
  }
  .warning {
    display: flex;
    align-items: center;
    gap: 8px;
    margin: 0;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 12.5px;
  }
  .hint {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .spacer {
    flex: 1;
  }
</style>
