<script lang="ts">
  import type { FillDecision, FillRequest } from "$lib/api";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  /** A paired browser's first fill on a site: Deny, Fill once, or Always allow. */
  let {
    request,
    queued,
    onDecide,
  }: { request: FillRequest; queued: number; onDecide: (decision: FillDecision) => void } = $props();

  let denyButton = $state<HTMLButtonElement>();

  /** "login", "2FA code" or "card": what the browser asks to fill. */
  const what = $derived(request.kind === "card" ? "card" : request.kind === "code" ? "2FA code" : "login");
  const plural = $derived(request.kind === "card" ? "cards" : "logins");

  // Deny is the default: focusing it means Enter can't fill by accident.
  $effect(() => {
    void request.requestId;
    denyButton?.focus();
  });
</script>

<Modal title="Fill this {what} in {request.browser}?" onClose={() => onDecide("deny")} width={480}>
  <div class="fill">
    <div class="who">
      <span class="avatar">{(request.title || request.site).trim().charAt(0).toUpperCase()}</span>
      <div class="who-text">
        <strong>{request.title || request.site}</strong>
        <span>{request.username || (request.kind === "card" ? "Card" : "No username")}</span>
      </div>
    </div>

    <dl>
      <dt>Browser</dt>
      <dd>{request.browser}</dd>
      <dt>{request.kind === "card" ? "Site" : "Login for"}</dt>
      <dd class="mono">{request.site}</dd>
      {#if request.page !== request.site}
        <dt>Page</dt>
        <dd class="mono">{request.page}</dd>
      {/if}
    </dl>

    <p class="explain">
      {#if request.kind === "card"}
        This is the first time {request.browser} asks to fill a card on {request.site}. Allow it only if you just picked
        this card in the browser. The card's PIN is never filled.
      {:else}
        This is the first time {request.browser} asks to fill a login on {request.site}. Allow it only if you just
        picked this {what} in the browser.
      {/if}
    </p>

    <p class="hint">
      {#if queued > 0}{queued} more request{queued === 1 ? "" : "s"} waiting.{" "}{/if}Unanswered requests are denied
      after 2 minutes. Approved sites are listed in Settings → Browser.
    </p>
  </div>

  {#snippet footer()}
    <button class="btn pill" bind:this={denyButton} onclick={() => onDecide("deny")}>Deny</button>
    <span class="spacer"></span>
    <button class="btn pill" onclick={() => onDecide("once")}>Fill once</button>
    <button
      class="btn primary pill"
      onclick={() => onDecide("always")}
      title="{request.browser} fills {plural} on {request.site} without asking from now on"
    >
      <Icon name="check" size={15} /> Always allow
    </button>
  {/snippet}
</Modal>

<style>
  .fill {
    display: grid;
    gap: 14px;
  }
  .who {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .avatar {
    flex: none;
    display: grid;
    place-items: center;
    width: 40px;
    height: 40px;
    border-radius: 11px;
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 17px;
    font-weight: 650;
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
  .who-text span {
    overflow-wrap: anywhere;
  }
  dl {
    display: grid;
    grid-template-columns: 74px 1fr;
    gap: 6px 12px;
    margin: 0;
    padding: 12px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
    font-size: 13px;
  }
  dt {
    color: var(--muted);
    font-weight: 550;
  }
  dd {
    margin: 0;
    min-width: 0;
    overflow-wrap: anywhere;
  }
  dd.mono {
    font-size: 12.5px;
  }
  .explain {
    margin: 0;
    font-size: 13px;
    line-height: 1.5;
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
