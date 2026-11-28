<script module lang="ts">
  // Open modals, innermost last, so Escape only closes the top one.
  const stack: symbol[] = [];

  /** True while any modal is open, so other Escape handlers can stand aside. */
  export const anyModalOpen = () => stack.length > 0;
</script>

<script lang="ts">
  import { onMount, type Snippet } from "svelte";
  import Icon from "./Icon.svelte";

  let {
    title,
    onClose,
    width = 480,
    children,
    footer,
  }: {
    title: string;
    onClose: () => void;
    width?: number;
    children: Snippet;
    footer?: Snippet;
  } = $props();

  const self = Symbol();
  onMount(() => {
    stack.push(self);
    return () => stack.splice(stack.indexOf(self), 1);
  });

  /** Move the modal to <body>: a blurred card (backdrop-filter) would
   *  otherwise trap position: fixed and clip the modal to the card. */
  function portal(node: HTMLElement) {
    document.body.appendChild(node);
    return { destroy: () => node.remove() };
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === "Escape" && stack.at(-1) === self) {
      e.stopPropagation();
      onClose();
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

<!-- svelte-ignore a11y_click_events_have_key_events, a11y_no_static_element_interactions -->
<div class="backdrop" use:portal onmousedown={(e) => e.target === e.currentTarget && onClose()}>
  <div class="modal" role="dialog" aria-modal="true" aria-label={title} style:width="{width}px">
    <header>
      <h2>{title}</h2>
      <button class="icon-btn" onclick={onClose} aria-label="Close"><Icon name="x" /></button>
    </header>
    <div class="body">{@render children()}</div>
    {#if footer}
      <footer>{@render footer()}</footer>
    {/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    z-index: 50;
    display: grid;
    place-items: center;
    padding: 24px;
    background: rgb(8 10 14 / 0.45);
    backdrop-filter: blur(2px);
    animation: fade 0.12s ease-out;
  }
  .modal {
    max-width: 100%;
    max-height: calc(100vh - 48px);
    display: flex;
    flex-direction: column;
    background: var(--surface);
    border: 1px solid var(--glass-edge);
    border-radius: var(--radius-xl);
    box-shadow: var(--shadow);
    animation: rise 0.16s ease-out;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 18px 18px 4px 24px;
  }
  h2 {
    margin: 0;
    font-size: 16px;
    font-weight: 650;
  }
  .body {
    padding: 12px 24px 22px;
    overflow: auto;
  }
  footer {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 14px 24px 18px;
    border-top: 1px solid var(--border);
  }
  @keyframes fade {
    from {
      opacity: 0;
    }
  }
  @keyframes rise {
    from {
      opacity: 0;
      transform: translateY(6px) scale(0.99);
    }
  }

  /* Phones: a bottom sheet, full width, scrolling inside. */
  @media (max-width: 719.98px) {
    .backdrop {
      place-items: end stretch;
      padding: calc(env(safe-area-inset-top, 0px) + 28px) 0 0;
    }
    .modal {
      position: relative;
      width: 100% !important;
      max-height: calc(100vh - 28px);
      max-height: calc(100dvh - env(safe-area-inset-top, 0px) - 28px);
      border-bottom: 0;
      border-radius: 26px 26px 0 0;
      animation: sheet 0.26s var(--ease);
    }
    /* The grabber, as on native sheets. */
    .modal::before {
      content: "";
      position: absolute;
      top: 8px;
      left: 50%;
      width: 38px;
      height: 4px;
      border-radius: var(--radius-pill);
      background: var(--border-strong);
      transform: translateX(-50%);
    }
    header {
      padding: 20px 10px 2px 20px;
    }
    h2 {
      font-size: 17px;
    }
    .body {
      padding: 12px 20px calc(22px + env(safe-area-inset-bottom, 0px));
      overscroll-behavior: contain;
    }
    .body:not(:last-child) {
      padding-bottom: 18px;
    }
    footer {
      gap: 10px;
      padding: 12px 16px calc(12px + env(safe-area-inset-bottom, 0px));
    }
    footer > :global(.btn) {
      flex: 1;
      height: 48px;
    }
  }
  @keyframes sheet {
    from {
      transform: translateY(40%);
      opacity: 0;
    }
  }
</style>
