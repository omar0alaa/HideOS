<script lang="ts">
  import { platform } from "$lib/platform.svelte";
  import Icon from "./Icon.svelte";

  /**
   * A printable sheet with the recovery code. It's drawn in the app and
   * printed with the system's print dialog; HideOS writes nothing to disk.
   * The master password is never printed: there's a line to write it by hand.
   */
  let { code, path, onClose }: { code: string; path: string; onClose: () => void } = $props();

  const today = new Date().toLocaleDateString(undefined, { dateStyle: "long" });
  const quick = $derived(platform.mobile ? "PIN or fingerprint unlock" : "PIN or Windows Hello");

  function portal(node: HTMLElement) {
    document.body.appendChild(node);
    document.documentElement.classList.add("printing-kit");
    return {
      destroy: () => {
        node.remove();
        document.documentElement.classList.remove("printing-kit");
      },
    };
  }

  function onKeydown(e: KeyboardEvent) {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

<div class="kit-screen" use:portal role="dialog" aria-modal="true" aria-label="Emergency kit">
  <div class="bar">
    <span class="bar-title">Emergency kit</span>
    <span class="bar-hint">Print it, then keep the paper somewhere safe.</span>
    <button class="btn" type="button" onclick={onClose}>Close</button>
    <button class="btn primary" type="button" onclick={() => window.print()}><Icon name="file" size={15} /> Print</button>
  </div>

  <article class="sheet">
    <header>
      <div>
        <p class="brand">HideOS</p>
        <h1>Emergency kit</h1>
      </div>
      <p class="date">{today}</p>
    </header>

    <p class="lead">
      Keep this sheet private and away from your computer. With it and your vault file, anyone can open your vault.
    </p>

    <section>
      <h2>Vault file</h2>
      <p class="path">{path}</p>
      <p class="small">The recovery code also needs the file next to it ending in <b>.recovery</b>. Back up both together.</p>
    </section>

    <section>
      <h2>Master password</h2>
      <div class="write-line" aria-label="Space to write your master password by hand"></div>
      <p class="small">Write it here by hand if you like. HideOS never prints it.</p>
    </section>

    <section>
      <h2>Recovery code</h2>
      <p class="code">{code}</p>
    </section>

    <section>
      <h2>If you forget your master password</h2>
      <ol>
        <li>Open HideOS and choose <b>Forgot your master password?</b> on the unlock screen.</li>
        <li>Type the recovery code above. Capitals, spaces and dashes don't matter.</li>
        <li>Choose a new master password. Everything in your vault stays as it is.</li>
        <li>Set up {quick} again, and a new recovery code if someone may have seen this sheet.</li>
      </ol>
    </section>
  </article>
</div>

<style>
  .kit-screen {
    position: fixed;
    inset: 0;
    z-index: 200;
    overflow: auto;
    padding: 0 24px 40px;
    background: color-mix(in srgb, var(--bg) 70%, #000 30%);
  }
  .bar {
    position: sticky;
    top: 0;
    z-index: 1;
    display: flex;
    align-items: center;
    gap: 10px;
    max-width: 720px;
    margin: 0 auto 20px;
    padding: 14px 16px;
    border-radius: 0 0 var(--radius-lg) var(--radius-lg);
    background: var(--surface);
    box-shadow: var(--shadow-sm);
  }
  .bar-title {
    font-weight: 650;
  }
  .bar-hint {
    flex: 1;
    color: var(--muted);
    font-size: 13px;
  }

  /* The paper: black on white in every theme, as it will print. */
  .sheet {
    max-width: 720px;
    margin: 0 auto;
    padding: 48px 56px;
    border-radius: 6px;
    background: #fff;
    color: #111;
    font-family: var(--font);
    box-shadow: 0 20px 60px -20px rgb(0 0 0 / 0.5);
  }
  header {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: 16px;
    padding-bottom: 16px;
    border-bottom: 2px solid #111;
  }
  .brand {
    margin: 0;
    font-size: 15px;
    font-weight: 700;
  }
  h1 {
    margin: 2px 0 0;
    font-size: 28px;
    font-weight: 700;
  }
  .date {
    margin: 0;
    font-size: 14px;
  }
  .lead {
    margin: 18px 0 6px;
    font-size: 14px;
  }
  section {
    margin-top: 22px;
  }
  h2 {
    margin: 0 0 8px;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }
  .path {
    margin: 0;
    font-family: var(--mono);
    font-size: 13px;
    overflow-wrap: anywhere;
  }
  .small {
    margin: 6px 0 0;
    font-size: 12px;
    color: #444;
  }
  .write-line {
    height: 40px;
    border-bottom: 1px solid #111;
  }
  .code {
    margin: 0;
    padding: 14px 16px;
    border: 2px solid #111;
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 25px;
    font-weight: 600;
    letter-spacing: 0.06em;
    text-align: center;
    overflow-wrap: anywhere;
  }
  ol {
    margin: 0;
    padding-left: 20px;
    font-size: 14px;
    line-height: 1.55;
  }

  @media (max-width: 719.98px) {
    .kit-screen {
      padding: 0 0 24px;
    }
    .bar {
      flex-wrap: wrap;
      border-radius: 0;
      padding-top: calc(env(safe-area-inset-top, 0px) + 12px);
    }
    .bar-hint {
      flex-basis: 100%;
      order: 3;
    }
    .sheet {
      margin: 0 12px;
      padding: 28px 22px;
    }
    .code {
      font-size: 19px;
    }
  }

  /* Only the sheet is printed: no backgrounds, no shadows, no app around it. */
  @media print {
    @page {
      margin: 16mm;
    }
    :global(html.printing-kit body > *:not(.kit-screen)) {
      display: none !important;
    }
    :global(html.printing-kit),
    :global(html.printing-kit body) {
      color-scheme: light !important;
      background: #fff !important;
      height: auto !important;
      overflow: visible !important;
    }
    .kit-screen {
      position: static;
      overflow: visible;
      padding: 0;
      background: none;
    }
    .bar {
      display: none;
    }
    .sheet {
      max-width: none;
      margin: 0;
      padding: 0;
      box-shadow: none;
      border-radius: 0;
    }
  }
</style>
