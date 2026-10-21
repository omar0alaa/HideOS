<script lang="ts">
  /**
   * Six dot slots and a 3x4 keypad. Typing digits anywhere on the page fills
   * the slots too. Calls `onComplete` as soon as the sixth digit is in.
   */
  let {
    value = $bindable(""),
    disabled = false,
    shake = 0,
    label = "PIN",
    onComplete,
  }: {
    value?: string;
    disabled?: boolean;
    /** Bump to shake the dots, e.g. after a wrong PIN. */
    shake?: number;
    label?: string;
    onComplete: (pin: string) => void;
  } = $props();

  const LEN = 6;
  let shaking = $state(false);

  $effect(() => {
    if (!shake) return;
    shaking = true;
    const t = setTimeout(() => (shaking = false), 420);
    return () => clearTimeout(t);
  });

  function press(digit: string) {
    if (disabled || value.length >= LEN) return;
    value += digit;
    if (value.length === LEN) onComplete(value);
  }

  function back() {
    if (!disabled) value = value.slice(0, -1);
  }

  function onKeydown(e: KeyboardEvent) {
    if (disabled || e.ctrlKey || e.altKey || e.metaKey) return;
    const target = e.target as HTMLElement | null;
    if (target?.closest("input, textarea, select, [contenteditable='true']")) return;
    if (/^[0-9]$/.test(e.key)) {
      e.preventDefault();
      press(e.key);
    } else if (e.key === "Backspace") {
      e.preventDefault();
      back();
    }
  }
</script>

<svelte:window onkeydown={onKeydown} />

<div class="pinpad" class:disabled>
  <div class="dots" class:shaking role="status" aria-label="{label}: {value.length} of {LEN} digits entered">
    {#each { length: LEN } as _, i (i)}
      <span class="dot" class:filled={i < value.length}></span>
    {/each}
  </div>

  <div class="keys">
    {#each ["1", "2", "3", "4", "5", "6", "7", "8", "9"] as d (d)}
      <button type="button" class="key" onclick={() => press(d)} {disabled}>{d}</button>
    {/each}
    <span></span>
    <button type="button" class="key" onclick={() => press("0")} {disabled}>0</button>
    <button type="button" class="key text" onclick={back} disabled={disabled || !value} aria-label="Delete last digit">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <path d="M10 5h10a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H10l-7-7z" />
        <path d="m17.5 9.5-5 5" />
        <path d="m12.5 9.5 5 5" />
      </svg>
    </button>
  </div>
</div>

<style>
  .pinpad {
    display: grid;
    justify-items: center;
    gap: 20px;
  }
  .dots {
    display: flex;
    gap: 14px;
    padding: 6px 0;
  }
  .dot {
    width: 14px;
    height: 14px;
    border-radius: 50%;
    border: 2px solid var(--border-strong);
    background: transparent;
    transition:
      background var(--speed) var(--ease),
      border-color var(--speed) var(--ease),
      transform var(--speed) var(--ease);
  }
  .dot.filled {
    border-color: var(--accent);
    background: var(--accent);
    transform: scale(1.08);
  }
  .shaking {
    animation: shake 0.4s var(--ease);
  }
  .shaking .dot {
    border-color: var(--danger);
  }
  .shaking .dot.filled {
    background: var(--danger);
  }
  @keyframes shake {
    0%,
    100% {
      transform: translateX(0);
    }
    20%,
    60% {
      transform: translateX(-8px);
    }
    40%,
    80% {
      transform: translateX(8px);
    }
  }
  .keys {
    display: grid;
    grid-template-columns: repeat(3, 64px);
    gap: 12px 18px;
  }
  .key {
    width: 64px;
    height: 52px;
    border-radius: var(--radius);
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    font-size: 20px;
    font-weight: 550;
    font-variant-numeric: tabular-nums;
    cursor: pointer;
    box-shadow: var(--shadow-sm);
    transition:
      background var(--speed) var(--ease),
      transform var(--speed) var(--ease);
  }
  .key:hover:not(:disabled) {
    background: var(--surface-hover);
  }
  .key:active:not(:disabled) {
    transform: translateY(1px);
    background: var(--accent-soft);
  }
  .key:disabled {
    opacity: 0.5;
    cursor: default;
  }
  .key.text {
    display: grid;
    place-items: center;
    border-color: transparent;
    background: transparent;
    box-shadow: none;
    color: var(--text-2);
    font-size: 12px;
    font-weight: 600;
    line-height: 1.2;
  }
  .key.text:hover:not(:disabled) {
    background: var(--surface-hover);
    color: var(--text);
  }

  /* Phones: big round keys for thumbs. */
  @media (max-width: 719.98px) {
    .pinpad {
      gap: 30px;
    }
    .dots {
      gap: 16px;
    }
    .dot {
      width: 15px;
      height: 15px;
    }
    .keys {
      grid-template-columns: repeat(3, 72px);
      gap: 16px 28px;
    }
    .key {
      width: 72px;
      height: 72px;
      border-radius: 50%;
      font-size: 26px;
      font-weight: 500;
      -webkit-tap-highlight-color: transparent;
    }
    .key:hover:not(:disabled) {
      background: var(--surface);
    }
    .key:active:not(:disabled) {
      transform: scale(0.94);
      background: var(--accent-soft);
    }
  }
</style>
