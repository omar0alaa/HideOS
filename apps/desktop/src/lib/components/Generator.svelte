<script lang="ts">
  import { api, type Generated, type PassphraseOptions, type PasswordOptions } from "$lib/api";
  import Icon from "./Icon.svelte";

  let {
    onCopy,
    onUse,
  }: { onCopy?: (value: string) => void; onUse?: (value: string) => void } = $props();

  let mode = $state<"password" | "passphrase">("password");
  let pw = $state<PasswordOptions>({
    length: 24,
    lowercase: true,
    uppercase: true,
    digits: true,
    symbols: true,
    avoid_ambiguous: false,
  });
  let pp = $state<PassphraseOptions>({ words: 6, separator: "-", capitalize: false, include_number: false });
  let result = $state<Generated | null>(null);
  let error = $state<string | null>(null);

  async function generate() {
    try {
      result = mode === "password" ? await api.generatePassword({ ...pw }) : await api.generatePassphrase({ ...pp });
      error = null;
    } catch (e) {
      result = null;
      error = (e as Error).message;
    }
  }

  // Regenerate whenever the mode or any option changes.
  $effect(() => {
    void JSON.stringify(mode === "password" ? pw : pp);
    generate();
  });

  const strength = $derived.by(() => {
    const bits = result?.entropyBits ?? 0;
    if (bits < 45) return { label: "Weak", tone: "danger" };
    if (bits < 70) return { label: "Fair", tone: "warn" };
    if (bits < 100) return { label: "Strong", tone: "ok" };
    return { label: "Very strong", tone: "ok" };
  });
</script>

<div class="gen">
  <div class="tabs" role="tablist">
    <button role="tab" aria-selected={mode === "password"} class:active={mode === "password"} onclick={() => (mode = "password")}>Password</button>
    <button role="tab" aria-selected={mode === "passphrase"} class:active={mode === "passphrase"} onclick={() => (mode = "passphrase")}>Passphrase</button>
  </div>

  <div class="output">
    <span class="mono value">{result?.value ?? "—"}</span>
    <button class="icon-btn" onclick={generate} title="Regenerate"><Icon name="refresh" /></button>
  </div>
  <div class="strength">
    <div class="bar"><div class="fill {strength.tone}" style:width="{Math.min(100, ((result?.entropyBits ?? 0) / 128) * 100)}%"></div></div>
    <span class={strength.tone}>{strength.label}</span>
    <span class="bits">{Math.round(result?.entropyBits ?? 0)} bits</span>
  </div>
  {#if error}<p class="error-text">{error}</p>{/if}

  {#if mode === "password"}
    <label class="field">
      <span>Length · {pw.length}</span>
      <input type="range" min="8" max="96" bind:value={pw.length} />
    </label>
    <div class="checks">
      <label class="check"><input type="checkbox" bind:checked={pw.uppercase} /> A–Z</label>
      <label class="check"><input type="checkbox" bind:checked={pw.lowercase} /> a–z</label>
      <label class="check"><input type="checkbox" bind:checked={pw.digits} /> 0–9</label>
      <label class="check"><input type="checkbox" bind:checked={pw.symbols} /> !@#$</label>
      <label class="check wide"><input type="checkbox" bind:checked={pw.avoid_ambiguous} /> Avoid look-alikes (I l 1 O 0 o)</label>
    </div>
  {:else}
    <label class="field">
      <span>Words · {pp.words}</span>
      <input type="range" min="3" max="12" bind:value={pp.words} />
    </label>
    <div class="checks">
      <label class="check">
        Separator
        <select class="input sep" bind:value={pp.separator}>
          <option value="-">-</option>
          <option value=" ">space</option>
          <option value=".">.</option>
          <option value="_">_</option>
        </select>
      </label>
      <label class="check"><input type="checkbox" bind:checked={pp.capitalize} /> Capitalize</label>
      <label class="check"><input type="checkbox" bind:checked={pp.include_number} /> Add a number</label>
    </div>
  {/if}

  <div class="buttons">
    {#if onUse}
      <button class="btn primary" disabled={!result} onclick={() => result && onUse(result.value)}>
        <Icon name="check" size={14} /> Use this
      </button>
    {/if}
    {#if onCopy}
      <button class="btn" class:primary={!onUse} disabled={!result} onclick={() => result && onCopy(result.value)}>
        <Icon name="copy" size={14} /> Copy
      </button>
    {/if}
  </div>
</div>

<style>
  .gen {
    display: grid;
    gap: 14px;
  }
  .tabs {
    display: grid;
    grid-template-columns: 1fr 1fr;
    padding: 3px;
    border-radius: var(--radius-sm);
    background: var(--surface-2);
  }
  .tabs button {
    height: 30px;
    border: 0;
    border-radius: 5px;
    background: transparent;
    color: var(--text-2);
    cursor: pointer;
  }
  .tabs button.active {
    background: var(--surface);
    color: var(--text);
    font-weight: 600;
    box-shadow: 0 1px 3px rgb(0 0 0 / 0.12);
  }
  .output {
    display: flex;
    align-items: center;
    gap: 8px;
    min-height: 58px;
    padding: 10px 8px 10px 14px;
    border: 1px solid var(--border-strong);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .value {
    flex: 1;
    min-width: 0;
    font-size: 15px;
    overflow-wrap: anywhere;
  }
  .strength {
    display: flex;
    align-items: center;
    gap: 10px;
    margin-top: -6px;
    font-size: 12px;
    font-weight: 600;
  }
  .bar {
    flex: 1;
    height: 5px;
    border-radius: 9px;
    background: var(--surface-2);
    overflow: hidden;
  }
  .fill {
    height: 100%;
    border-radius: 9px;
    transition: width 0.2s;
  }
  .fill.danger { background: var(--danger); }
  .fill.warn { background: var(--warn); }
  .fill.ok { background: var(--ok); }
  span.danger { color: var(--danger); }
  span.warn { color: var(--warn); }
  span.ok { color: var(--ok); }
  .bits {
    color: var(--muted);
    font-weight: 500;
  }
  input[type="range"] {
    width: 100%;
    accent-color: var(--accent);
  }
  .checks {
    display: flex;
    flex-wrap: wrap;
    gap: 10px 18px;
  }
  .check.wide {
    flex-basis: 100%;
  }
  .sep {
    width: 84px;
    min-height: 30px;
    padding: 3px 8px;
  }
  .buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .buttons:empty {
    display: none;
  }
  .error-text {
    margin: 0;
  }
</style>
