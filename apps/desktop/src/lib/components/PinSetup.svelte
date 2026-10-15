<script lang="ts">
  import { api, ApiError } from "$lib/api";
  import PinPad from "./PinPad.svelte";

  /** Enter a new PIN twice, then turn PIN unlock on. */
  let {
    onEnabled,
    onCancel,
    onLocked,
  }: {
    onEnabled: () => void;
    onCancel: () => void;
    /** The vault locked meanwhile. */
    onLocked: (e: ApiError) => void;
  } = $props();

  let step = $state<"enter" | "confirm">("enter");
  let first = "";
  let value = $state("");
  let error = $state<string | null>(null);
  let busy = $state(false);
  let shake = $state(0);

  /** Mirrors the backend's check, so the user hears about it straight away. */
  function trivial(pin: string) {
    const d = [...pin].map(Number);
    const steps = d.slice(1).map((x, i) => x - d[i]);
    return [0, 1, -1].some((s) => steps.every((x) => x === s));
  }

  function reject(message: string) {
    error = message;
    shake++;
    step = "enter";
    first = "";
    setTimeout(() => (value = ""), 380);
  }

  async function complete(pin: string) {
    if (step === "enter") {
      if (trivial(pin)) return reject("That PIN is too easy to guess. Avoid repeated digits and runs like 123456.");
      first = pin;
      error = null;
      step = "confirm";
      // Cleared at once, so a fast typist's next digit isn't dropped.
      value = "";
      return;
    }
    if (pin !== first) return reject("Those PINs don't match. Start again.");
    busy = true;
    try {
      await api.pinEnable(pin);
      first = "";
      onEnabled();
    } catch (e) {
      if (e instanceof ApiError && e.kind === "locked") onLocked(e);
      else reject((e as Error).message);
    } finally {
      busy = false;
    }
  }
</script>

<div class="setup">
  <p class="prompt">{step === "enter" ? "Choose a 6-digit PIN" : "Enter the same PIN again"}</p>
  <PinPad bind:value {shake} disabled={busy} label={step === "enter" ? "New PIN" : "Confirm PIN"} onComplete={complete} />
  {#if error}<p class="error-text" role="alert">{error}</p>{/if}
  <p class="note">Your master password is still needed every 3 days. 5 wrong PINs in a row turn PIN unlock off.</p>
  <button type="button" class="link" onclick={onCancel} disabled={busy}>Cancel</button>
</div>

<style>
  .setup {
    display: grid;
    justify-items: center;
    gap: 12px;
    text-align: center;
  }
  .prompt {
    margin: 0;
    font-weight: 600;
    font-size: 14px;
  }
  .note {
    margin: 0;
    max-width: 320px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .error-text {
    margin: 0;
  }
</style>
