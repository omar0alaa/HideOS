<script lang="ts">
  import { onMount } from "svelte";
  import { api } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  /**
   * Opened by the backend when something that checks the master password
   * (changing it, an export, showing the recovery code…) needs the key file
   * and it isn't where it was last found. The vault was unlocked with a PIN
   * or Windows Hello, which don't need it.
   */
  let open = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);

  onMount(() =>
    api.onKeyFileNeeded(() => {
      open = true;
      error = null;
    }),
  );

  async function choose() {
    busy = true;
    error = null;
    try {
      const path = await api.keyFilePick();
      if (!path) return;
      await api.keyFileUse(path);
      open = false;
      toast("Key file found. Try again");
    } catch (e) {
      error = (e as Error).message;
    } finally {
      busy = false;
    }
  }
</script>

{#if open}
  <Modal title="Connect your key file" onClose={() => !busy && (open = false)} width={420}>
    <div class="body">
      <span class="tile raised round xl"><Icon name="file-lock" size={18} /></span>
      <p>
        Checking your master password needs your key file too. Plug in the drive it's on, or show HideOS where it is.
        Unlocking with your PIN or Windows Hello didn't need it.
      </p>
    </div>
    {#if error}<p class="error-text" role="alert">{error}</p>{/if}
    {#snippet footer()}
      <button class="btn" type="button" onclick={() => (open = false)} disabled={busy}>Cancel</button>
      <button class="btn primary" type="button" onclick={choose} disabled={busy}>{busy ? "Reading…" : "Choose key file…"}</button>
    {/snippet}
  </Modal>
{/if}

<style>
  .body {
    display: flex;
    align-items: flex-start;
    gap: 14px;
  }
  p {
    margin: 0;
    color: var(--text-2);
  }
  .error-text {
    margin: 12px 0 0;
  }
</style>
