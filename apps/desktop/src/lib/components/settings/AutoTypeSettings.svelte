<script lang="ts">
  import { onMount } from "svelte";
  import { api, AUTOTYPE_SHORTCUT, type AutoTypeStatus } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";

  /** Quick search typing a login into the window you were in. Windows only. */
  let { hotkey, onError }: { hotkey: string; onError: (e: unknown) => void } = $props();

  let status = $state<AutoTypeStatus | null>(null);
  let busy = $state(false);

  onMount(() => {
    api
      .autotypeStatus()
      .then((s) => (status = s))
      .catch(onError);
  });

  async function change(e: Event) {
    const enabled = (e.currentTarget as HTMLInputElement).checked;
    busy = true;
    try {
      const now = await api.autotypeSetEnabled(enabled);
      if (status) status.enabled = now;
      toast(enabled ? "Auto-type is on" : "Auto-type is off");
    } catch (err) {
      toast((err as Error).message, "error");
      status = await api.autotypeStatus().catch(() => status);
    } finally {
      busy = false;
    }
  }
</script>

{#if status?.supported}
  <label class="setting">
    <span class="tile raised round"><Icon name="monitor" size={16} /></span>
    <span class="setting-text">
      <strong>Auto-type</strong>
      <span>
        For programs the browser extension can't reach. Open quick search with {hotkey}, pick a login and press
        {AUTOTYPE_SHORTCUT} to type it into the window you were in. A field named autotype on a login changes what's
        typed.
      </span>
    </span>
    <input class="switch" type="checkbox" checked={status.enabled} onchange={change} disabled={busy} aria-label="Auto-type" />
  </label>
{/if}
