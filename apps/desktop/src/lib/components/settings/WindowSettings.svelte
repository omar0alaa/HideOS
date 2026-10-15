<script lang="ts">
  import { onMount } from "svelte";
  import { api } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";

  /** Whether closing the main window keeps HideOS running in the tray. */
  let { onError }: { onError: (e: unknown) => void } = $props();

  let closeToTray = $state<boolean | null>(null);
  let busy = $state(false);

  onMount(() => {
    api
      .getCloseToTray()
      .then((v) => (closeToTray = v))
      .catch(onError);
  });

  async function change(e: Event) {
    const enabled = (e.currentTarget as HTMLInputElement).checked;
    busy = true;
    try {
      closeToTray = await api.setCloseToTray(enabled);
      toast(enabled ? "HideOS keeps running in the tray when closed" : "Closing the window quits HideOS");
    } catch (err) {
      toast((err as Error).message, "error");
      closeToTray = await api.getCloseToTray().catch(() => !enabled);
    } finally {
      busy = false;
    }
  }
</script>

{#if closeToTray !== null}
  <label class="setting">
    <span class="setting-icon"><Icon name="layers" size={18} /></span>
    <span class="setting-text">
      <strong>Keep running in the system tray when closed</strong>
      <span>
        The CLI and quick search keep working. Quit from the tray icon's menu.
      </span>
    </span>
    <input class="switch" type="checkbox" checked={closeToTray} onchange={change} disabled={busy} />
  </label>
{/if}

<style>
  .setting {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 10px 0;
    cursor: pointer;
  }
  .setting-icon {
    flex: none;
    display: grid;
    place-items: center;
    width: 34px;
    height: 34px;
    border-radius: 9px;
    background: var(--accent-soft);
    color: var(--accent);
  }
  .setting-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
    font-size: 12.5px;
    color: var(--muted);
  }
  .setting-text strong {
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .switch {
    flex: none;
    appearance: none;
    position: relative;
    width: 38px;
    height: 22px;
    margin: 0;
    border-radius: var(--radius-pill);
    border: 1px solid var(--border-strong);
    background: var(--surface-2);
    cursor: pointer;
    transition:
      background var(--speed) var(--ease),
      border-color var(--speed) var(--ease);
  }
  .switch::after {
    content: "";
    position: absolute;
    top: 2px;
    left: 2px;
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: var(--muted);
    transition:
      transform var(--speed) var(--ease),
      background var(--speed) var(--ease);
  }
  .switch:checked {
    border-color: transparent;
    background: var(--accent);
  }
  .switch:checked::after {
    transform: translateX(16px);
    background: var(--accent-text);
  }
  .switch:disabled {
    opacity: 0.5;
  }
</style>
