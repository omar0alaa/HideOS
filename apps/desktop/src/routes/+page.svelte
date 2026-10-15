<script lang="ts">
  import { onMount } from "svelte";
  import { api, type Status } from "$lib/api";
  import Unlock from "$lib/components/Unlock.svelte";
  import VaultView from "$lib/components/VaultView.svelte";
  import Toasts from "$lib/components/Toasts.svelte";

  let status = $state<Status | null>(null);
  let notice = $state<string | null>(null);

  async function refreshStatus() {
    status = await api.status();
  }

  function locked(reason: "idle" | "manual" | "expired") {
    notice =
      reason === "idle"
        ? `Locked after ${Math.round((status?.autoLockSecs ?? 300) / 60)} minutes of inactivity.`
        : reason === "expired"
          ? "The vault was locked."
          : null;
    refreshStatus();
  }

  onMount(() => {
    refreshStatus();
    return api.onLocked(() => locked("idle"));
  });
</script>

{#if status && !status.unlocked}
  <Unlock
    {status}
    {notice}
    onUnlocked={() => {
      notice = null;
      refreshStatus();
    }}
  />
{:else if status}
  <VaultView {status} onLocked={locked} />
{/if}

<Toasts />
