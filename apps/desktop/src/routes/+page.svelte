<script lang="ts">
  import { onMount } from "svelte";
  import { api, windowLabel, type ApprovalRequest, type Decision, type Status } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Approval from "$lib/components/Approval.svelte";
  import Palette from "$lib/components/Palette.svelte";
  import Unlock from "$lib/components/Unlock.svelte";
  import VaultView from "$lib/components/VaultView.svelte";
  import Toasts from "$lib/components/Toasts.svelte";

  /** The main window or the quick-search palette; both load this page. */
  let label = $state<string | null>(null);
  let status = $state<Status | null>(null);
  let notice = $state<string | null>(null);
  let requests = $state<ApprovalRequest[]>([]);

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
    requests = [];
    refreshStatus();
  }

  async function decide(decision: Decision) {
    const [current] = requests;
    if (!current) return;
    requests = requests.slice(1);
    try {
      await api.answerAgentRequest(current.id, decision);
      if (decision !== "deny") toast(`Allowed ${current.items.length === 1 ? "1 value" : `${current.items.length} values`}`);
    } catch (e) {
      toast((e as Error).message, "error");
    }
  }

  onMount(() => {
    let offs: (() => void)[] = [];
    windowLabel().then((l) => {
      label = l;
      if (l === "main") offs = startMain();
    });
    return () => offs.forEach((off) => off());
  });

  function startMain() {
    refreshStatus();
    // Pick up anything that arrived before this page loaded.
    api.agentRequests().then((pending) => (requests = pending)).catch(() => {});
    return [
      // The tray's Lock sends "manual"; auto-lock sends anything else.
      api.onLocked((reason) => locked(reason === "manual" ? "manual" : "idle")),
      api.onAgentRequest((r) => {
        if (!requests.some((x) => x.id === r.id)) requests = [...requests, r];
      }),
      // Timed out, or answered elsewhere.
      api.onAgentRequestDone((id) => (requests = requests.filter((r) => r.id !== id))),
    ];
  }
</script>

{#if label === "palette"}
  <Palette />
{:else if status && !status.unlocked}
  <Unlock
    {status}
    {notice}
    onUnlocked={() => {
      notice = null;
      refreshStatus();
    }}
  />
{:else if status}
  <VaultView {status} onLocked={locked} onStatusChanged={refreshStatus} />
{/if}

{#if status?.unlocked && requests.length}
  {#key requests[0].id}
    <Approval request={requests[0]} queued={requests.length - 1} onDecide={decide} />
  {/key}
{/if}

<Toasts />
