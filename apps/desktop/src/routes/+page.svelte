<script lang="ts">
  import { onMount } from "svelte";
  import {
    api,
    windowLabel,
    type ApprovalRequest,
    type Decision,
    type DevicePairRequest,
    type FillDecision,
    type FillRequest,
    type IconName,
    type PairRequest,
    type Status,
  } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import { loadPlatform, platform } from "$lib/platform.svelte";
  import Approval from "$lib/components/Approval.svelte";
  import FillBrowser from "$lib/components/FillBrowser.svelte";
  import PairBrowser from "$lib/components/PairBrowser.svelte";
  import PairDevice from "$lib/components/PairDevice.svelte";
  import Palette from "$lib/components/Palette.svelte";
  import ScanOverlay from "$lib/components/ScanOverlay.svelte";
  import Unlock from "$lib/components/Unlock.svelte";
  import VaultView from "$lib/components/VaultView.svelte";
  import Toasts from "$lib/components/Toasts.svelte";

  /** The main window or the quick-search palette; both load this page. */
  let label = $state<string | null>(null);
  let status = $state<Status | null>(null);
  let notice = $state<string | null>(null);
  let noticeIcon = $state<IconName>("clock");
  let requests = $state<ApprovalRequest[]>([]);
  /** A browser extension asking to pair; works locked or unlocked. */
  let pairing = $state<PairRequest | null>(null);
  /** Paired browsers' first fills on a site, oldest first; only while unlocked. */
  let fills = $state<FillRequest[]>([]);
  /** A phone that scanned the pairing QR code; works locked or unlocked. */
  let devicePairing = $state<DevicePairRequest | null>(null);

  async function refreshStatus() {
    status = await api.status();
  }

  function locked(reason: "idle" | "manual" | "expired" | "usbkey") {
    notice =
      reason === "idle"
        ? `Locked after ${Math.round((status?.autoLockSecs ?? 300) / 60)} minutes of inactivity.`
        : reason === "expired"
          ? "The vault was locked."
          : reason === "usbkey"
            ? "Locked because the USB key was unplugged."
            : null;
    noticeIcon = reason === "usbkey" ? "usb" : "clock";
    requests = [];
    // Locking refuses them in the app too.
    fills = [];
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

  async function decidePair(approve: boolean) {
    const current = pairing;
    if (!current) return;
    pairing = null;
    try {
      await api.browserPairDecision(current.requestId, approve);
      if (approve) toast(`Paired ${current.browser}`);
    } catch (e) {
      toast((e as Error).message, "error");
    }
  }

  async function decideFill(decision: FillDecision) {
    const [current] = fills;
    if (!current) return;
    fills = fills.slice(1);
    try {
      await api.browserFillDecision(current.requestId, decision);
      if (decision === "always") toast(`${current.browser} can fill logins on ${current.site}`);
    } catch (e) {
      toast((e as Error).message, "error");
    }
  }

  async function decideDevicePair(approve: boolean) {
    const current = devicePairing;
    if (!current) return;
    devicePairing = null;
    try {
      await api.syncPairDecision(current.requestId, approve);
      if (approve) toast(`Paired ${current.name}`);
    } catch (e) {
      toast((e as Error).message, "error");
    }
  }

  onMount(() => {
    let offs: (() => void)[] = [];
    let gone = false;
    // Knowing the platform first keeps the phone from calling desktop-only commands.
    Promise.all([windowLabel(), loadPlatform()]).then(([l]) => {
      if (gone) return;
      label = l;
      if (l === "main") offs = startMain();
    });
    return () => {
      gone = true;
      offs.forEach((off) => off());
    };
  });

  function startMain() {
    refreshStatus();
    // The phone has no CLI agent, browser extension or phones of its own to pair.
    if (platform.mobile)
      return [
        api.onLocked((reason) => locked(reason === "manual" ? "manual" : "idle")),
        // Unlocked in Android's autofill screen while this sat on the unlock screen.
        api.onUnlocked(() => {
          if (status && !status.unlocked) {
            notice = null;
            refreshStatus();
          }
        }),
      ];
    // Pick up anything that arrived before this page loaded.
    api.agentRequests().then((pending) => (requests = pending)).catch(() => {});
    api.browserPairPending().then((p) => (pairing = p)).catch(() => {});
    api.browserFillPending().then((f) => (fills = f)).catch(() => {});
    api.syncPairPending().then((p) => (devicePairing = p)).catch(() => {});
    return [
      // The tray's Lock sends "manual", pulling out the USB key "usbkey"; auto-lock sends anything else.
      api.onLocked((reason) => locked(reason === "manual" || reason === "usbkey" ? reason : "idle")),
      api.onAgentRequest((r) => {
        if (!requests.some((x) => x.id === r.id)) requests = [...requests, r];
      }),
      // Timed out, or answered elsewhere.
      api.onAgentRequestDone((id) => (requests = requests.filter((r) => r.id !== id))),
      api.onBrowserPairRequest((r) => (pairing = r)),
      api.onBrowserPairDone((id) => {
        if (pairing?.requestId === id) pairing = null;
      }),
      api.onBrowserFillRequest((r) => {
        if (!fills.some((x) => x.requestId === r.requestId)) fills = [...fills, r];
      }),
      api.onBrowserFillDone((id) => (fills = fills.filter((f) => f.requestId !== id))),
      api.onDevicePairRequest((r) => (devicePairing = r)),
      api.onDevicePairDone((id) => {
        if (devicePairing?.requestId === id) devicePairing = null;
      }),
    ];
  }
</script>

{#if label === "palette"}
  <Palette />
{:else if status && !status.unlocked}
  <!-- Starting over swaps the vault for none (and back): a fresh unlock screen each time. -->
  {#key status.exists}
    <Unlock
      {status}
      {notice}
      {noticeIcon}
      onUnlocked={() => {
        notice = null;
        refreshStatus();
      }}
      onStatusChanged={() => {
        notice = null;
        refreshStatus();
      }}
    />
  {/key}
{:else if status}
  <VaultView {status} onLocked={locked} onStatusChanged={refreshStatus} />
{/if}

{#if status?.unlocked && requests.length}
  {#key requests[0].id}
    <Approval request={requests[0]} queued={requests.length - 1} onDecide={decide} />
  {/key}
{:else if label === "main" && status?.unlocked && fills.length}
  {#key fills[0].requestId}
    <FillBrowser request={fills[0]} queued={fills.length - 1} onDecide={decideFill} />
  {/key}
{:else if label === "main" && status && pairing}
  {#key pairing.requestId}
    <PairBrowser request={pairing} onDecide={decidePair} />
  {/key}
{:else if label === "main" && status && devicePairing}
  {#key devicePairing.requestId}
    <PairDevice request={devicePairing} onDecide={decideDevicePair} />
  {/key}
{/if}

<Toasts />
<ScanOverlay />
