<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError, relativeTime, type BrowserStatus, type PairedBrowser } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";

  /**
   * Settings → Browser: the Allow switch, native host registration per
   * browser, paired browsers, and how to install the extension.
   */
  let { onError }: { onError: (e: unknown) => void } = $props();

  let status = $state<BrowserStatus | null>(null);
  let paired = $state<PairedBrowser[]>([]);
  let busy = $state<"toggle" | "repair" | string | null>(null);

  const allRegistered = $derived(!!status && status.hostFound && status.browsers.every((b) => b.registered));

  const fmtDate = (iso: string) =>
    new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });

  async function reload() {
    [status, paired] = await Promise.all([api.browserStatus(), api.browserPaired()]);
  }

  onMount(() => {
    reload().catch(onError);
    // A browser paired while this page is open shows up without a reload.
    // So does a newly approved site.
    const refreshPaired = () => {
      api.browserPaired().then((p) => (paired = p)).catch(() => {});
    };
    const offs = [api.onBrowserPairDone(refreshPaired), api.onBrowserFillDone(refreshPaired)];
    return () => offs.forEach((off) => off());
  });

  function fail(err: unknown) {
    if (err instanceof ApiError && err.kind === "locked") onError(err);
    else toast((err as Error).message, "error");
  }

  async function toggle(e: Event) {
    const enabled = (e.currentTarget as HTMLInputElement).checked;
    busy = "toggle";
    try {
      await api.browserSetEnabled(enabled);
      toast(enabled ? "The browser extension can use HideOS" : "The browser extension is turned off");
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
      await reload().catch(onError);
    }
  }

  async function toggleCopyTotp(e: Event) {
    const enabled = (e.currentTarget as HTMLInputElement).checked;
    busy = "copy-totp";
    try {
      await api.browserSetCopyTotp(enabled);
      toast(enabled ? "HideOS copies the 2FA code after filling a login" : "HideOS no longer copies 2FA codes");
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
      await reload().catch(onError);
    }
  }

  /** What a paired browser may fill without asking, in plain words. */
  function approvedText(b: PairedBrowser): string {
    const sites = (n: number) => `${n} site${n === 1 ? "" : "s"}`;
    const logins = b.approvedSites;
    const cards = b.approvedCardSites ?? 0;
    if (logins === 0 && cards === 0) return "asks before filling logins or cards on any site";
    if (cards === 0) return `fills logins on ${sites(logins)} without asking`;
    if (logins === 0) return `fills cards on ${sites(cards)} without asking`;
    return `fills logins on ${sites(logins)} and cards on ${sites(cards)} without asking`;
  }

  async function repair() {
    busy = "repair";
    try {
      status = await api.browserRepair();
      toast(allRegistered ? "Registered with your browsers" : "Registration rewritten");
    } catch (err) {
      fail(err);
      await reload().catch(() => {});
    } finally {
      busy = null;
    }
  }

  async function revoke(b: PairedBrowser) {
    busy = b.id;
    try {
      await api.browserRevoke(b.id);
      paired = paired.filter((x) => x.id !== b.id);
      toast(`${b.name} can no longer use HideOS`);
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function forgetSites(b: PairedBrowser) {
    busy = b.id;
    try {
      await api.browserForgetSites(b.id);
      paired = paired.map((x) => (x.id === b.id ? { ...x, approvedSites: 0, approvedCardSites: 0 } : x));
      toast(`${b.name} asks again before filling on any site`);
    } catch (err) {
      fail(err);
    } finally {
      busy = null;
    }
  }

  async function copyPath(path: string) {
    try {
      await navigator.clipboard.writeText(path);
      toast("Folder path copied");
    } catch {
      try {
        await api.copyText(path);
        toast("Folder path copied");
      } catch (err) {
        fail(err);
      }
    }
  }
</script>

{#if status}
  <div class="browser">
    <label class="setting">
      <span class="tile raised round"><Icon name="globe" size={16} /></span>
      <span class="setting-text">
        <strong>Allow the browser extension</strong>
        <span>
          Paired browsers can list, fill and save logins for the site you're on. Turn this off to refuse every
          browser request.
        </span>
      </span>
      <input class="switch" type="checkbox" checked={status.enabled} onchange={toggle} disabled={busy === "toggle"} />
    </label>

    <label class="setting">
      <span class="tile raised round"><Icon name="clock" size={16} /></span>
      <span class="setting-text">
        <strong>Copy the 2FA code after filling a login</strong>
        <span>
          When a filled login has a 2FA code, HideOS copies it so you can paste it on the next page. The browser never
          gets the code, and it's cleared from the clipboard like any other copy.
        </span>
      </span>
      <input
        class="switch"
        type="checkbox"
        checked={status.copyTotp}
        onchange={toggleCopyTotp}
        disabled={busy === "copy-totp" || !status.enabled}
      />
    </label>

    <section>
      <header class="sub-head">
        <div>
          <h3 class="card-title">Connection to your browsers</h3>
          <p class="card-hint">
            HideOS registers its native host for each browser every time it starts. Repair writes it again.
          </p>
        </div>
        <button class="btn soft pill small" onclick={repair} disabled={busy === "repair"}>
          <Icon name="refresh" size={14} />
          {busy === "repair" ? "Repairing…" : "Repair"}
        </button>
      </header>

      {#if !status.hostFound}
        <p class="warning">
          <Icon name="alert" size={14} />
          <span>
            hideos-native-host.exe is missing from the app folder (<span class="mono">{status.hostPath}</span>).
            Reinstall HideOS to restore it.
          </span>
        </p>
      {/if}
      {#if status.error}
        <p class="warning"><Icon name="alert" size={14} /><span>{status.error}</span></p>
      {/if}

      <ul class="rows">
        {#each status.browsers as b (b.id)}
          <li class="row">
            <span class="row-text">
              <strong>{b.name}</strong>
              <span class="mono small" title={b.manifestPath}>{b.registryKey}</span>
            </span>
            {#if b.registered && status.hostFound}
              <span class="chip ok"><Icon name="check" size={12} /> Registered</span>
            {:else}
              <span class="chip warn">Not registered</span>
            {/if}
          </li>
        {/each}
      </ul>
    </section>

    <section>
      <header class="sub-head">
        <div>
          <h3 class="card-title">Paired browsers</h3>
          <p class="card-hint">
            Pair from the extension's popup; HideOS asks you to confirm the code. The first fill of a login or a card
            on each site asks again. Identities fill without asking.
          </p>
        </div>
      </header>
      {#if paired.length}
        <ul class="rows">
          {#each paired as b (b.id)}
            <li class="row">
              <span class="row-text">
                <strong>
                  {b.name}
                  {#if b.needsRepair}<span class="chip warn">Pair again</span>{/if}
                </strong>
                {#if b.needsRepair}
                  <span class="repair">
                    This pairing failed HideOS's check and is ignored. Revoke it, then pair the browser again.
                  </span>
                {:else}
                  <span>
                    Paired {fmtDate(b.pairedAt)} · {b.lastUsedAt ? `last used ${relativeTime(b.lastUsedAt)}` : "not used yet"}
                    · {approvedText(b)}
                  </span>
                  {#if b.program}<span class="mono small" title={b.program}>{b.program}</span>{/if}
                {/if}
              </span>
              {#if !b.needsRepair && (b.approvedSites > 0 || (b.approvedCardSites ?? 0) > 0)}
                <button
                  class="btn soft pill small"
                  onclick={() => forgetSites(b)}
                  disabled={busy === b.id}
                  title="{b.name} asks again before filling logins or cards on any site"
                >
                  Forget approved sites
                </button>
              {/if}
              <button class="btn danger pill small" onclick={() => revoke(b)} disabled={busy === b.id}>Revoke</button>
            </li>
          {/each}
        </ul>
      {:else}
        <p class="empty">No browsers are paired yet.</p>
      {/if}
    </section>

    <section>
      <header class="sub-head">
        <div>
          <h3 class="card-title">Install the extension</h3>
          <p class="card-hint">Then click the HideOS icon in the toolbar and choose Pair.</p>
        </div>
      </header>
      <div class="steps">
        <div class="step">
          <strong>Chrome, Opera and Edge</strong>
          <ol>
            <li>
              Open <span class="mono">chrome://extensions</span> (Opera: <span class="mono">opera://extensions</span>,
              Edge: <span class="mono">edge://extensions</span>).
            </li>
            <li>Turn on <em>Developer mode</em>.</li>
            <li>Click <em>Load unpacked</em> and pick the extension folder.</li>
          </ol>
          {#if status.extensionDir}
            <div class="folder">
              <span class="mono path" title={status.extensionDir}>{status.extensionDir}</span>
              <button class="icon-btn" onclick={() => copyPath(status!.extensionDir!)} title="Copy folder path">
                <Icon name="copy" />
              </button>
            </div>
          {:else}
            <p class="empty">
              This build doesn't include the extension. Build it from <span class="mono">apps/extension</span> and pick
              its <span class="mono">dist/chrome</span> folder.
            </p>
          {/if}
        </div>
        <div class="step">
          <strong>Firefox</strong>
          <ol>
            <li>Get the signed HideOS <span class="mono">.xpi</span> file.</li>
            <li>
              Open <span class="mono">about:addons</span>, click the gear and choose <em>Install Add-on From File</em>, or
              drop the file onto Firefox.
            </li>
          </ol>
        </div>
      </div>
    </section>
  </div>
{:else}
  <p class="card-hint">Loading…</p>
{/if}

<style>
  .browser {
    display: grid;
    gap: 18px;
  }
  section {
    display: grid;
    gap: 10px;
  }
  .sub-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .sub-head > button {
    flex: none;
  }
  .warning {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    margin: 0;
    padding: 9px 11px;
    border-radius: var(--radius-sm);
    background: var(--warn-soft);
    color: var(--warn);
    font-size: 12.5px;
    overflow-wrap: anywhere;
  }
  .warning :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .rows {
    margin: 0;
    padding: 0;
    list-style: none;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 9px 12px;
  }
  .row + .row {
    border-top: 1px solid var(--border);
  }
  .row-text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .row-text strong {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--text);
    font-size: 13.5px;
    font-weight: 600;
  }
  .row-text .repair {
    color: var(--warn);
  }
  .row > button {
    flex: none;
  }
  .row-text .small {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 11.5px;
  }
  .chip {
    flex: none;
  }
  .empty {
    margin: 0;
    color: var(--muted);
    font-size: 12.5px;
  }
  .steps {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 12px;
  }
  .step {
    display: grid;
    align-content: start;
    gap: 6px;
    padding: 12px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
    font-size: 13px;
  }
  .step strong {
    font-size: 13.5px;
  }
  ol {
    margin: 0;
    padding-left: 18px;
    display: grid;
    gap: 3px;
    line-height: 1.45;
  }
  .step .mono {
    font-size: 12px;
  }
  .folder {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
    padding: 4px 4px 4px 10px;
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    background: var(--surface);
  }
  .path {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
