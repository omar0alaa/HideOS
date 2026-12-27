<script lang="ts" module>
  export type SettingsTab = "general" | "appearance" | "security" | "browser" | "backup" | "developer" | "about" | "sync" | "devices";
</script>

<script lang="ts">
  import { onMount, tick, type Snippet } from "svelte";
  import {
    api,
    ApiError,
    KINDS,
    type AgentStatus,
    type AutofillStatus,
    type EntrySummary,
    type HotkeyStatus,
    type IconName,
    type Status,
    type TrustedProject,
  } from "$lib/api";
  import { platform, viewport } from "$lib/platform.svelte";
  import { prefs } from "$lib/prefs.svelte";
  import { toast } from "$lib/toast.svelte";
  import pkg from "../../../package.json";
  import Icon from "./Icon.svelte";
  import ThemePicker from "./ThemePicker.svelte";
  import AutoTypeSettings from "./settings/AutoTypeSettings.svelte";
  import BrowserSettings from "./settings/BrowserSettings.svelte";
  import CloudSyncSettings from "./settings/CloudSyncSettings.svelte";
  import DevicesSettings from "./settings/DevicesSettings.svelte";
  import PasswordSyncSettings from "./settings/PasswordSyncSettings.svelte";
  import PhoneSyncSettings from "./settings/PhoneSyncSettings.svelte";
  import KeyFileSettings from "./settings/KeyFileSettings.svelte";
  import QuickUnlockSettings from "./settings/QuickUnlockSettings.svelte";
  import RecoverySettings from "./settings/RecoverySettings.svelte";
  import RestoreBackups from "./settings/RestoreBackups.svelte";
  import SshAgentSettings from "./settings/SshAgentSettings.svelte";
  import WindowSettings from "./settings/WindowSettings.svelte";

  let {
    status,
    entries,
    tab = $bindable("general"),
    onCopyText,
    onError,
    onImport,
    onStatusChanged,
    onRestored = () => {},
  }: {
    status: Status;
    entries: EntrySummary[];
    tab?: SettingsTab;
    onCopyText: (value: string, label: string) => void;
    onError: (e: unknown) => void;
    onImport: () => void;
    /** Timeouts changed; the caller re-reads `status`. */
    onStatusChanged: () => void;
    /** A backup was restored; the caller reloads its entries. */
    onRestored?: () => void;
  } = $props();

  const ALL_TABS: { id: SettingsTab; label: string; icon: IconName; hint: string }[] = [
    { id: "general", label: "General", icon: "settings", hint: "Window, quick search and your vault file." },
    { id: "appearance", label: "Appearance", icon: "sparkles", hint: "Light or dark, and a colour preset for each." },
    { id: "security", label: "Security", icon: "shield", hint: "How you unlock, when it locks, and your master password." },
    { id: "sync", label: "Sync with PC", icon: "refresh", hint: "Pair with HideOS on your PC and keep both in step over Wi-Fi." },
    { id: "devices", label: "Devices", icon: "smartphone", hint: "Pair your phone over Wi-Fi, and keep your PCs in step through a cloud folder." },
    { id: "browser", label: "Browser", icon: "globe", hint: "The extension that fills and saves logins in Chrome, Opera, Edge and Firefox." },
    { id: "backup", label: "Backup & import", icon: "archive", hint: "Encrypted backups and moving in from other apps." },
    { id: "developer", label: "Developer", icon: "terminal", hint: "Profiles, the hide CLI, the SSH agent and trusted project files." },
    { id: "about", label: "About", icon: "help", hint: "Version, what's in your vault and how it's protected." },
  ];
  /** The phone has no browser extension, CLI or phones to pair; the PC doesn't sync "with a PC". */
  const PHONE_HIDDEN: string[] = ["browser", "developer", "devices"];
  const TABS = $derived(
    ALL_TABS.filter(
      (t) =>
        t.id !== "sync" &&
        !(platform.mobile && PHONE_HIDDEN.includes(t.id)) &&
        // The native messaging host is Windows-only in this build.
        !(platform.os === "linux" && t.id === "browser"),
    ).map((t) =>
      platform.mobile && t.id === "general" ? { ...t, hint: "Your vault file on this phone." } : t,
    ),
  );
  const active = $derived(TABS.find((t) => t.id === tab) ?? TABS[0]);
  $effect(() => {
    if (!TABS.some((t) => t.id === tab)) tab = "general";
  });
  // Phones: the tab strip scrolls sideways; keep the chosen tab in view.
  let tabStrip = $state<HTMLElement>();
  $effect(() => {
    void tab;
    if (!viewport.narrow) return;
    tick().then(() =>
      tabStrip?.querySelector(".pill-tab.active")?.scrollIntoView({ inline: "center", block: "nearest" }),
    );
  });

  // ------------------------------------------------------------- data
  let agent = $state<AgentStatus | null>(null);
  let trusted = $state<TrustedProject[]>([]);
  let hotkey = $state<HotkeyStatus | null>(null);

  // Android autofill: re-read when the app comes back from Android's settings.
  let autofill = $state<AutofillStatus | null>(null);
  async function loadAutofill() {
    autofill = await api.autofillStatus().catch(() => null);
  }
  $effect(() => {
    if (!platform.mobile) return;
    loadAutofill();
    const back = () => document.visibilityState === "visible" && loadAutofill();
    document.addEventListener("visibilitychange", back);
    return () => document.removeEventListener("visibilitychange", back);
  });
  async function toggleAutofill() {
    try {
      if (autofill?.enabled) {
        await api.autofillDisable();
        await loadAutofill();
      } else {
        await api.autofillEnable();
      }
    } catch (e) {
      onError(e);
    }
  }

  onMount(async () => {
    // The agent, trusted projects and the hotkey are all desktop-only.
    if (platform.mobile) return;
    try {
      [agent, trusted, hotkey] = await Promise.all([api.agentStatus(), api.listTrustedProjects(), api.getHotkey()]);
    } catch (e) {
      onError(e);
    }
  });

  // ------------------------------------------------------------- quick search
  const HOTKEYS = ["ctrl+shift+space", "ctrl+alt+space", "ctrl+shift+k", "ctrl+alt+h", "alt+shift+space"];
  const pretty = (h: string) =>
    h
      .split("+")
      .map((k) => k[0].toUpperCase() + k.slice(1))
      .join(" + ");

  async function changeHotkey(e: Event) {
    const value = (e.currentTarget as HTMLSelectElement).value;
    try {
      hotkey = await api.setHotkey(value);
      toast(`Quick search: ${pretty(value)}`);
    } catch (err) {
      toast((err as Error).message, "error");
      hotkey = await api.getHotkey();
    }
  }

  // ------------------------------------------------------------- timeouts
  const LOCK_CHOICES = [1, 2, 5, 10, 15, 30, 60].map((m) => ({ secs: m * 60, label: m === 60 ? "1 hour" : `${m} minute${m === 1 ? "" : "s"}` }));
  const CLIP_CHOICES = [10, 20, 30, 45, 60, 90, 120].map((s) => ({ secs: s, label: s >= 60 && s % 60 === 0 ? `${s / 60} minute${s === 60 ? "" : "s"}` : `${s} seconds` }));
  const withCurrent = (list: { secs: number; label: string }[], secs: number, unit: (s: number) => string) =>
    list.some((c) => c.secs === secs) ? list : [...list, { secs, label: unit(secs) }].sort((a, b) => a.secs - b.secs);

  async function setTiming(autoLock: number, clipboard: number) {
    try {
      await api.setTiming(autoLock, clipboard);
      onStatusChanged();
      toast("Saved");
    } catch (e) {
      onError(e);
    }
  }

  // ------------------------------------------------------------- master password
  let current = $state("");
  let next = $state("");
  let confirm = $state("");
  let busy = $state(false);
  let pwError = $state<string | null>(null);
  let quickUnlockKey = $state(0);
  const canChange = $derived(!busy && current.length > 0 && next.length >= 8 && next === confirm);

  async function changePassword(e: SubmitEvent) {
    e.preventDefault();
    if (!canChange) return;
    busy = true;
    pwError = null;
    try {
      await api.changeMasterPassword(current, next);
      current = next = confirm = "";
      // Quick unlock was turned off with the old key: show that.
      quickUnlockKey += 1;
      toast("Master password changed");
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") pwError = "The current password is wrong.";
      else if (err instanceof ApiError && err.kind !== "locked") pwError = err.message;
      else onError(err);
    } finally {
      busy = false;
    }
  }

  // ------------------------------------------------------------- backup
  let backupOpen = $state(false);
  let backupPw = $state("");
  let backupPw2 = $state("");
  let backupBusy = $state(false);
  let backupMaster = $state("");
  let backupError = $state<string | null>(null);

  async function backUp(e: SubmitEvent) {
    e.preventDefault();
    if (!backupMaster || backupPw.length < 8 || backupPw !== backupPw2) return;
    backupBusy = true;
    backupError = null;
    try {
      const path = await api.exportBackup(backupPw, backupMaster);
      if (path) {
        toast("Encrypted backup saved");
        backupOpen = false;
        backupPw = backupPw2 = backupMaster = "";
        backupError = null;
      }
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") backupError = "That's not the master password.";
      else onError(err);
    } finally {
      backupBusy = false;
    }
  }

  // ------------------------------------------------------------- developer
  async function untrust(path: string) {
    try {
      await api.untrustProject(path);
      trusted = trusted.filter((t) => t.path !== path);
      toast("Project file no longer trusted");
    } catch (e) {
      onError(e);
    }
  }

  // ------------------------------------------------------------- about
  const byKind = $derived(KINDS.map((k) => ({ ...k, n: entries.filter((e) => e.kind === k.kind).length })));
  const extraFields = $derived(entries.reduce((n, e) => n + e.fieldNames.length, 0));
</script>

{#snippet card(title: string, hint: string, body: Snippet)}
  <section class="glass group">
    {#if title}
      <header>
        <h3 class="card-title">{title}</h3>
        {#if hint}<p class="card-hint">{hint}</p>{/if}
      </header>
    {/if}
    <div class="group-body">{@render body()}</div>
  </section>
{/snippet}

<div class="page">
  <section class="glass head">
    <div class="head-top">
      <span class="tile raised round xl"><Icon name={active.icon} size={18} /></span>
      <div>
        <h2>Settings</h2>
        <p class="card-hint">{active.hint}</p>
      </div>
    </div>
    <div class="pill-tabs" role="tablist" aria-label="Settings sections" bind:this={tabStrip}>
      {#each TABS as t (t.id)}
        <button class="pill-tab" class:active={tab === t.id} role="tab" aria-selected={tab === t.id} onclick={() => (tab = t.id)}>
          <Icon name={t.icon} size={14} />
          {t.label}
        </button>
      {/each}
    </div>
  </section>

  <div class="body" role="tabpanel" aria-label={active.label}>
    {#if tab === "general"}
      {#snippet windowBody()}
        <WindowSettings {onError} />
      {/snippet}
      {#if !platform.mobile}
        {@render card("Window", "What happens when you close HideOS.", windowBody)}
      {/if}

      {#snippet searchBody()}
        {#if platform.os === "linux"}
          <p class="card-hint">
            Wayland doesn't let an app grab a global keyboard shortcut, so the quick-search hotkey is
            off in this build. Open <strong>Quick search</strong> from the tray menu instead.
          </p>
        {:else if hotkey}
          <div class="setting">
            <span class="tile raised round"><Icon name="keyboard" size={16} /></span>
            <span class="setting-text">
              <strong>Quick search shortcut</strong>
              {#if hotkey.error}
                <span class="error-text">Couldn't register {pretty(hotkey.hotkey)}: {hotkey.error}</span>
              {:else}
                <span>Press it anywhere in Windows to search your vault and copy without opening this window.</span>
              {/if}
            </span>
            <select class="input compact" value={hotkey.hotkey} onchange={changeHotkey} aria-label="Quick search shortcut">
              {#each HOTKEYS.includes(hotkey.hotkey) ? HOTKEYS : [hotkey.hotkey, ...HOTKEYS] as h (h)}
                <option value={h}>{pretty(h)}</option>
              {/each}
            </select>
          </div>
          <AutoTypeSettings hotkey={pretty(hotkey.hotkey)} {onError} />
        {:else}
          <p class="card-hint">Loading…</p>
        {/if}
      {/snippet}
      {#if !platform.mobile}
        {@render card("Quick search", "", searchBody)}
      {/if}

      {#snippet fileBody()}
        <div class="kv">
          <span>File</span>
          <span class="mono path" title={status.path}>{status.path}</span>
          <button class="icon-btn" onclick={() => onCopyText(status.path, "Path")} title="Copy path"><Icon name="copy" /></button>
        </div>
        <p class="note">
          Everything lives in this one encrypted file. Keep it with your backups; without your master password it's unreadable.
        </p>
      {/snippet}
      {@render card("Vault file", "", fileBody)}
    {:else if tab === "appearance"}
      {#snippet themeBody()}
        <ThemePicker />
      {/snippet}
      {@render card(
        "Theme",
        `Pick light, dark, or follow ${platform.mobile ? "your phone" : "Windows"}. Each mode remembers its own colour preset.`,
        themeBody,
      )}
    {:else if tab === "security"}
      {#snippet unlockBody()}
        {#key quickUnlockKey}
          <QuickUnlockSettings {onError} />
        {/key}
      {/snippet}
      <!-- The component has its own heading. -->
      {@render card("", "", unlockBody)}

      {#snippet lockBody()}
        <div class="setting">
          <span class="tile raised round"><Icon name="clock" size={16} /></span>
          <span class="setting-text">
            <strong>Lock after inactivity</strong>
            <span>
              HideOS locks itself when you haven't used it for this long.{platform.mobile
                ? ""
                : " The CLI's requests don't count as activity."}
            </span>
          </span>
          <select
            class="input compact"
            value={status.autoLockSecs}
            onchange={(e) => setTiming(Number(e.currentTarget.value), status.clipboardClearSecs)}
            aria-label="Lock after inactivity"
          >
            {#each withCurrent(LOCK_CHOICES, status.autoLockSecs, (s) => `${Math.round(s / 60)} minutes`) as c (c.secs)}
              <option value={c.secs}>{c.label}</option>
            {/each}
          </select>
        </div>
        <div class="setting">
          <span class="tile raised round"><Icon name="copy" size={16} /></span>
          <span class="setting-text">
            <strong>Clear copied secrets after</strong>
            <span>
              Only cleared if the clipboard still holds the secret.{platform.mobile
                ? ""
                : " Copies never go to clipboard history or cloud sync."}
            </span>
          </span>
          <select
            class="input compact"
            value={status.clipboardClearSecs}
            onchange={(e) => setTiming(status.autoLockSecs, Number(e.currentTarget.value))}
            aria-label="Clear copied secrets after"
          >
            {#each withCurrent(CLIP_CHOICES, status.clipboardClearSecs, (s) => `${s} seconds`) as c (c.secs)}
              <option value={c.secs}>{c.label}</option>
            {/each}
          </select>
        </div>
      {/snippet}
      {@render card("Auto-lock & clipboard", "", lockBody)}

      {#if platform.mobile && autofill}
        {#snippet autofillBody()}
          <div class="setting">
            <span class="tile raised round"><Icon name="key" size={16} /></span>
            <span class="setting-text">
              <strong>Autofill</strong>
              <span>
                {#if !autofill?.supported}
                  This phone has autofill turned off or doesn't support it.
                {:else if autofill?.enabled}
                  HideOS is your autofill service. Tap a suggestion above a login field to fill it; a locked vault asks
                  you to unlock first. In Chrome, also turn on Chrome › Settings › Autofill services › Autofill using
                  another service.
                {:else}
                  Let HideOS fill logins in Chrome and other apps. Apps only get logins you've linked to them.
                {/if}
              </span>
            </span>
            {#if autofill?.supported}
              <button class="btn small" type="button" onclick={toggleAutofill}>
                {autofill?.enabled ? "Turn off" : "Turn on"}
              </button>
            {/if}
          </div>
        {/snippet}
        {@render card("Autofill", "", autofillBody)}
      {/if}

      {#snippet pwBody()}
        <form class="pw-form" onsubmit={changePassword}>
          <input class="input mono" type="password" bind:value={current} placeholder="Current password" autocomplete="current-password" />
          <div class="two">
            <input class="input mono" type="password" bind:value={next} placeholder="New password (8+ characters)" autocomplete="new-password" />
            <input class="input mono" type="password" bind:value={confirm} placeholder="Confirm new password" autocomplete="new-password" />
          </div>
          {#if confirm && next !== confirm}<p class="error-text">Passwords don't match.</p>{/if}
          {#if pwError}<p class="error-text" role="alert">{pwError}</p>{/if}
          <button class="btn primary pill" type="submit" disabled={!canChange}>{busy ? "Changing…" : "Change password"}</button>
        </form>
      {/snippet}
      {@render card(
        "Master password",
        `It's the only key to your vault, so keep it somewhere safe. Changing it turns off ${platform.mobile ? "PIN and fingerprint" : "PIN, Windows Hello and USB key"} unlock until you set it up again. Your recovery code keeps working.`,
        pwBody,
      )}

      {#snippet recoveryBody()}
        <RecoverySettings path={status.path} {onError} />
      {/snippet}
      {@render card("Recovery code", "A way back in if you forget your master password. Keep it on paper, away from this computer.", recoveryBody)}

      {#if !platform.mobile}
        {#snippet keyFileBody()}
          <KeyFileSettings {onError} onChanged={() => (quickUnlockKey += 1)} />
        {/snippet}
        {@render card("Key file", "A file the vault needs as well as your master password.", keyFileBody)}
      {/if}
    {:else if tab === "sync"}
      <PhoneSyncSettings {onError} />
    {:else if tab === "devices"}
      {#snippet devicesBody()}
        <DevicesSettings {onError} />
      {/snippet}
      {@render card("", "", devicesBody)}
      {#snippet cloudBody()}
        <CloudSyncSettings {onError} />
      {/snippet}
      {@render card("", "", cloudBody)}
    {:else if tab === "browser"}
      {#snippet browserBody()}
        <BrowserSettings {onError} />
      {/snippet}
      {@render card("", "", browserBody)}
    {:else if tab === "backup"}
      {#snippet backupBody()}
        <div class="setting">
          <span class="tile raised round"><Icon name="archive" size={16} /></span>
          <span class="setting-text">
            <strong>Encrypted backup</strong>
            <span>All your entries and profiles in one file, protected by a separate password you choose. Restore it with Import.</span>
          </span>
          {#if !backupOpen}
            <button class="btn small pill" onclick={() => (backupOpen = true)}>Back up…</button>
          {/if}
        </div>
        {#if backupOpen}
          <form class="pw-form indent" onsubmit={backUp}>
            <input class="input mono" type="password" bind:value={backupMaster} placeholder="Your master password" autocomplete="current-password" />
            <div class="two">
              <input class="input mono" type="password" bind:value={backupPw} placeholder="Backup password (8+ characters)" autocomplete="new-password" />
              <input class="input mono" type="password" bind:value={backupPw2} placeholder="Confirm backup password" autocomplete="new-password" />
            </div>
            {#if backupPw2 && backupPw !== backupPw2}<p class="error-text">Passwords don't match.</p>{/if}
            {#if backupError}<p class="error-text">{backupError}</p>{/if}
            <div class="row-buttons">
              <button class="btn small" type="button" onclick={() => { backupOpen = false; backupMaster = ""; backupError = null; }}>Cancel</button>
              <button class="btn primary small" type="submit" disabled={backupBusy || !backupMaster || backupPw.length < 8 || backupPw !== backupPw2}>
                {backupBusy ? "Encrypting…" : "Choose where to save"}
              </button>
            </div>
          </form>
        {/if}
        <div class="setting">
          <span class="tile raised round"><Icon name="download" size={16} /></span>
          <span class="setting-text">
            <strong>Import</strong>
            <span>From Google, Apple, Chrome, Edge, Firefox, Bitwarden, KeePass, a .env file or a HideOS backup. You see a preview first.</span>
          </span>
          <button class="btn small pill" onclick={onImport}>Import…</button>
        </div>
      {/snippet}
      {@render card("Backup & import", "HideOS also keeps encrypted copies of your last 10 saves in a folder next to the vault file.", backupBody)}
      <RestoreBackups {onError} {onRestored} />
      <PasswordSyncSettings {onError} {onImport} />
    {:else if tab === "developer"}
      {#snippet devBody()}
        <label class="setting">
          <span class="tile raised round"><Icon name="terminal" size={16} /></span>
          <span class="setting-text">
            <strong>Developer mode</strong>
            <span>Shows Profiles, which inject API keys into commands with <code>hide run</code>, and the CLI settings below.</span>
          </span>
          <input class="switch" type="checkbox" checked={prefs.devMode} onchange={(e) => prefs.setDevMode(e.currentTarget.checked)} />
        </label>
      {/snippet}
      {@render card("Developer tools", "", devBody)}

      {#snippet sshBody()}
        <SshAgentSettings {onCopyText} {onError} />
      {/snippet}
      {@render card("", "", sshBody)}

      {#if prefs.devMode}
        {#snippet cliBody()}
          {#if agent}
            <p class="agent" class:bad={!agent.running && platform.os !== "linux"}>
              <span class="dot"></span>
              {#if agent.running}
                Running. The <code>hide</code> CLI asks this app for secrets while it's unlocked, and you approve each request.
              {:else if platform.os === "linux"}
                The CLI agent is Windows-only in this build, so <code>hide</code> asks for your master password when it needs the vault.
              {:else}
                {agent.error ?? "The CLI agent isn't running."}
              {/if}
            </p>
          {/if}
          <ul class="facts">
            <li><code>hide list</code>, <code>hide get NAME</code>: read the same vault from a terminal.</li>
            <li><code>hide run --profile dev -- npm start</code>: run a command with a profile's keys as environment variables.</li>
            <li><code>HIDE_VAULT</code> points the CLI at another vault file.</li>
          </ul>
        {/snippet}
        {@render card("Command line", "", cliBody)}

        {#snippet trustBody()}
          <div class="trusted">
            {#each trusted as t (t.path)}
              <div class="trusted-row">
                <span class="mono path" title={t.path}>{t.path}</span>
                <button class="btn small pill" onclick={() => untrust(t.path)}>Revoke</button>
              </div>
            {:else}
              <p class="note none">None yet. <code>hide project trust</code> lets the CLI use a <code>.hideos</code> file without asking each time.</p>
            {/each}
          </div>
        {/snippet}
        {@render card("Trusted project files", "Projects whose .hideos file may load secrets without a prompt.", trustBody)}
      {/if}
    {:else}
      {#snippet aboutBody()}
        <div class="about">
          <span class="mark"><Icon name="shield" size={22} /></span>
          <div>
            <p class="app">HideOS <span class="ver">{pkg.version}</span></p>
            <p class="card-hint">A local vault for passwords, API keys, tokens and 2FA codes.</p>
          </div>
        </div>
      {/snippet}
      {@render card("HideOS", "", aboutBody)}

      {#snippet statsBody()}
        <div class="stats">
          {#each byKind as k (k.kind)}
            <div class="stat">
              <span class="tile raised round" style:--c="var(--kind-{k.kind})"><Icon name={k.icon} size={15} /></span>
              <span class="n">{k.n}</span>
              <span class="lbl">{k.plural}</span>
            </div>
          {/each}
        </div>
        <p class="note">{entries.length} items in total, with {extraFields} extra field{extraFields === 1 ? "" : "s"}.</p>
      {/snippet}
      {@render card("Your vault", "", statsBody)}

      {#snippet howBody()}
        <ul class="facts">
          <li><Icon name="key" size={14} /> Your master password goes through Argon2id, so guessing it is slow and expensive.</li>
          <li><Icon name="lock" size={14} /> The vault is encrypted with XChaCha20-Poly1305. Any change to the file is detected.</li>
          {#if platform.mobile}
            <li><Icon name="fingerprint" size={14} /> A PIN or your fingerprint only works on this phone.</li>
          {:else}
            <li><Icon name="fingerprint" size={14} /> A PIN, Windows Hello or a USB key only works on this PC and this Windows account.</li>
          {/if}
          <li><Icon name="copy" size={14} /> Copies skip clipboard history and cloud sync and clear after {status.clipboardClearSecs} seconds.</li>
          {#if platform.mobile}
            <li><Icon name="globe" size={14} /> Nothing leaves this phone except encrypted syncing with your own PC over Wi-Fi, and the checks you run.</li>
          {:else}
            <li><Icon name="globe" size={14} /> Nothing leaves your PC unless you run a check, and then only what that check describes.</li>
          {/if}
        </ul>
      {/snippet}
      {@render card("How your vault is protected", "", howBody)}
    {/if}
  </div>
</div>

<style>
  .page {
    display: grid;
    gap: 18px;
    max-width: 920px;
  }
  .head {
    display: grid;
    gap: 18px;
    padding: 22px 24px 20px;
  }
  .head-top {
    display: flex;
    align-items: center;
    gap: 14px;
  }
  h2 {
    margin: 0;
    font-size: 22px;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .pill-tab :global(svg) {
    opacity: 0.85;
  }

  .body {
    display: grid;
    gap: 18px;
  }
  .group {
    padding: 18px 22px 14px;
  }
  .group header {
    margin-bottom: 6px;
  }
  .group-body {
    display: grid;
  }
  /* The tray switch component brings its own row; fit it in. */
  .group-body :global(.setting-icon) {
    border-radius: var(--radius-pill);
  }

  .compact {
    width: auto;
    min-width: 150px;
    min-height: 34px;
    padding: 5px 10px;
    font-size: 13px;
  }
  .kv {
    display: grid;
    grid-template-columns: auto 1fr auto;
    align-items: center;
    gap: 10px;
    margin-top: 6px;
    padding: 6px 6px 6px 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .kv > span:first-child {
    color: var(--muted);
    font-size: 12.5px;
  }
  .path {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-size: 12px;
  }
  .note {
    margin: 10px 0 4px;
    color: var(--muted);
    font-size: 12.5px;
  }
  code {
    font-family: var(--mono);
    font-size: 12px;
    padding: 1px 5px;
    border-radius: 5px;
    background: var(--surface-2);
    border: 1px solid var(--border);
  }

  .pw-form {
    display: grid;
    gap: 8px;
    margin: 8px 0 6px;
  }
  .pw-form.indent {
    margin: 0 0 12px 46px;
  }
  .pw-form > .btn {
    justify-self: start;
    margin-top: 4px;
  }
  .two {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .row-buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
  .error-text {
    margin: 0;
  }

  .agent {
    display: flex;
    align-items: baseline;
    gap: 9px;
    margin: 8px 0 12px;
    color: var(--text-2);
    font-size: 13px;
  }
  .dot {
    flex: none;
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: var(--chart-ok);
    box-shadow: 0 0 0 3px color-mix(in srgb, var(--chart-ok) 25%, transparent);
    transform: translateY(-1px);
  }
  .agent.bad {
    color: var(--danger);
  }
  .agent.bad .dot {
    background: var(--danger);
    box-shadow: none;
  }
  .facts {
    display: grid;
    gap: 10px;
    margin: 8px 0 6px;
    padding: 0;
    list-style: none;
    color: var(--text-2);
    font-size: 13px;
  }
  .facts li {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .facts :global(svg) {
    flex: none;
    color: var(--accent);
  }
  .trusted {
    margin-top: 6px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .trusted-row {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 7px 7px 7px 14px;
  }
  .trusted-row + .trusted-row {
    border-top: 1px solid var(--border);
  }
  .trusted-row .path {
    flex: 1;
  }
  .none {
    margin: 0;
    padding: 12px 14px;
  }

  .about {
    display: flex;
    align-items: center;
    gap: 14px;
    margin-top: 4px;
  }
  .mark {
    display: grid;
    place-items: center;
    flex: none;
    width: 46px;
    height: 46px;
    border-radius: 14px;
    color: var(--accent-text);
    background: linear-gradient(135deg, color-mix(in srgb, var(--accent) 75%, #fff), var(--accent));
    box-shadow: var(--glow);
  }
  .app {
    margin: 0;
    font-size: 17px;
    font-weight: 700;
  }
  .ver {
    margin-left: 6px;
    padding: 1px 8px;
    border-radius: var(--radius-pill);
    background: var(--accent-soft);
    color: var(--accent);
    font-size: 12px;
    font-weight: 650;
    vertical-align: 2px;
  }
  .stats {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(130px, 1fr));
    gap: 10px;
    margin-top: 8px;
  }
  .stat {
    display: grid;
    grid-template-columns: auto 1fr;
    grid-template-rows: auto auto;
    column-gap: 10px;
    align-items: center;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
  }
  .stat .tile {
    grid-row: span 2;
  }
  .stat .n {
    font-size: 18px;
    font-weight: 700;
    line-height: 1.1;
  }
  .stat .lbl {
    color: var(--muted);
    font-size: 12px;
  }

  @media (max-width: 900px) {
    .two {
      grid-template-columns: 1fr;
    }
  }

  /* Phones: tabs scroll sideways, a setting's picker goes under its text. */
  @media (max-width: 719.98px) {
    .page,
    .body {
      gap: 14px;
    }
    .head {
      gap: 14px;
      padding: 16px 0 14px;
      overflow: hidden;
    }
    .head-top {
      padding: 0 16px;
    }
    h2 {
      font-size: 20px;
    }
    .pill-tabs {
      flex-wrap: nowrap;
      overflow-x: auto;
      padding: 2px 16px 4px;
      scrollbar-width: none;
    }
    .pill-tabs::-webkit-scrollbar {
      display: none;
    }
    .pill-tab {
      flex: none;
    }
    .group {
      padding: 16px 16px 12px;
    }
    .setting {
      flex-wrap: wrap;
    }
    .setting .compact {
      flex: 1 1 100%;
      min-height: 46px;
      margin-left: 48px;
      font-size: 16px;
    }
    .pw-form.indent {
      margin-left: 0;
    }
    .pw-form > .btn {
      justify-self: stretch;
    }
    .row-buttons > .btn {
      flex: 1;
    }
    .facts li {
      align-items: flex-start;
    }
    .facts :global(svg) {
      margin-top: 3px;
    }
  }
</style>
