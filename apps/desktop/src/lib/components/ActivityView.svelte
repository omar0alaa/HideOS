<script module lang="ts">
  import type { ActivityEvent, ActivityKind, IconName } from "$lib/api";

  type Part = { text: string; strong?: boolean; muted?: boolean; title?: string };
  type Tone = "out" | "refused" | "unlock" | "bad" | "sync" | "change";

  const GROUPS: { id: string; label: string; kinds: ActivityKind[] }[] = [
    { id: "all", label: "All", kinds: [] },
    {
      id: "out",
      label: "Secrets out",
      kinds: ["browser_filled", "browser_saved", "browser_code_filled", "browser_code_copied", "browser_card_filled", "browser_identity_filled", "passkey_created", "passkey_used", "cli_read", "ssh_signed", "autofill_offered", "autofill_filled", "autofill_saved", "export_backup", "export_plain"],
    },
    { id: "refused", label: "Refused", kinds: ["browser_denied", "browser_timed_out", "browser_locked", "cli_denied", "cli_timed_out", "ssh_denied", "ssh_timed_out"] },
    { id: "unlocks", label: "Unlocks", kinds: ["unlocked", "wrong_password", "wrong_pin", "auto_locked", "usb_key_removed"] },
    { id: "sync", label: "Sync", kinds: ["synced", "device_paired", "device_removed"] },
    {
      id: "security",
      label: "Security",
      kinds: ["password_changed", "pin_on", "pin_off", "hello_on", "hello_off", "fingerprint_on", "fingerprint_off", "browser_paired", "browser_removed", "log_cleared", "log_unreadable", "recovery_on", "recovery_off", "key_file_on", "key_file_off", "usb_key_on", "usb_key_off"],
    },
  ];

  const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;
  const b = (text: string | undefined, fallback: string): Part => ({ text: text ?? fallback, strong: !!text });
  const t = (text: string): Part => ({ text });

  /** "hide.exe" from a full path. */
  const exeName = (path: string) => path.split(/[\\/]/).pop() || path;
  /** "C:\Users\…\bin\hide.exe": the ends of a long path. */
  function shortPath(path: string) {
    const parts = path.split(/(?<=[\\/])/);
    if (path.length <= 44 || parts.length <= 4) return path;
    return `${parts.slice(0, 2).join("")}…${path.includes("\\") ? "\\" : "/"}${parts.slice(-2).join("")}`;
  }
  /** The program, then its folder in grey: "hide.exe (C:\…\hide.exe)". */
  function program(who: string | undefined): Part[] {
    if (!who || !/[\\/]/.test(who)) return [b(who, "A program")];
    return [{ text: exeName(who), strong: true, title: who }, { text: ` (${shortPath(who)})`, muted: true, title: who }];
  }

  const METHOD: Record<NonNullable<ActivityEvent["method"]>, string> = {
    password: "your master password",
    pin: "your PIN",
    hello: "Windows Hello",
    fingerprint: "your fingerprint",
    recovery_code: "the recovery code",
    usb_key: "your USB key",
  };

  /** A plain sentence for an event, with its icon and colour. */
  export function describe(e: ActivityEvent): { parts: Part[]; detail: string[]; icon: IconName; tone: Tone } {
    const where = e.site ? [t(" on "), b(e.site, "")] : [];
    const n = e.repeats;
    const detail: string[] = [];
    let parts: Part[];
    let icon: IconName = "activity";
    let tone: Tone = "change";
    switch (e.kind) {
      case "browser_filled":
        [icon, tone] = ["globe", "out"];
        parts = [b(e.who, "A browser"), t(" filled "), b(e.what, "a login"), ...where];
        break;
      case "browser_saved":
        [icon, tone] = ["globe", "out"];
        parts = [b(e.who, "A browser"), t(" saved "), b(e.what, "a login"), ...(e.site ? [t(" for "), b(e.site, "")] : [])];
        break;
      case "browser_code_filled":
        [icon, tone] = ["globe", "out"];
        parts = [b(e.who, "A browser"), t(" filled the 2FA code of "), b(e.what, "a login"), ...where];
        break;
      case "browser_code_copied":
        [icon, tone] = ["globe", "out"];
        parts = [t("Copied the 2FA code of "), b(e.what, "a login"), t(" after "), b(e.who, "a browser"), t(" filled it"), ...where];
        break;
      case "browser_card_filled":
        [icon, tone] = ["globe", "out"];
        parts = [b(e.who, "A browser"), t(" filled the card "), b(e.what, "a card"), ...where];
        break;
      case "browser_identity_filled":
        [icon, tone] = ["globe", "out"];
        parts = [b(e.who, "A browser"), t(" filled the identity "), b(e.what, "an identity"), ...where];
        break;
      case "browser_denied":
        [icon, tone] = ["globe", "refused"];
        parts = [b(e.who, "A browser"), t(" wasn't allowed to fill "), b(e.what, "a login"), ...where];
        break;
      case "browser_timed_out":
        [icon, tone] = ["globe", "refused"];
        parts = [b(e.who, "A browser"), t(" asked for "), b(e.what, "a login"), ...where, t(". Nobody answered.")];
        break;
      case "browser_locked":
        [icon, tone] = ["globe", "refused"];
        parts = [t(n > 1 ? `A browser asked for a login ${n} times while HideOS was locked` : "A browser asked for a login while HideOS was locked")];
        break;
      case "passkey_created":
        [icon, tone] = ["key-round", "out"];
        parts = [b(e.who, "A browser"), t(" saved the passkey "), b(e.what, "a passkey"), ...(e.site ? [t(" for "), b(e.site, "")] : [])];
        break;
      case "passkey_used":
        [icon, tone] = ["key-round", "out"];
        parts = [b(e.who, "A browser"), t(" signed in with "), b(e.what, "a passkey"), ...where];
        break;
      case "cli_read":
        [icon, tone] = ["terminal", "out"];
        parts = [...program(e.who), t(" read "), b(e.what, "a secret")];
        if (e.count && e.count > 1) detail.push(plural(e.count, "value"));
        if (e.approval === "session") detail.push("allowed until locked");
        if (e.approval === "remembered") detail.push("allowed earlier until locked");
        break;
      case "cli_denied":
        [icon, tone] = ["terminal", "refused"];
        parts = [...program(e.who), t(" wasn't allowed to read "), b(e.what, "a secret")];
        break;
      case "cli_timed_out":
        [icon, tone] = ["terminal", "refused"];
        parts = [...program(e.who), t(" asked for "), b(e.what, "a secret"), t(". Nobody answered.")];
        break;
      case "ssh_signed":
        [icon, tone] = ["terminal-square", "out"];
        parts = [...program(e.who), t(" signed in with "), b(e.what, "an SSH key")];
        if (e.approval === "session") detail.push("allowed until locked");
        if (e.approval === "remembered") detail.push("allowed earlier until locked");
        break;
      case "ssh_denied":
        [icon, tone] = ["terminal-square", "refused"];
        parts = [...program(e.who), t(" wasn't allowed to sign in with "), b(e.what, "an SSH key")];
        break;
      case "ssh_timed_out":
        [icon, tone] = ["terminal-square", "refused"];
        parts = [...program(e.who), t(" asked to sign in with "), b(e.what, "an SSH key"), t(". Nobody answered.")];
        break;
      case "autofill_offered":
        [icon, tone] = ["smartphone", "out"];
        parts = [
          t("Autofill offered "),
          e.what ? b(e.what, "") : t(plural(e.count ?? 0, "login")),
          t(" to "),
          b(e.site ?? e.who, "an app"),
        ];
        break;
      case "autofill_filled":
        [icon, tone] = ["smartphone", "out"];
        parts = [t("Autofill filled "), b(e.what, "a login"), t(e.site ? " on " : " in "), b(e.site ?? e.who, "an app")];
        break;
      case "autofill_saved":
        [icon, tone] = ["smartphone", "out"];
        parts = [t("Autofill saved "), b(e.what, "a login"), t(" from "), b(e.who, "an app")];
        break;
      case "synced": {
        [icon, tone] = ["refresh", "sync"];
        parts = [t("Synced with "), b(e.who, "a device")];
        const s = e.sync;
        if (s?.received) detail.push(`${plural(s.received, "change")} in`);
        if (s?.sent) detail.push(`${plural(s.sent, "change")} out`);
        if (s?.removed) detail.push(`${plural(s.removed, "entry", "entries")} removed`);
        break;
      }
      case "export_backup":
        [icon, tone] = ["download", "out"];
        parts = [t("Saved an encrypted backup of "), b(plural(e.count ?? 0, "entry", "entries"), "")];
        break;
      case "export_plain":
        [icon, tone] = ["download", "out"];
        parts = [t("Exported "), b(plural(e.count ?? 0, "login"), ""), t(" in plain text"), ...(e.what ? [t(" for "), b(e.what, "")] : [])];
        break;
      case "unlocked":
        [icon, tone] = [e.method === "usb_key" ? "usb" : "lock", "unlock"];
        parts = [t("Unlocked with "), t(METHOD[e.method ?? "password"])];
        break;
      case "wrong_password":
        [icon, tone] = ["alert", "bad"];
        parts = [n > 1 ? b(`${n} wrong master passwords`, "") : t("Wrong master password")];
        break;
      case "wrong_pin":
        [icon, tone] = ["alert", "bad"];
        parts = [n > 1 ? b(`${n} wrong PINs`, "") : t("Wrong PIN")];
        break;
      case "auto_locked":
        [icon, tone] = ["clock", "unlock"];
        parts = [t("Locked after sitting idle")];
        break;
      case "usb_key_removed":
        [icon, tone] = ["usb", "unlock"];
        parts = [t("Locked when the USB key was unplugged")];
        break;
      case "password_changed":
        [icon, tone] = ["key", "change"];
        parts = [t("Master password changed")];
        break;
      case "pin_on":
      case "pin_off":
        icon = "key";
        parts = [t(`PIN unlock turned ${e.kind === "pin_on" ? "on" : "off"}`)];
        break;
      case "hello_on":
      case "hello_off":
        icon = "fingerprint";
        parts = [t(`Windows Hello unlock turned ${e.kind === "hello_on" ? "on" : "off"}`)];
        break;
      case "fingerprint_on":
      case "fingerprint_off":
        icon = "fingerprint";
        parts = [t(`Fingerprint unlock turned ${e.kind === "fingerprint_on" ? "on" : "off"}`)];
        break;
      case "usb_key_on":
      case "usb_key_off":
        icon = "usb";
        parts = [t(`USB key unlock turned ${e.kind === "usb_key_on" ? "on" : "off"}`)];
        break;
      case "browser_paired":
        icon = "globe";
        parts = [t("Paired "), b(e.who, "a browser")];
        break;
      case "browser_removed":
        icon = "globe";
        parts = [t("Removed "), b(e.who, "a paired browser")];
        break;
      case "device_paired":
        [icon, tone] = ["monitor", "sync"];
        parts = [t("Paired with "), b(e.who, "a device")];
        if (e.count) detail.push(`${plural(e.count, "entry", "entries")} received`);
        break;
      case "device_removed":
        [icon, tone] = ["monitor", "sync"];
        parts = [t("Removed "), b(e.who, "a paired device")];
        break;
      case "log_cleared":
        icon = "trash";
        parts = [t("Activity log cleared")];
        break;
      case "recovery_on":
        icon = "key-round";
        parts = [t("Recovery code set up")];
        break;
      case "recovery_off":
        icon = "key-round";
        parts = [t("Recovery code turned off")];
        break;
      case "key_file_on":
      case "key_file_off":
        icon = "file-lock";
        parts = [t(e.kind === "key_file_on" ? "Key file added" : "Key file removed")];
        break;
      case "file_encrypted":
        icon = "file-lock";
        parts = [t("Encrypted "), b(e.what, "a file")];
        break;
      case "file_decrypted":
        [icon, tone] = ["file-lock", "out"];
        parts = [t("Decrypted "), b(e.what, "a file")];
        break;
      case "log_unreadable":
        [icon, tone] = ["alert", "bad"];
        parts = [t("The activity log couldn't be read, so a new one was started")];
        detail.push("it may have been changed outside HideOS");
        break;
      default:
        parts = [t(e.kind)];
    }
    // Failures and locked requests say their count in the sentence.
    if (n > 1 && !["wrong_password", "wrong_pin", "browser_locked"].includes(e.kind)) detail.push(`${n} times`);
    return { parts, detail, icon, tone };
  }
</script>

<script lang="ts">
  import { onMount } from "svelte";
  import { api, ApiError } from "$lib/api";
  import { platform } from "$lib/platform.svelte";
  import { toast } from "$lib/toast.svelte";
  import Icon from "./Icon.svelte";
  import Modal from "./Modal.svelte";

  let { onError }: { onError: (e: unknown) => void } = $props();

  let events = $state<ActivityEvent[]>([]);
  let loaded = $state(false);
  let group = $state("all");
  let text = $state("");
  let clearing = $state(false);
  let clearPw = $state("");
  let clearError = $state<string | null>(null);
  let clearBusy = $state(false);

  const filtered = $derived(group !== "all" || text.trim() !== "");

  let seq = 0;
  async function load() {
    const mine = ++seq;
    try {
      const kinds = GROUPS.find((g) => g.id === group)?.kinds ?? [];
      const list = await api.activityList({ kinds, text: text.trim() || null });
      if (mine !== seq) return;
      events = list;
      loaded = true;
    } catch (e) {
      onError(e);
    }
  }

  // Filtering runs in the backend; typing waits for a pause.
  let typing: ReturnType<typeof setTimeout> | undefined;
  function onType() {
    clearTimeout(typing);
    typing = setTimeout(load, 200);
  }
  function pick(id: string) {
    group = id;
    load();
  }

  const dayKey = (d: Date) => `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
  function dayLabel(d: Date) {
    const today = new Date();
    const yesterday = new Date(today.getFullYear(), today.getMonth(), today.getDate() - 1);
    if (dayKey(d) === dayKey(today)) return "Today";
    if (dayKey(d) === dayKey(yesterday)) return "Yesterday";
    return d.toLocaleDateString(undefined, {
      weekday: "long",
      day: "numeric",
      month: "long",
      year: d.getFullYear() === today.getFullYear() ? undefined : "numeric",
    });
  }
  const time = (d: Date) => d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

  const days = $derived.by(() => {
    const out: { key: string; label: string; items: { e: ActivityEvent; d: Date }[] }[] = [];
    for (const e of events) {
      const d = new Date(e.at);
      const key = dayKey(d);
      if (out.at(-1)?.key !== key) out.push({ key, label: dayLabel(d), items: [] });
      out.at(-1)!.items.push({ e, d });
    }
    return out;
  });

  async function clearLog(ev: SubmitEvent) {
    ev.preventDefault();
    clearBusy = true;
    clearError = null;
    try {
      await api.activityClear(clearPw);
      clearing = false;
      clearPw = "";
      toast("Activity log cleared");
      await load();
    } catch (e) {
      if (e instanceof ApiError && e.kind === "wrongPassword") clearError = "That's not the master password.";
      else if (e instanceof ApiError && e.kind !== "locked") clearError = e.message;
      else {
        clearing = false;
        onError(e);
      }
    } finally {
      clearBusy = false;
    }
  }

  onMount(() => {
    load();
    // Browsers and programs keep asking while this is open.
    const onFocus = () => load();
    window.addEventListener("focus", onFocus);
    return () => {
      clearTimeout(typing);
      window.removeEventListener("focus", onFocus);
    };
  });
</script>

<div class="activity">
  <section class="glass head">
    <span class="tile raised round xl"><Icon name="activity" size={18} /></span>
    <div class="head-text">
      <h2 class="card-title">Activity</h2>
      <p class="card-hint">
        When a secret left HideOS for a browser, a program{platform.mobile ? ", autofill" : ""} or another device, and when
        it was unlocked. Kept on this device only, encrypted.
      </p>
    </div>
    <button class="btn small" onclick={() => ((clearing = true), (clearError = null))} disabled={!loaded}>
      <Icon name="trash" size={13} /> Clear
    </button>
  </section>

  <div class="filters">
    <div class="pill-tabs" role="tablist" aria-label="Show">
      {#each GROUPS as g (g.id)}
        <button class="pill-tab" class:active={group === g.id} role="tab" aria-selected={group === g.id} onclick={() => pick(g.id)}>
          {g.label}
        </button>
      {/each}
    </div>
    <label class="search glass">
      <Icon name="search" size={15} />
      <input bind:value={text} oninput={onType} placeholder="Filter by app, site or entry" spellcheck="false" aria-label="Filter activity" />
      {#if text}
        <button class="icon-btn" onclick={() => ((text = ""), load())} aria-label="Clear filter"><Icon name="x" size={14} /></button>
      {/if}
    </label>
  </div>

  {#if !loaded}
    <!-- Loading is quick; nothing flashes. -->
  {:else if days.length}
    {#each days as day (day.key)}
      <section class="day">
        <h3>{day.label}</h3>
        <ul class="glass rows">
          {#each day.items as { e, d }, i (i)}
            {@const x = describe(e)}
            <li class="row">
              <span class="tile round sm {x.tone}"><Icon name={x.icon} size={14} /></span>
              <span class="text">
                <span class="sentence">
                  {#each x.parts as p, j (j)}{#if p.strong}<strong title={p.title}>{p.text}</strong>{:else if p.muted}<span class="muted" title={p.title}>{p.text}</span>{:else}{p.text}{/if}{/each}
                </span>
                {#if x.detail.length}<span class="detail">{x.detail.join(" · ")}</span>{/if}
              </span>
              <time datetime={e.at} title={d.toLocaleString()}>{time(d)}</time>
            </li>
          {/each}
        </ul>
      </section>
    {/each}
  {:else}
    <section class="glass empty">
      <span class="tile raised round xl"><Icon name="activity" size={20} /></span>
      {#if filtered}
        <p class="empty-title">Nothing matches</p>
        <p>Try another filter, or clear the search.</p>
      {:else}
        <p class="empty-title">Nothing yet</p>
        <p>
          Each time a browser, a program{platform.mobile ? ", autofill" : ""} or a synced device gets a secret from HideOS, it
          shows up here, along with exports, unlocks and wrong passwords or PINs. Secrets themselves are never written down.
        </p>
      {/if}
    </section>
  {/if}
</div>

{#if clearing}
  <Modal title="Clear the activity log?" onClose={() => (clearing = false)} width={420}>
    <form id="clear-activity" class="clear-form" onsubmit={clearLog}>
      <p>Everything listed here is deleted. The new log starts with a note that it was cleared.</p>
      <!-- svelte-ignore a11y_autofocus -->
      <input
        class="input mono"
        type="password"
        bind:value={clearPw}
        placeholder="Your master password"
        autocomplete="current-password"
        autofocus
      />
      {#if clearError}<p class="error-text">{clearError}</p>{/if}
    </form>
    {#snippet footer()}
      <button class="btn" onclick={() => (clearing = false)}>Cancel</button>
      <button class="btn danger solid" type="submit" form="clear-activity" disabled={!clearPw || clearBusy}>
        {clearBusy ? "Clearing…" : "Clear log"}
      </button>
    {/snippet}
  </Modal>
{/if}

<style>
  .activity {
    display: grid;
    grid-template-columns: minmax(0, 1fr);
    gap: 16px;
  }
  .head {
    display: flex;
    align-items: center;
    gap: 16px;
    padding: 20px 22px;
  }
  .head-text {
    flex: 1;
    min-width: 0;
  }
  .head-text .card-hint {
    max-width: 620px;
  }

  .filters {
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }
  .filters .pill-tabs {
    flex: 1 1 auto;
    min-width: 0;
  }
  .search {
    display: flex;
    align-items: center;
    gap: 8px;
    width: 280px;
    height: 36px;
    padding: 0 6px 0 12px;
    border-radius: var(--radius-pill);
    color: var(--muted);
  }
  .search input {
    flex: 1;
    min-width: 0;
    border: 0;
    background: none;
    outline: none;
    color: var(--text);
  }
  .search:focus-within {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px var(--ring);
  }

  .day {
    display: grid;
    gap: 8px;
  }
  h3 {
    margin: 4px 4px 0;
    color: var(--text-2);
    font-size: 12.5px;
    font-weight: 650;
  }
  .rows {
    margin: 0;
    padding: 4px 0;
    list-style: none;
    overflow: hidden;
  }
  .row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 8px 16px;
  }
  .row + .row {
    border-top: 1px solid color-mix(in srgb, var(--border) 60%, transparent);
  }
  .tile.out {
    --c: var(--accent);
  }
  .tile.refused {
    --c: var(--warn);
  }
  .tile.unlock {
    --c: var(--ok);
  }
  .tile.bad {
    --c: var(--danger);
  }
  .tile.sync {
    --c: var(--kind-token);
  }
  .tile.change {
    --c: var(--kind-note);
  }
  .text {
    flex: 1;
    min-width: 0;
    display: grid;
    gap: 1px;
  }
  .sentence {
    color: var(--text-2);
    font-size: 13.5px;
    line-height: 1.4;
    overflow-wrap: anywhere;
  }
  .sentence strong {
    color: var(--text);
    font-weight: 600;
  }
  .sentence .muted {
    color: var(--muted);
    font-size: 12.5px;
  }
  .detail {
    color: var(--muted);
    font-size: 12px;
  }
  time {
    flex: none;
    color: var(--muted);
    font-size: 12px;
    font-variant-numeric: tabular-nums;
  }

  .empty {
    display: grid;
    justify-items: center;
    gap: 4px;
    padding: 48px 24px;
    text-align: center;
    color: var(--muted);
  }
  .empty p {
    margin: 2px 0;
    max-width: 460px;
  }
  .empty-title {
    margin-top: 10px !important;
    color: var(--text);
    font-weight: 650;
  }

  .clear-form {
    display: grid;
    gap: 12px;
  }
  .clear-form p {
    margin: 0;
    color: var(--text-2);
  }
  .clear-form .error-text {
    color: var(--danger);
  }

  /* Phones: the filters scroll sideways, the search takes the full width. */
  @media (max-width: 719.98px) {
    .activity {
      gap: 12px;
    }
    .head {
      flex-wrap: wrap;
      gap: 12px 14px;
      padding: 16px;
    }
    .head-text {
      flex-basis: calc(100% - 60px);
    }
    .filters {
      gap: 10px;
    }
    .filters .pill-tabs {
      flex: 1 1 100%;
      flex-wrap: nowrap;
      overflow-x: auto;
      margin: 0 -16px;
      padding: 0 16px;
      scrollbar-width: none;
    }
    .filters .pill-tabs::-webkit-scrollbar {
      display: none;
    }
    .pill-tab {
      flex: none;
    }
    .search {
      width: 100%;
      height: 42px;
    }
    .row {
      align-items: flex-start;
      min-height: 48px;
      padding: 10px 14px;
    }
    .row time {
      padding-top: 2px;
    }
  }
</style>
