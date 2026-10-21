<script lang="ts">
  import { api, ApiError, type IconName, type PasswordCsvExport, type PasswordCsvFormat } from "$lib/api";
  import { toast } from "$lib/toast.svelte";
  import Icon from "../Icon.svelte";
  import { platform } from "$lib/platform.svelte";

  /**
   * Moving logins to and from Google Password Manager and Apple Passwords.
   * Neither has an API for other apps, so it's their CSV files both ways:
   * import goes through the usual ImportDialog (`onImport`), export writes a
   * CSV in their layout and offers to delete it afterwards.
   */
  let { onError, onImport }: { onError: (e: unknown) => void; onImport: () => void } = $props();

  interface Service {
    id: PasswordCsvFormat;
    name: string;
    app: string;
    icon: IconName;
    /** Where to get a file for HideOS. */
    getFile: string[];
    /** Where to import HideOS's file on their side. */
    sendFile: string[];
    /** What to expect before exporting. */
    caveat: string;
  }

  const SERVICES: Service[] = [
    {
      id: "google",
      name: "Google Password Manager",
      app: "Google",
      icon: "globe",
      getFile: [
        "passwords.google.com → Settings → Export passwords → Export.",
        "Or in Chrome: ⋮ → Passwords and autofill → Google Password Manager → Settings → Export passwords.",
      ],
      sendFile: [
        "Go to passwords.google.com → Settings → Import passwords → Select file, and pick this file.",
        "Google imports up to 3,000 passwords at a time.",
      ],
      caveat:
        "Only logins go in, one row per website. 2FA secrets stay in HideOS: Google's file has no place for them.",
    },
    {
      id: "apple",
      name: "Apple Passwords (iCloud Keychain)",
      app: "Apple",
      icon: "smartphone",
      getFile: [
        "On a Mac: Passwords app → File → Export All Passwords to File.",
        `On iPhone or iPad (iOS 18.2 or later): Settings → Apps → Safari → Export → Passwords, then send the file to this ${platform.mobile ? "phone" : "PC"}.`,
        "On Windows: iCloud Passwords → select the accounts → Export Passwords.",
      ],
      sendFile: [
        "On a Mac: Passwords app → File → Import Passwords from File → Choose File.",
        "On Windows: iCloud Passwords → Add (+) → Import Passwords → Choose File.",
        "They sync to your iPhone and iPad through iCloud.",
      ],
      caveat: "Only logins go in, one row per website, with their 2FA codes.",
    },
  ];

  /** The row whose export panel is open. */
  let open = $state<PasswordCsvFormat | null>(null);
  let busy = $state(false);
  let exported = $state<{ format: PasswordCsvFormat; file: PasswordCsvExport } | null>(null);
  let deleted = $state(false);
  let password = $state("");
  let pwError = $state<string | null>(null);

  const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

  function fail(err: unknown) {
    if (err instanceof ApiError && err.kind === "locked") onError(err);
    else toast((err as Error).message, "error");
  }

  function toggle(id: PasswordCsvFormat) {
    if (busy) return;
    open = open === id ? null : id;
    password = "";
    pwError = null;
    if (exported?.format !== open) {
      exported = null;
      deleted = false;
    }
  }

  async function exportTo(service: Service) {
    if (!password) return;
    busy = true;
    pwError = null;
    try {
      const file = await api.exportPasswordCsv(service.id, password);
      password = "";
      if (!file) return;
      exported = { format: service.id, file };
      deleted = false;
      toast(`Saved ${file.name}`);
    } catch (err) {
      if (err instanceof ApiError && err.kind === "wrongPassword") pwError = "That's not your master password.";
      else fail(err);
    } finally {
      busy = false;
    }
  }

  async function shred() {
    if (!exported) return;
    try {
      await api.shredPasswordCsv();
      deleted = true;
      toast(`Deleted ${exported.file.name}`);
    } catch (err) {
      fail(err);
    }
  }

  function done() {
    open = null;
    exported = null;
    deleted = false;
  }
</script>

<section class="glass card">
  <header>
    <h3 class="card-title">Apple & Google passwords</h3>
    <p class="card-hint">
      Neither lets other apps sync with it, so logins move as a CSV file: export from one app, import into the other.
    </p>
  </header>

  <div class="rows">
    {#each SERVICES as s (s.id)}
      <div class="setting">
        <span class="tile raised round"><Icon name={s.icon} size={16} /></span>
        <span class="setting-text">
          <strong>{s.name}</strong>
          <span>To bring logins here, export them from {s.app} first, then choose Import…</span>
        </span>
        <div class="buttons">
          <button class="btn small pill" type="button" onclick={onImport}>Import…</button>
          <button
            class="btn small pill"
            type="button"
            aria-expanded={open === s.id}
            aria-controls="password-sync-{s.id}"
            onclick={() => toggle(s.id)}
          >
            Export…
          </button>
        </div>
      </div>

      <details class="howto">
        <summary>Where's export in {s.app}?</summary>
        <ul>
          {#each s.getFile as step, i (i)}<li>{step}</li>{/each}
        </ul>
      </details>

      {#if open === s.id}
        <div class="panel" id="password-sync-{s.id}">
          {#if exported?.format === s.id}
            {@const st = exported.file.stats}
            <div class="saved">
              <Icon name="check" size={16} />
              <span>
                Saved <strong class="mono" title={exported.file.path}>{exported.file.name}</strong> with {plural(st.logins, "login")}.
              </span>
            </div>
            <p class="label">Now import it in {s.app}:</p>
            <ul>
              {#each s.sendFile as step, i (i)}<li>{step}</li>{/each}
            </ul>
            {#if st.withoutUrl || st.totpLeftOut || st.fieldsLeftOut || st.notLogins}
              <ul class="notes">
                {#if st.withoutUrl}
                  <li>{plural(st.withoutUrl, "login")} without a website {st.withoutUrl === 1 ? "is" : "are"} in the file, but {s.app} may skip {st.withoutUrl === 1 ? "it" : "them"}.</li>
                {/if}
                {#if st.totpLeftOut}<li>{plural(st.totpLeftOut, "2FA secret")} stayed in HideOS.</li>{/if}
                {#if st.fieldsLeftOut}<li>Extra fields on {plural(st.fieldsLeftOut, "login")} stayed in HideOS.</li>{/if}
                {#if st.notLogins}
                  <li>{plural(st.notLogins, "entry", "entries")} that aren't logins (API keys, tokens, notes) stayed in HideOS.</li>
                {/if}
              </ul>
            {/if}
            <div class="warn-card">
              <Icon name="alert" size={16} />
              <span>Once {s.app} has imported it, delete the file: it holds your passwords in plain text.</span>
              {#if deleted}
                <span class="chip"><Icon name="check" size={11} /> Deleted</span>
              {:else}
                <button class="btn small danger" type="button" onclick={shred}>Delete the exported file</button>
              {/if}
            </div>
            <div class="row-buttons">
              <button class="btn small" type="button" onclick={done}>Done</button>
            </div>
          {:else}
            <p class="risk">
              <Icon name="alert" size={14} />
              <span>
                The file holds your passwords unencrypted and exactly as stored, so don't open it in a spreadsheet app (values starting
                with = + - or @ can run as formulas) and delete it as soon as {s.app} has imported it.
              </span>
            </p>
            <p class="hint">{s.caveat} Logins without a website are included, but {s.app} may skip them.</p>
            <form
              class="confirm"
              onsubmit={(e) => {
                e.preventDefault();
                exportTo(s);
              }}
            >
              <label class="field">
                <span>Master password</span>
                <input
                  class="input mono"
                  type="password"
                  bind:value={password}
                  autocomplete="current-password"
                  placeholder="Confirm it's you"
                  aria-invalid={!!pwError}
                />
              </label>
              {#if pwError}<p class="error-text" role="alert">{pwError}</p>{/if}
              <div class="row-buttons">
                <button class="btn small" type="button" onclick={() => (open = null)} disabled={busy}>Cancel</button>
                <button class="btn small primary" type="submit" disabled={busy || !password}>
                  {busy ? "Saving…" : "Choose where to save"}
                </button>
              </div>
            </form>
          {/if}
        </div>
      {/if}
    {/each}
  </div>
</section>

<style>
  .card {
    padding: 18px 22px 14px;
  }
  header {
    margin-bottom: 6px;
  }
  .rows {
    display: grid;
  }
  /* The how-to and panel sit between rows, so redo app.css's `.setting + .setting` divider. */
  .rows > :global(.setting:not(:first-child)) {
    border-top: 1px solid color-mix(in srgb, var(--border) 70%, transparent);
  }
  .buttons {
    flex: none;
    display: flex;
    gap: 6px;
  }
  .howto {
    margin: -6px 0 10px 50px;
    color: var(--muted);
    font-size: 12.5px;
  }
  .howto summary {
    width: fit-content;
    cursor: pointer;
    color: var(--text-2);
  }
  .howto summary:hover {
    color: var(--text);
  }
  ul {
    margin: 6px 0 0;
    padding-left: 18px;
    display: grid;
    gap: 3px;
  }
  .panel {
    display: grid;
    gap: 10px;
    margin: 0 0 12px 50px;
    padding: 14px;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    background: var(--surface-2);
    color: var(--text-2);
    font-size: 12.5px;
  }
  .panel ul {
    margin: 0;
  }
  .label,
  .hint,
  .risk {
    margin: 0;
  }
  .label {
    color: var(--text);
    font-weight: 600;
  }
  .hint,
  .notes {
    color: var(--muted);
  }
  .risk {
    display: flex;
    gap: 8px;
    color: var(--warn);
  }
  .risk :global(svg) {
    flex: none;
    margin-top: 2px;
  }
  .saved {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--text);
    font-size: 13px;
  }
  .saved :global(svg) {
    color: var(--ok);
  }
  .warn-card {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 10px 12px;
    border-radius: var(--radius);
    background: var(--warn-soft);
    color: var(--warn);
  }
  .warn-card > span:not(.chip) {
    flex: 1;
  }
  .confirm {
    display: grid;
    gap: 8px;
  }
  .confirm .error-text {
    margin: 0;
  }
  .row-buttons {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
  }
</style>
