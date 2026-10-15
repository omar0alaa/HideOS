/**
 * Applies the saved theme to <html> before first paint, so the app never
 * flashes the wrong palette on start-up.
 *
 * This has to be a separate file rather than an inline <script>: HideOS ships
 * a strict CSP (`script-src 'self'`) that blocks inline scripts.
 *
 * Keep the storage key, the preset ids and the defaults in sync with
 * `src/lib/theme.svelte.ts`.
 */
(function () {
  try {
    var LIGHT = ["daylight", "mist", "sand", "sage", "rose"];
    var DARK = ["midnight", "ocean", "forest", "plum", "carbon"];
    var light = "daylight";
    var dark = "midnight";
    var mode = "system";

    // Parsing is isolated so an unreadable value still falls through to the
    // defaults below rather than leaving the document untouched.
    try {
      var saved = JSON.parse(localStorage.getItem("hideos.theme"));
      if (saved && typeof saved === "object") {
        if (saved.mode === "light" || saved.mode === "dark" || saved.mode === "system") mode = saved.mode;
        if (LIGHT.indexOf(saved.light) !== -1) light = saved.light;
        if (DARK.indexOf(saved.dark) !== -1) dark = saved.dark;
      }
    } catch (e) {
      /* corrupt value — defaults it is. */
    }

    var isDark =
      mode === "dark" ||
      (mode === "system" && !!window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);

    var root = document.documentElement;
    root.dataset.theme = isDark ? dark : light;
    root.dataset.mode = isDark ? "dark" : "light";
    root.style.colorScheme = isDark ? "dark" : "light";
  } catch (e) {
    /* Anything at all went wrong: leave the CSS defaults in place. */
  }
})();
