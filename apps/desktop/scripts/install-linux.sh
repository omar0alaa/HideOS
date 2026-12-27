#!/usr/bin/env bash
# Installs the HideOS desktop app (and, unless --app-only, the `hide` CLI)
# for the current user, without sudo.
#
# Build first, from apps/desktop:
#   pnpm tauri build --bundles deb
# then run this from anywhere:
#   apps/desktop/scripts/install-linux.sh
#
# On Arch/Omarchy this writes to ~/.local:
#   bin/hideos-desktop     the app
#   bin/hide               the CLI
#   lib/hideos-desktop/    bundled resources (what Tauri calls the resource dir)
#   share/applications/    the launcher entry
#   share/icons/hicolor/   the icon
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
root=$(cd -- "$here/../../.." && pwd)
prefix=${PREFIX:-$HOME/.local}
app_only=0
[[ ${1:-} == --app-only ]] && app_only=1

bundle_dir="$root/target/release/bundle/deb"
deb=$(ls -1 "$bundle_dir"/HideOS_*.deb "$bundle_dir"/hideos-desktop_*.deb 2>/dev/null | sort -V | tail -1 || true)
if [[ -z $deb ]]; then
  echo "No .deb in $bundle_dir. Build it first:" >&2
  echo "  cd apps/desktop && pnpm tauri build --bundles deb" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# dpkg-deb isn't part of Arch; ar + tar (or bsdtar) read the same package.
(cd "$tmp" && ar x "$deb" && bsdtar xf data.tar.*)

echo "Installing $(basename "$deb") into $prefix"
install -Dm755 "$tmp/usr/bin/hideos-desktop" "$prefix/bin/hideos-desktop"

# Resources: Tauri looks in <exe dir>/../lib/<product name>.
if [[ -d $tmp/usr/lib/HideOS ]]; then
  mkdir -p "$prefix/lib"
  rm -rf "$prefix/lib/HideOS"
  cp -a "$tmp/usr/lib/HideOS" "$prefix/lib/HideOS"
fi

# Icons, at every size the package ships.
if [[ -d $tmp/usr/share/icons ]]; then
  (cd "$tmp/usr/share/icons" && find . -name 'hideos-desktop.png' -print0 |
    while IFS= read -r -d '' icon; do
      install -Dm644 "$icon" "$prefix/share/icons/${icon#./}"
    done)
fi

# Launcher entry, with Exec pinned to where the app actually went (so it also
# works when ~/.local/bin isn't on PATH).
entry="$tmp/usr/share/applications/HideOS.desktop"
[[ -f $entry ]] || entry=$(find "$tmp/usr/share/applications" -name '*.desktop' -print -quit)
if [[ -f $entry ]]; then
  install -Dm644 "$entry" "$prefix/share/applications/HideOS.desktop"
  sed -i -e "s|^Exec=.*|Exec=$prefix/bin/hideos-desktop|" \
    -e "s|^TryExec=.*|TryExec=$prefix/bin/hideos-desktop|" \
    "$prefix/share/applications/HideOS.desktop"
fi

if [[ $app_only -eq 0 ]]; then
  echo "Building the hide CLI (release)…"
  (cd "$root" && cargo install --path crates/hide-cli --root "$prefix" --locked)
fi

command -v update-desktop-database >/dev/null && update-desktop-database "$prefix/share/applications" || true
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q -t "$prefix/share/icons/hicolor" 2>/dev/null || true

echo
echo "Done."
echo "  app: $prefix/bin/hideos-desktop"
[[ $app_only -eq 0 ]] && echo "  cli: $prefix/bin/hide"
echo "  launcher: $prefix/share/applications/HideOS.desktop"
