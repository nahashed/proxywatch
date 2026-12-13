#!/usr/bin/env bash
set -euo pipefail

assets=$(cd -- "${1:?usage: tests/install-termux.sh RELEASE_DIR vX.Y.Z XRAY_ZIP}" && pwd -P)
tag=${2:?missing release tag}
xray_zip=${3:?missing official Android ARM64 Xray zip}
xray_zip=$(cd -- "$(dirname -- "$xray_zip")" && pwd -P)/$(basename -- "$xray_zip")
docker run --rm -i --network none --platform linux/arm64 \
    -v "$assets:/release:ro" -v "$xray_zip:/engine.zip:ro" \
    termux/termux-docker:aarch64 bash -se -- "$tag" <<'TERMUX'
set -euo pipefail
tag=$1
[[ $EUID != 0 && $(uname -o) == Android && $(uname -m) == aarch64 ]]
bundle=$HOME/release
mkdir "$bundle"
asset=proxywatch-${tag#v}-android-aarch64.tar.gz
cp /release/SHA256SUMS "/release/$asset" "$bundle/"
setup() { bash /release/install.sh --version "$tag" --from "$bundle" --non-interactive; }
binary=$PREFIX/bin/proxywatch
engine=$PREFIX/lib/proxywatch/xray
settings=$HOME/.config/proxywatch
mkdir -p "$settings"
printf '{"socks_port":17808,"subscription_url":"https://example.test/fixture"}\n' > "$settings/settings.json"
printf 'SQLite format 3\0fixture' > "$settings/state.sqlite3"
original_state=$(sha256sum "$settings/"*)

# Reject a damaged official engine before placing either executable.
printf invalid > "$bundle/Xray-android-arm64-v8a.zip"
if setup > "$HOME/log" 2>&1; then exit 1; fi
grep -q 'Xray archive SHA-256 mismatch' "$HOME/log"
[[ ! -e $binary && ! -e $engine ]]
cp /engine.zip "$bundle/Xray-android-arm64-v8a.zip"
setup
[[ $(command -v pwch) == "$PREFIX/bin/pwch" && $(pwch --version) == "proxywatch ${tag#v}" ]]
[[ $("$engine" version) == 'Xray 26.11.9 '* ]]
[[ ! -e $PREFIX/lib/systemd && ! -e $HOME/.config/systemd ]]
before=$(stat -c '%i %y' "$binary" "$engine" "$PREFIX/bin/pwch")
setup | grep -q 'already installed'
[[ $(stat -c '%i %y' "$binary" "$engine" "$PREFIX/bin/pwch") == "$before" ]]

# Simulate a manual install with a Script Runner launcher using an absolute path.
mkdir -p "$HOME/bin" "$HOME/.local/lib/proxywatch"
mv "$binary" "$HOME/bin/proxywatch"
mv "$engine" "$HOME/.local/lib/proxywatch/xray"
ln -s "$HOME/bin/proxywatch" "$binary"
ln -s "$HOME/bin/proxywatch" "$HOME/bin/pwch"
export PATH="$HOME/bin:$PATH"
rm "$bundle/Xray-android-arm64-v8a.zip"
before=$(stat -c '%i %y' "$HOME/.local/lib/proxywatch/xray")
setup > "$HOME/log"
grep -q 'Updated Proxywatch on disk' "$HOME/log"
[[ ! -L $binary && $HOME/bin/proxywatch -ef $binary && -L $HOME/bin/proxywatch ]]
[[ $("$HOME/bin/proxywatch" --version) == "$(pwch --version)" && ! -e $engine ]]
[[ $(stat -c '%i %y' "$HOME/.local/lib/proxywatch/xray") == "$before" ]]

# Never occupy a dangling alias or overwrite an unrelated launcher.
rm "$HOME/bin/pwch" "$HOME/bin/proxywatch" "$PREFIX/bin/pwch"
cp "$PREFIX/bin/bash" "$HOME/bin/proxywatch"
ln -s "$HOME/missing-command" "$HOME/bin/pwch"
setup > "$HOME/log"
cmp "$HOME/bin/proxywatch" "$PREFIX/bin/bash"
[[ ! -e $PREFIX/bin/pwch && $(readlink "$HOME/bin/pwch") == "$HOME/missing-command" ]]
before=$(stat -c '%i %y' "$binary")
printf corrupt >> "$bundle/$asset"
if setup > "$HOME/log" 2>&1; then exit 1; fi
grep -q 'Archive SHA-256 mismatch' "$HOME/log"
[[ $(stat -c '%i %y' "$binary") == "$before" && $(sha256sum "$settings/"*) == "$original_state" ]]
printf 'PASS Android ARM64 Termux %s\n' "$tag"
TERMUX
