#!/bin/bash
set -euo pipefail

[[ $(uname -s) == Darwin && $EUID != 0 ]] || { echo 'Run on macOS as a regular user.' >&2; exit 1; }
# The fresh-install case needs a host without a discoverable system Xray.
for system_engine in /opt/homebrew/bin/xray /usr/local/bin/xray; do
    [[ ! -x $system_engine ]] || { echo "Run the fresh-install test on a Mac without $system_engine." >&2; exit 1; }
done
assets=$(cd -- "${1:?usage: tests/install-macos.sh RELEASE_DIR vX.Y.Z XRAY_ZIP}" && pwd -P)
tag=${2:?missing release tag}
xray_zip=${3:?missing official macOS Xray ZIP}
xray_zip=$(cd -- "$(dirname -- "$xray_zip")" && pwd -P)/$(basename -- "$xray_zip")
installer=$(cd -- "$(dirname -- "$0")/.." && pwd -P)/install.sh
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
trap 'echo "macOS installer check failed at line $LINENO" >&2' ERR

export HOME="$tmp/home"
export TMPDIR="$tmp/tmp"
export XDG_CONFIG_HOME="$HOME/.config"
export PATH="$HOME/bin:/usr/bin:/bin:/usr/sbin:/sbin"
unset BASH_ENV ENV ZDOTDIR
mkdir -p "$HOME/bin" "$TMPDIR"
bundle="$tmp/release"
mkdir "$bundle"
cp "$assets/SHA256SUMS" "$assets/"*-macos-*.tar.gz "$bundle/"
if [[ $(/usr/sbin/sysctl -n hw.optional.arm64 2>/dev/null || :) == 1 ]]; then
    architecture=aarch64
    macho_arch=arm64
    other=x86_64
    engine_zip=Xray-macos-arm64-v8a.zip
else
    architecture=x86_64
    macho_arch=x86_64
    other=aarch64
    engine_zip=Xray-macos-64.zip
fi
root="proxywatch-${tag#v}-macos-$architecture"
archive="$root.tar.gz"
binary="$HOME/.local/bin/proxywatch"
alias_path="$HOME/.local/bin/pwch"
engine="$HOME/.local/lib/proxywatch/xray"
settings="$XDG_CONFIG_HOME/proxywatch"

setup() { /bin/bash "$installer" --from "$bundle" --version "$tag" --non-interactive "$@"; }
reject() {
    if setup > "$tmp/log" 2>&1; then
        echo "Unexpected success: $1" >&2
        exit 1
    fi
}
stamp() { /usr/bin/stat -f '%i %m %z' "$@"; }

# A tampered Proxywatch or Xray must be rejected before either command is installed.
cp "$xray_zip" "$bundle/$engine_zip"
printf 'corrupt' >> "$bundle/$archive"
reject 'damaged Proxywatch archive'
[[ ! -e $binary && ! -e $engine ]]
cp "$assets/$archive" "$bundle/$archive"
printf 'corrupt' > "$bundle/$engine_zip"
reject 'damaged Xray archive'
[[ ! -e $binary && ! -e $engine ]]
cp "$xray_zip" "$bundle/$engine_zip"

# Even a valid digest cannot make a binary for another architecture installable.
mkdir -p "$tmp/wrong/$root"
other_root="proxywatch-${tag#v}-macos-$other"
tar -xzOf "$assets/$other_root.tar.gz" "$other_root/proxywatch" > "$tmp/wrong/$root/proxywatch"
tar -czf "$bundle/$archive" -C "$tmp/wrong" "$root/proxywatch"
(cd -- "$bundle" && /usr/bin/shasum -a 256 "$archive" > SHA256SUMS)
reject 'incorrect CPU type'
[[ ! -e $binary && ! -e $engine ]]
cp "$assets/SHA256SUMS" "$assets/$archive" "$bundle/"

# Stage settings and real SQLite data before the installation.
mkdir -p "$settings"
printf '%s\n' '{"subscription_url":"https://example.invalid/test","socks_port":17808}' > "$settings/settings.json"
/usr/bin/sqlite3 "$settings/state.sqlite3" 'CREATE TABLE history(event); INSERT INTO history VALUES (1);'
state=$(/usr/bin/shasum -a 256 "$settings/"*)
setup
[[ $(command -v pwch) -ef $binary && $(command -v proxywatch) -ef $binary ]]
[[ $(pwch --version) == "proxywatch ${tag#v}" && $alias_path -ef $binary ]]
[[ $(/usr/bin/file -b "$binary") == *"$macho_arch"* ]]
[[ $("$engine" version) == 'Xray 26.11.9 '* ]]
[[ $(/usr/bin/shasum -a 256 "$settings/"*) == "$state" ]]
# A same-version run upgrades a managed engine, unless explicitly opted out.
printf '#!/bin/sh\necho Xray 26.7.28\n' > "$engine"
setup --without-xray
[[ $("$engine" version) == 'Xray 26.7.28' ]]
printf corrupt > "$bundle/$engine_zip"
reject 'damaged private engine upgrade'
[[ $("$engine" version) == 'Xray 26.7.28' ]]
cp "$xray_zip" "$bundle/$engine_zip"
setup
[[ $("$engine" version) == 'Xray 26.11.9 '* ]]
[[ $(/usr/bin/shasum -a 256 "$settings/"*) == "$state" ]]
before=$(stamp "$binary" "$engine" "$alias_path")
rm "$bundle/$engine_zip"
setup
if [[ $architecture == aarch64 ]] && /usr/bin/arch -x86_64 /usr/bin/true 2>/dev/null; then
    # The translated shell must reuse the native ARM installation.
    /usr/bin/arch -x86_64 /bin/bash "$installer" --from "$bundle" --version "$tag" --non-interactive
fi
[[ $(stamp "$binary" "$engine" "$alias_path") == "$before" ]]

# A bad update preserves the installed executable as well as saved state.
printf 'corrupt' >> "$bundle/$archive"
reject 'damaged update'
[[ $(stamp "$binary" "$engine" "$alias_path") == "$before" ]]
[[ $(/usr/bin/shasum -a 256 "$settings/"*) == "$state" ]]
cp "$assets/$archive" "$bundle/$archive"

# Keep a user-owned Xray and a shortcut already claimed on PATH (including a dangling one).
mkdir "$tmp/other-home"
export HOME="$tmp/other-home"
export XDG_CONFIG_HOME="$HOME/.config"
export PATH="$HOME/bin:/usr/bin:/bin:/usr/sbin:/sbin"
mkdir -p "$HOME/bin"
ln -s "$engine" "$HOME/bin/xray"
ln -s no-such-command "$HOME/bin/pwch"
setup
[[ ! -e $HOME/.local/lib/proxywatch/xray && ! -L $HOME/.local/bin/pwch ]]
[[ $(readlink "$HOME/bin/pwch") == no-such-command ]]
[[ $(proxywatch --version) == "proxywatch ${tag#v}" ]]
rm "$HOME/bin/pwch"
cp /usr/bin/true "$HOME/bin/pwch"
setup
cmp "$HOME/bin/pwch" /usr/bin/true
[[ ! -e $HOME/.local/bin/pwch ]]

printf 'PASS macOS %s %s\n' "$architecture" "$tag"
