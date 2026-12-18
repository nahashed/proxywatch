#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo 'Usage (GNU/Linux): deploy/package.sh INPUT_DIR NEW_OUTPUT_DIR [PREPARED_LICENSE_DIR]' >&2
    echo 'Expected Linux x86_64, aarch64, armv7 and mipsel, Android ARM64 and both macOS binaries' >&2
    echo 'Generate notices offline with Cargo, or pass a prepared collect-licenses output directory.' >&2
    exit 2
fi

source_root=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
input=$(cd -- "$1" && pwd -P)
version=$(awk '/^\[package\]$/ { package=1; next } /^\[/ { package=0 } package && /^version = "/ { print $3; exit }' "$source_root/Cargo.toml")
version=${version//\"/}
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a stable Cargo package version' >&2; exit 1; }
# Release archives are also built from exported trees without Git metadata.
changelog_versions() {
    sed -nE 's|^## \[([0-9]+\.[0-9]+\.[0-9]+)\]\(https://github\.com/nahashed/proxywatch/releases/tag/v\1\)$|\1|p' "$1"
}
history=$(changelog_versions "$source_root/CHANGELOG.md")
if [[ $history != "$(changelog_versions "$source_root/CHANGELOG.ru.md")" ||
      $(head -n 1 <<<"$history") != "$version" || $(tail -n 1 <<<"$history") != 0.1.0 ]] ||
    ! sort -VruC <<<"$history"; then
    echo "Expected matching changelogs from $version back to 0.1.0 in descending order" >&2
    exit 1
fi
if [[ -e $source_root/.git ]]; then
    tags=$(git -C "$source_root" tag --list 'v[0-9]*')
    while read -r tag; do
        if [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] && ! grep -Fqx "${tag#v}" <<<"$history"; then
            echo "Missing changelog entry for $tag" >&2
            exit 1
        fi
    done <<<"$tags"
fi
targets=(x86_64 aarch64 armv7 mipsel aarch64-linux-android aarch64-apple-darwin x86_64-apple-darwin)
for arch in "${targets[@]}"; do
    [[ -s $input/proxywatch-$arch ]] || { echo "Missing input: proxywatch-$arch" >&2; exit 1; }
done

# Check Linux architectures without executing the release binaries on the build host.
command -v readelf >/dev/null || { echo 'Install binutils to verify Linux binaries' >&2; exit 1; }
for arch in x86_64 aarch64 armv7; do
    case "$arch" in
        x86_64) machine='Advanced Micro Devices X86-64' ;;
        aarch64) machine='AArch64' ;;
        armv7) machine='ARM' ;;
    esac
    if ! LC_ALL=C readelf -WhldA "$input/proxywatch-$arch" | awk -v machine="$machine" '
        $1 == "Class:" { bits = $2 == (machine == "ARM" ? "ELF32" : "ELF64") }
        $1 == "Data:" && /little endian/ { little = 1 }
        $1 == "Flags:" && /hard-float ABI/ { hard_float = 1 }
        $1 == "Tag_CPU_arch:" && $2 == "v7" { armv7 = 1 }
        $1 == "Machine:" { cpu = substr($0, index($0, $2)) == machine }
        $1 == "Type:" && $2 == "DYN" { dynamic = 1 }
        $2 == "(FLAGS_1)" && /PIE/ { pie = 1 }
        $1 == "INTERP" || $2 == "(NEEDED)" { shared = 1 }
        END {
            arch = cpu && bits && little && (machine != "ARM" || (armv7 && hard_float))
            exit !(arch && dynamic && pie && !shared)
        }
    '; then
        echo "Expected a static PIE Linux binary for $arch built with musl" >&2
        exit 1
    fi
done

# Entware needs a static, little-endian, soft-float MIPS32r2 executable.
if ! LC_ALL=C readelf -WhldA "$input/proxywatch-mipsel" | awk '
    $1 == "Class:" && $2 == "ELF32" { bits = 1 }
    $1 == "Data:" && /little endian/ { little = 1 }
    $1 == "Machine:" && $2 == "MIPS" { mips = 1 }
    $1 == "Type:" && $2 == "EXEC" { executable = 1 }
    $1 == "Flags:" && /o32/ && /mips32r2/ { abi = 1 }
    $1 == "FP" && $2 == "ABI:" && /Soft float/ { soft = 1 }
    $1 == "INTERP" || $2 == "(NEEDED)" { shared = 1 }
    END { exit !(bits && little && mips && executable && abi && soft && !shared) }
'; then
    echo 'Expected a static MIPS32r2 little-endian soft-float executable' >&2
    exit 1
fi

# Stage beside the destination so an interrupted build never exposes a partial release.
parent=$(cd -- "$(dirname -- "$2")" && pwd -P)
destination=$parent/$(basename -- "$2")
[[ ! -e $destination && ! -L $destination ]] || { echo 'Output already exists' >&2; exit 1; }
stage=$(mktemp -d -- "$parent/.proxywatch-package.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
if [[ $# == 3 ]]; then
    notices=$(cd -- "$3" && pwd -P)
else
    notices=$stage/notices
    cargo run --quiet --locked --offline --manifest-path "$source_root/tools/Cargo.toml" --bin collect-licenses -- "$notices"
fi
[[ -s $notices/index.json && -s $notices/cargo-inputs.sha256 && -s $notices/SHA256SUMS ]] ||
    { echo 'Missing prepared dependency license index or checksums' >&2; exit 1; }
(cd -- "$source_root" && sha256sum --strict --status -c "$notices/cargo-inputs.sha256") ||
    { echo 'Regenerate dependency notices for the current Cargo inputs' >&2; exit 1; }
(cd -- "$notices" && sha256sum --strict --status -c SHA256SUMS) ||
    { echo 'Dependency license checksum mismatch' >&2; exit 1; }
grep -Fq '"armv7-unknown-linux-musleabihf"' "$notices/index.json" ||
    { echo 'Regenerate dependency notices with ARMv7 support' >&2; exit 1; }
grep -Fq '"mipsel-unknown-linux-musl"' "$notices/index.json" ||
    { echo 'Regenerate dependency notices with MIPS support' >&2; exit 1; }
# Copy only the collector's listed notices, even if someone placed an unrelated
# file alongside a prepared bundle.
mkdir -- "$stage/THIRD-PARTY-LICENSES"
while read -r digest path; do
    [[ $digest =~ ^[0-9a-f]{64}$ && $path != /* && /$path/ != */../* ]]
    install -D -m 644 -- "$notices/$path" "$stage/THIRD-PARTY-LICENSES/$path"
done < "$notices/SHA256SUMS"
install -m 644 -- "$notices/SHA256SUMS" "$stage/THIRD-PARTY-LICENSES/"
mkdir -- "$stage/assets"
install -m 755 "$source_root/install.sh" "$stage/assets/install.sh"
for arch in "${targets[@]}"; do
    case "$arch" in
        aarch64-linux-android) platform=android-aarch64 ;;
        *-apple-darwin) platform=macos-${arch%-apple-darwin} ;;
        *) platform=linux-$arch ;;
    esac
    name=proxywatch-$version-$platform
    mkdir -- "$stage/$name"
    if [[ $platform == linux-mipsel ]]; then
        install -Dm755 -t "$stage/$name/deploy/entware" "$source_root"/deploy/entware/{S95proxywatch,run,notify,95-proxywatch.sh}
    elif [[ $platform == linux-* ]]; then
        mkdir -p -- "$stage/$name/deploy/system"
        install -m 644 "$source_root"/deploy/{proxywatch.service,proxywatch-http.socket,proxywatch-socks.socket} "$stage/$name/deploy/"
        install -m 644 "$source_root/deploy/system/proxywatch.service" "$stage/$name/deploy/system/"
        install -D -m 755 "$source_root/deploy/openwrt/proxywatch" "$stage/$name/deploy/openwrt/proxywatch"
    fi
    install -m 755 "$input/proxywatch-$arch" "$stage/$name/proxywatch"
    install -m 644 "$source_root"/{LICENSE,README.md,README.ru.md,CHANGELOG.md,CHANGELOG.ru.md} "$stage/$name/"
    install -Dm644 -t "$stage/$name/docs" "$source_root"/docs/{*.md,menu.png,menu.ru.png}
    cp -R -- "$stage/THIRD-PARTY-LICENSES" "$stage/$name/"
    tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
        -C "$stage" -cf - "$name" | gzip -n >"$stage/assets/$name.tar.gz"
done
(cd -- "$stage/assets" && sha256sum -- install.sh *.tar.gz > SHA256SUMS)
mv -T --no-clobber -- "$stage/assets" "$destination"
[[ ! -e $stage/assets ]]
