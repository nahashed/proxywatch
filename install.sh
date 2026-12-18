#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
user_path=${PATH:-}
platform=linux
if [[ -x /system/bin/linker64 && ${PREFIX:-} == /* && -x $PREFIX/bin/bash ]]; then
    ((EUID != 0)) || { printf 'Run the installer as the Termux app user.\n' >&2; exit 1; }
    platform=android
    export PATH="$PREFIX/bin:/system/bin"
else
    export PATH=/usr/sbin:/usr/bin:/sbin:/bin
    # Some firmware provides uname only through Entware. Trust /opt for
    # discovery only when the installer itself is running under its Bash.
    if [[ $BASH -ef /opt/bin/bash && -x /opt/bin/opkg && -f /opt/etc/entware_release ]]; then
        export PATH=/opt/sbin:/opt/bin:$PATH
    fi
    if [[ $(uname -s) == Darwin ]]; then platform=macos; fi
fi
unset TAR_OPTIONS UNZIP UNZIPOPT

fail() { printf 'Proxywatch: %s\n' "$*" >&2; exit 1; }

usage() {
    printf '%s\n' \
        'Usage: bash install.sh [--version vX.Y.Z] [--from DIRECTORY] [--with-xray|--without-xray] [--non-interactive] [--with-entware-packages]' \
        'Without options, install the latest public stable release for Linux, macOS, or Android ARM64 in Termux.' \
        'For an offline install, provide both the version and the release assets directory.' \
        'Reuse a compatible system Xray or install and update a private copy (--with-xray).' \
        'On Entware MIPS, use --with-entware-packages to allow opkg to install xray-core and daemontools-encore.' \
        'Use --without-xray to manage the engine yourself.' \
        'Use --non-interactive to skip all prompts and the setup wizard.'
}

download() {
    curl -q --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --fail --silent --show-error --location --retry 2 --connect-timeout 15 \
        --max-time 300 --output "$2" "$1"
}

regular_member() {
    local listing
    listing=$(tar -tzvf "$work/archive" -- "$1") || fail "Missing archive member: $1"
    [[ $listing == -* && $listing != *$'\n'* ]] || fail "Expected one regular file: $1"
    tar -xzOf "$work/archive" -- "$1" > "$2"
    [[ -s $2 ]] || fail "Empty archive member: $1"
}

archive_checksum() {
    if [[ $platform == macos ]]; then shasum -a 256; else sha256sum; fi
}

replace_file() {
    if [[ $platform == macos ]]; then mv -fh -- "$1" "$2"; else mv -fT -- "$1" "$2"; fi
}

probe_version() {
    if [[ $platform == entware ]]; then
        /opt/bin/timeout -k 1 4 "$1" "$2"
    elif [[ $platform == macos ]]; then
        /usr/bin/perl -e 'alarm 4; exec @ARGV or exit 1' -- "$1" "$2"
    else
        timeout -k 1 4 "$1" "$2"
    fi
}

name_is_free() {
    local name=$1 remaining="$user_path:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:" directory path
    # Also inspect dangling links, which command -v does not report. Treat only our
    # own links and the installed binary as available when repairing another link.
    case $(type -t -- "$name" || true) in function|alias|builtin|keyword) return 1 ;; esac
    while [[ -n $remaining ]]; do
        directory=${remaining%%:*}
        remaining=${remaining#*:}
        path=${directory:-.}/$name
        if [[ -e $path || -L $path ]]; then
            [[ $path -ef $binary ]] || return 1
        fi
    done
}

link_command() {
    local target=$1 link=$2
    [[ ! -L $link && ! -e $link ]] || return 0
    # Never replace a concurrent installer's file or change a read-only system directory.
    local flags=-sT
    if [[ $platform == macos ]]; then flags=-sh; fi
    if ! ln "$flags" -- "$target" "$link" 2>/dev/null && [[ ! -e $link && ! -L $link ]]; then
        printf 'Could not create %s. Run %s to open Proxywatch.\n' "$link" "$binary"
    fi
}

macos_commands() {
    if name_is_free pwch; then link_command proxywatch "$alias_path"; fi
    if [[ :$user_path: != *:"${binary%/*}":* ]]; then
        local remaining="$user_path:" directory
        while [[ -n $remaining ]]; do
            directory=${remaining%%:*}
            remaining=${remaining#*:}
            [[ $directory == "$HOME"/*/bin || $directory == "$HOME/bin" ]] || continue
            [[ -d $directory && -w $directory ]] && trusted_path "$directory" || continue
            if name_is_free proxywatch; then link_command "$binary" "$directory/proxywatch"; fi
            if name_is_free pwch; then link_command "$binary" "$directory/pwch"; fi
            break
        done
    fi
    local found
    found=$(PATH=$user_path type -P proxywatch) || found=''
    if [[ ! $found -ef $binary ]]; then
        printf 'Run "%s" to open Proxywatch. To use the short commands, add this line to your shell profile:\n' "$binary"
        printf '%s\n' 'export PATH="$HOME/.local/bin:$PATH"'
    fi
}

install_commands() {
    if [[ $platform == macos ]]; then macos_commands; return; fi
    if [[ $platform == android ]]; then
        migrate_termux_launcher
        if name_is_free pwch; then link_command proxywatch "$alias_path"; fi
        return
    fi
    local system_bin=/usr/bin
    if name_is_free proxywatch && trusted_path "$system_bin"; then
        link_command "$binary" "$system_bin/proxywatch"
    fi
    if name_is_free pwch; then
        link_command proxywatch "$alias_path"
        if [[ $alias_path -ef $binary ]] && trusted_path "$system_bin"; then
            link_command "$binary" "$system_bin/pwch"
        fi
    fi
}

# Earlier manual Termux installs kept the executable here. Launchers such as
# Script Runner may still refer to that absolute path after the update.
migrate_termux_launcher() {
    local launcher="$HOME/bin/proxywatch"
    [[ $legacy_launcher == true ]] || return 0
    legacy_stage=$(mktemp -d "$HOME/bin/.proxywatch-launcher.XXXXXXXX")
    ln -s -- "$binary" "$legacy_stage/proxywatch"
    mv -fT -- "$legacy_stage/proxywatch" "$launcher"
    printf 'Updated the existing launcher at %s.\n' "$launcher"
}

is_termux_launcher() {
    local launcher="$HOME/bin/proxywatch" output
    [[ -x $launcher && -f $launcher && ! -L $launcher ]] || return 1
    trusted_path "$launcher" || return 1
    [[ $(od -An -tx1 -N4 "$launcher" | tr -d '[:space:]') == 7f454c46 ]] || return 1
    output=$(timeout -k 1 4 "$launcher" --version 2>/dev/null) || return 1
    [[ $output =~ ^proxywatch[[:space:]]${semver}$ ]]
}

verify_binary() {
    local header elf_machine
    if [[ $platform == macos ]]; then
        header=$(od -An -tx1 -N8 "$1" | tr -d '[:space:]')
        [[ $header == "cffaedfe$machine" ]] || fail "Expected a Mach-O binary for $architecture"
        return
    fi
    header=$(od -An -tx1 -N6 "$1" | tr -d '[:space:]')
    elf_machine=$(od -An -tx1 -j18 -N2 "$1" | tr -d '[:space:]')
    if [[ $architecture == armv7 || $architecture == mipsel ]]; then
        [[ $header == 7f454c460101 && $elf_machine == "$machine" ]] || fail "Expected an ELF32 binary for $architecture"
    else
        [[ $header == 7f454c460201 && $elf_machine == "$machine" ]] || fail "Expected an ELF64 binary for $architecture"
    fi
}

trusted_path() {
    local path=$1 owner mode expected_owner=0 boundary=/
    if [[ $platform == android ]]; then
        expected_owner=$EUID
        case "$path" in
            "$PREFIX"|"$PREFIX"/*) boundary=$PREFIX ;;
            "$HOME"|"$HOME"/*) boundary=$HOME ;;
            *) return 1 ;;
        esac
    fi
    if [[ $platform == macos ]]; then
        [[ $path == "$HOME" || $path == "$HOME"/* ]] || return 1
        expected_owner=$EUID
        boundary=$HOME
    fi
    while [[ $path != / ]]; do
        [[ ! -L $path ]] || return 1
        if [[ $platform == macos ]]; then
            read -r owner mode < <(stat -f '%u %Lp' -- "$path") || return 1
        else
            read -r owner mode < <(stat -c '%u %a' -- "$path") || return 1
        fi
        [[ $owner == "$expected_owner" ]] && (( (8#$mode & 022) == 0 )) || return 1
        [[ $path != "$boundary" ]] || return 0
        path=${path%/*}
        path=${path:-/}
    done
}

ensure_directory() {
    local directory=$1
    if [[ ! -e $directory && ! -L $directory ]]; then
        ensure_directory "${directory%/*}"
        mkdir -m 0755 -- "$directory" 2>/dev/null || [[ -d $directory ]] || fail "Could not create $directory"
    fi
    [[ -d $directory ]] && trusted_path "$directory" || fail "Unexpected owner or permissions on directory: $directory"
}

check_xray() {
    local path=$1 minimum=${2:-$minimum_xray} version_output detected_version
    [[ $path == /* && -f $path && -x $path ]] || return 1
    # macOS uses the invoking account, including when probing a Homebrew symlink.
    [[ $platform == macos ]] || trusted_path "$path" || return 1
    if [[ $platform != linux ]]; then
        version_output=$(probe_version "$path" version 2>/dev/null) || return 1
    else
        # A locally installed engine only needs unprivileged access to report its version.
        version_output=$(cd / && timeout -k 1 4 setpriv --reuid=65534 --regid=65534 \
            --clear-groups --no-new-privs env -i PATH=/usr/bin:/bin HOME=/nonexistent \
            "$path" version 2>/dev/null) || return 1
    fi
    [[ $version_output =~ ^Xray[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+)([[:space:]]|$) ]] || return 1
    detected_version=${BASH_REMATCH[1]}
    if ! awk -v actual="$detected_version" -v minimum="$minimum" 'BEGIN {
        split(actual, a, "[.]"); split(minimum, m, "[.]")
        for (i = 1; i <= 3; i++) if (a[i]+0 != m[i]+0) exit (a[i]+0 < m[i]+0)
    }'; then
        printf 'Xray %s at %s is older than %s.\n' "$detected_version" "$path" "$minimum"
        return 1
    fi
    selected_xray=$path
    printf 'Using Xray %s at %s.\n' "$detected_version" "$path"
}

# The release ZIP is authenticated before this function runs. Stream only the engine.
extract_xray() {
    if [[ $platform == macos ]]; then
        /usr/bin/tar -xOf "$work/xray.zip" -- xray > "$work/xray"
        return
    fi
    if ! command -v unzip >/dev/null; then
        if command -v bsdtar >/dev/null; then
            bsdtar -xOf "$work/xray.zip" -- xray > "$work/xray"
            return
        fi
        [[ -z $source_dir ]] || fail 'Offline Xray extraction requires unzip or bsdtar'
        if [[ $platform == entware ]]; then
            fail 'Install unzip with Entware opkg to use a private Xray'
        elif [[ $platform == android ]]; then
            command -v pkg >/dev/null || fail 'Install unzip in Termux to extract the verified Xray archive'
            printf 'Installing unzip with the Termux package manager.\n'
            pkg install -y unzip
        else
            command -v apt-get >/dev/null || fail 'Install unzip or bsdtar to extract the verified Xray archive'
            printf 'Installing unzip with APT to extract the verified Xray archive.\n'
            if ! apt-cache policy unzip | awk '$1 == "Candidate:" && $2 != "(none)" { found=1 } END { exit !found }'; then
                DEBIAN_FRONTEND=noninteractive apt-get update
            fi
            DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-upgrade unzip
        fi
    fi
    unzip -p "$work/xray.zip" xray > "$work/xray"
}

prepare_entware() {
    local -a needed=()
    local tool answer
    local engine=/opt/sbin/xray
    if ! check_xray "$engine" && ! check_xray "$private_xray" && [[ $with_xray == true && -z $source_dir ]]; then
        if [[ -e $engine || -L $engine ]]; then
            [[ -f $engine ]] && trusted_path "$engine" &&
                /opt/bin/opkg files xray-core | grep -Fx "$engine" >/dev/null ||
                fail "Manage the existing $engine yourself or use --without-xray"
        fi
        needed+=(xray-core)
    fi
    for tool in supervise svc svok svstat; do
        if [[ ! -x /opt/bin/$tool ]]; then needed+=(daemontools-encore); break; fi
    done
    if (( ${#needed[@]} )); then
        [[ -z $source_dir ]] || fail "Offline install requires these Entware packages: ${needed[*]}"
        if [[ $entware_packages != true && $interactive == true ]]; then
            printf 'Update Entware package lists and install or upgrade %s? [y/N] ' "${needed[*]}"
            read -r answer || answer=''
            if [[ $answer == [yY] ]]; then entware_packages=true; fi
        fi
        [[ $entware_packages == true ]] || fail "Install ${needed[*]} first, or use --with-entware-packages"
        /opt/bin/opkg update 9<&-
        for tool in "${needed[@]}"; do
            if [[ $tool == xray-core ]]; then
                if /opt/bin/opkg list xray-core 9<&- | grep -F 'xray-core - ' >/dev/null; then
                    /opt/bin/opkg install xray-core 9<&-
                    if check_xray "$engine"; then xray_changed=true; fi
                fi
            else
                /opt/bin/opkg install "$tool" 9<&-
            fi
        done
    fi
    for tool in supervise svc svok svstat; do
        [[ -x /opt/bin/$tool ]] && trusted_path "/opt/bin/$tool" || fail "Missing or unsafe /opt/bin/$tool"
    done
    if [[ $with_xray == true && -z $selected_xray ]]; then
        # Some CPUs cannot run upstream's hard-float executable. Probe before replacing anything.
        ulimit -c 0
        install_private_xray
    fi
}

install_entware_service() {
    local dir=/opt/var/service/proxywatch receipts=/opt/lib/proxywatch
    local hook=/opt/etc/ndm/netfilter.d/95-proxywatch.sh
    ensure_directory /opt/etc/proxywatch
    chmod 0700 /opt/etc/proxywatch
    ensure_directory /opt/var/service
    if [[ ! -e $dir && ! -L $dir ]]; then
        # svscan ignores dot directories. Publish only after creating the down marker.
        service_stage=$(mktemp -d /opt/var/service/.proxywatch.XXXXXXXX)
        : > "$service_stage/down"
        mv -T -- "$service_stage" "$dir"
        service_stage=''
    fi
    [[ -d $dir && -f $dir/down ]] && trusted_path "$dir/down" || fail "Refusing to replace $dir"
    if [[ -f $work/95-proxywatch.sh ]]; then
        install_unit "$work/95-proxywatch.sh" "$hook" "$receipts/netfilter.sha256" '' 0755 'firewall hook'
        [[ $installed_unit_managed == true ]] || fail "Review the existing $hook first"
    fi
    install_unit "$work/run" "$dir/run" "$receipts/run.sha256" '' 0755
    [[ $installed_unit_managed == true ]] || fail 'Review the existing supervisor script first'
    if [[ $installed_unit_changed == true ]]; then service_changed=true; fi
    if [[ -f $work/notify ]]; then
        install_unit "$work/notify" "$dir/notify" "$receipts/notify.sha256" '' 0755
        [[ $installed_unit_managed == true ]] || fail 'Review the existing supervisor notification script first'
        if [[ $installed_unit_changed == true ]]; then service_changed=true; fi
    fi
    install_unit "$work/S95proxywatch" "$unit" "$receipts/init.sha256" '' 0755
    [[ $installed_unit_managed == true ]] || fail "Review the existing $unit first"
    if [[ $installed_unit_changed == true ]]; then service_changed=true; fi
}

finish_entware() {
    local changed=$1
    local receipt=/opt/lib/proxywatch/binary.sha256
    [[ ! -L $receipt && ( ! -e $receipt || -f $receipt ) ]] || fail 'Unsafe Entware binary receipt'
    if [[ ! -f $receipt || $(sha256sum < "$binary") != "$(<"$receipt")" ]]; then
        unit_stage=$(mktemp "${receipt%/*}/.binary-digest.XXXXXXXX")
        sha256sum < "$binary" > "$unit_stage"
        replace_file "$unit_stage" "$receipt"
    fi
    if name_is_free pwch; then link_command proxywatch "$alias_path"; fi
    if [[ $changed == true || $service_changed == true ]]; then
        if "$unit" pid >/dev/null; then
            "$unit" restart 9<&- || fail "Installed on disk. Check $unit status before restarting"
            printf 'Restarted the Entware service.\n'
        elif [[ $? != 1 ]]; then
            fail "Installed on disk. Cannot verify the running instance. Check $unit status"
        fi
    fi
    unlock_install
    if [[ ! -s /opt/etc/proxywatch/settings.json ]]; then
        if [[ $interactive == true ]]; then
            cleanup
            trap - EXIT HUP INT TERM
            exec env PROXYWATCH_INSTALL_SETUP=1 "PROXYWATCH_SETUP_XRAY=$selected_xray" "$binary" tui
        fi
        printf 'Run proxywatch to configure the service.\n'
    fi
    printf 'Use %s {start|stop|restart|status} to manage the Entware service.\n' "$unit"
}

prepare_xray() {
    if [[ $platform == entware ]]; then prepare_entware; return; fi
    local path
    local -a candidates=(/usr/local/bin/xray /usr/bin/xray)
    if [[ $platform == android ]]; then
        candidates=("$HOME/.local/lib/proxywatch/xray" "$PREFIX/bin/xray")
    elif [[ $platform == macos ]]; then
        local user_xray
        user_xray=$(PATH=$user_path type -P xray) || user_xray=''
        candidates=("$user_xray" /opt/homebrew/bin/xray /usr/local/bin/xray)
    fi
    if [[ $with_xray == true ]] && check_xray "$private_xray" >/dev/null; then
        # Keep an existing managed installation current, including on a same-version rerun.
        if check_xray "$private_xray" "$xray_version"; then return 0; fi
        printf 'Updating the private Xray to %s.\n' "$xray_version"
    else
        for path in "$private_xray" "${candidates[@]}"; do
            if check_xray "$path"; then return 0; fi
        done
        printf 'Proxywatch needs Xray %s or later.\n' "$minimum_xray"
    fi
    if [[ $with_xray != true ]]; then
        printf 'Xray installation skipped (--without-xray). Set the engine path before starting Proxywatch.\n'
        return 0
    fi
    install_private_xray
}

install_private_xray() {
    local archive expected actual directory
    case "$platform-$architecture" in
        entware-mipsel) archive=Xray-linux-mips32le.zip; expected=793dc40029283eb9ccead188b05abf0d34b64aab16ad1f6eadd204963a54837b ;;
        linux-x86_64) archive=Xray-linux-64.zip; expected=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
        linux-aarch64) archive=Xray-linux-arm64-v8a.zip; expected=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
        linux-armv7) archive=Xray-linux-arm32-v7a.zip; expected=19c51e08a6562705fb1cb032a84fd87df21d7e27b194f035be7e754dbe3a97b3 ;;
        macos-x86_64) archive=Xray-macos-64.zip; expected=488963e676e06f5e48547f9dd38116aaca8de4234959b4272ae8f284e658dfd0 ;;
        macos-aarch64) archive=Xray-macos-arm64-v8a.zip; expected=233f0c66681cd0726f81a6b2b6ed6a5710869e312047b522e46ed53035bebd26 ;;
        android-aarch64) archive=Xray-android-arm64-v8a.zip; expected=edcefc25b9b3195b11e18624c8269a969d6aabc39c6298a9a5ab29de15d46f3b ;;
    esac
    if [[ -n $source_dir ]]; then
        [[ -f $source_dir/$archive ]] || fail "Place the official v$xray_version $archive in the offline release directory, or use --without-xray to manage Xray yourself"
        cp -- "$source_dir/$archive" "$work/xray.zip"
    else
        download "https://github.com/XTLS/Xray-core/releases/download/v$xray_version/$archive" "$work/xray.zip"
    fi
    actual=$(archive_checksum < "$work/xray.zip")
    [[ ${actual%% *} == "$expected" ]] || fail 'Xray archive SHA-256 mismatch'
    extract_xray
    verify_binary "$work/xray"
    directory=${private_xray%/*}
    ensure_directory "$directory"
    [[ ! -L $private_xray && ( ! -e $private_xray || -f $private_xray ) ]] || fail 'Unsafe private Xray target'
    xray_stage=$(mktemp "$directory/.xray.XXXXXXXX")
    install -m 0755 -- "$work/xray" "$xray_stage"
    if ! check_xray "$xray_stage" "$xray_version" >/dev/null; then
        if [[ $platform == entware ]]; then
            fail "The official Xray cannot run here. Install soft-float xray-core $minimum_xray or newer with Entware."
        fi
        fail "Xray cannot run on this $platform system"
    fi
    replace_file "$xray_stage" "$private_xray"
    selected_xray=$private_xray
    xray_changed=true
    printf 'Installed Xray %s at %s.\n' "$xray_version" "$private_xray"
}

prepare_owner() {
    local uid=${SUDO_UID:-0} runtime socket account
    local -a bus_environment
    [[ $uid =~ ^[0-9]+$ ]] || fail 'Invalid sudo user ID'
    runtime=/run/user/$uid
    owner_command=(env -u XDG_RUNTIME_DIR -u DBUS_SESSION_BUS_ADDRESS)
    if [[ $uid != 0 ]]; then
        account=$(id -nu -- "$uid") || fail 'Cannot resolve the invoking account'
        owner_command=(runuser -u "$account" -- "${owner_command[@]}" -u XDG_CONFIG_HOME)
    fi
    owner_command+=(PATH=/usr/local/bin:/usr/bin:/bin)
    manager_available=false
    # Container consoles can lack login-session variables even with a live user manager.
    if [[ -d $runtime && ! -L $runtime && $(stat -c '%u:%a' -- "$runtime") == "$uid:700" ]] && trusted_path /run/user; then
        for socket in "$runtime/bus" "$runtime/systemd/private"; do
            [[ -S $socket && ! -L $socket && $(stat -c %u -- "$socket") == "$uid" ]] || continue
            bus_environment=(XDG_RUNTIME_DIR="$runtime")
            if [[ $socket == "$runtime/bus" ]]; then
                bus_environment+=(DBUS_SESSION_BUS_ADDRESS="unix:path=$socket")
            fi
            if [[ -x /usr/bin/systemctl ]] &&
                "${owner_command[@]}" "${bus_environment[@]}" /usr/bin/systemctl --user show-environment >/dev/null 2>&1; then
                owner_command+=("${bus_environment[@]}")
                manager_available=true
                break
            fi
        done
    fi
}

owner_systemctl() {
    "${owner_command[@]}" /usr/bin/systemctl --user "$@" 2>/dev/null
}

install_unit() {
    local source=$1 target=$2 receipt=$3 previous=$4 current='' recorded='' digest
    installed_unit_new=false
    installed_unit_changed=false
    installed_unit_managed=false
    [[ -f $source ]] || return 0
    ensure_directory "${target%/*}"
    ensure_directory "${receipt%/*}"
    if [[ -e $receipt || -L $receipt ]]; then
        if [[ ! -f $receipt ]] || ! trusted_path "$receipt"; then
            printf 'Skipping %s: its installation receipt is not a trusted file.\n' "$target"
            return 0
        fi
        recorded=$(<"$receipt")
        previous=''
    fi
    digest=$(sha256sum < "$source")
    digest=${digest%% *}
    if [[ -e $target || -L $target ]]; then
        if [[ -f $target ]] && trusted_path "$target"; then
            current=$(sha256sum < "$target")
            current=${current%% *}
        fi
        if [[ -z $current || $current != "$digest" && $current != "$recorded" && " $previous " != *" $current "* ]]; then
            if [[ -n ${6:-} ]]; then
                printf 'Preserved the customized %s at %s.\n' "$6" "$target"
            else
                printf 'Preserved the customized service at %s. Review and restart it manually if needed.\n' "$target"
            fi
            return 0
        fi
    elif [[ ! -e $receipt ]]; then
        installed_unit_new=true
    fi
    if [[ $current != "$digest" || ${5:-0644} == 0755 && ! -x $target ]]; then
        unit_stage=$(mktemp "${target%/*}/.proxywatch-service.XXXXXXXX")
        install -m "${5:-0644}" -- "$source" "$unit_stage"
        mv -fT -- "$unit_stage" "$target"
        installed_unit_changed=true
        printf 'Installed the Proxywatch %s at %s.\n' "${6:-service definition}" "$target"
    fi
    if [[ $recorded != "$digest" ]]; then
        unit_stage=$(mktemp "${receipt%/*}/.unit-digest.XXXXXXXX")
        printf '%s\n' "$digest" > "$unit_stage"
        mv -fT -- "$unit_stage" "$receipt"
    fi
    installed_unit_managed=true
}

system_control() {
    env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root /usr/bin/systemctl --system --no-ask-password "$@" 2>/dev/null
}

distributed_system_service() {
    local fragment names dropins
    fragment=$(system_control show --property=FragmentPath --value proxywatch.service) || return 1
    names=$(system_control show --property=Names --value proxywatch.service) || return 1
    dropins=$(system_control show --property=DropInPaths --value proxywatch.service) || return 1
    [[ $fragment == "$system_unit" && $names == proxywatch.service && -z $dropins ]] || return 1
    cmp -s "$work/system.service" "$system_unit" && trusted_path "$system_unit"
}

distributed_user_service() {
    local fragment dropins
    [[ $user_unit_managed == true ]] || return 1
    fragment=$(owner_systemctl show --property=FragmentPath --value proxywatch.service) || return 1
    dropins=$(owner_systemctl show --property=DropInPaths --value proxywatch.service) || return 1
    [[ $fragment == "$unit" && -z $dropins ]] && cmp -s "$work/proxywatch.service" "$unit" && trusted_path "$unit"
}

needs_recovery() {
    local state
    state=$("$1" show --property=ActiveState,SubState proxywatch.service) || return 1
    case $'\n'$state$'\n' in
        *$'\nActiveState=failed\n'*|*$'\nSubState=auto-restart\n'*|*$'\nSubState=auto-restart-queued\n'*) return 0 ;;
    esac
    return 1
}

open_recovery_menu() {
    local control=$1
    if [[ $("$control" show --property=NeedDaemonReload --value proxywatch.service) == yes ]]; then
        "$control" daemon-reload || fail 'Could not reload the updated Proxywatch service definition'
    fi
    recovery=true
}

restart_packaged_service() {
    local control=$1 check=$2 scope=$3
    "$check" || { printf 'The active Proxywatch %s service is customized. Restart it manually if needed.\n' "$scope"; return 0; }
    "$control" daemon-reload || fail "Could not reload the $scope service manager"
    "$check" || fail "The $scope service changed during the update. Check it before restarting."
    if needs_recovery "$control"; then
        recovery=true
    elif "$control" try-restart proxywatch.service && "$control" is-active --quiet proxywatch.service; then
        printf 'Restarted the active Proxywatch %s service.\n' "$scope"
    elif needs_recovery "$control"; then
        recovery=true
    else
        fail "Proxywatch $scope service did not restart"
    fi
}

apply_system_service() {
    local changed=$1 enabled
    [[ ${SUDO_UID:-0} == 0 &&
        ${XDG_CONFIG_HOME:-${HOME:-/root}/.config} == /root/.config &&
        -d /run/systemd/system && -x /usr/bin/systemctl ]] || return 1
    local settings=/root/.config/proxywatch/settings.json
    [[ -f $settings ]] && trusted_path "$settings" || return 1
    if [[ $system_unit_managed != true ]]; then
        if [[ $changed == true && ! -e $work/system.service ]] && system_control is-active --quiet proxywatch.service; then
            printf 'This release has no system service definition. The active system service needs a manual restart to use the installed files.\n'
            return 0
        fi
        return 1
    fi
    if needs_recovery system_control && distributed_system_service; then
        if [[ $manager_available == true && $(system_control show --property=ActiveState --value proxywatch.service) == failed ]]; then
            # A disabled, failed system unit no longer owns the installation. The root
            # user manager may already be running the replacement on the same ports.
            enabled=$(system_control is-enabled proxywatch.service) || :
            [[ $enabled != disabled ]] || return 1
        fi
        open_recovery_menu system_control
        return 0
    fi
    if system_control is-active --quiet proxywatch.service; then
        if [[ $changed == true || $system_unit_changed == true ]]; then
            restart_packaged_service system_control distributed_system_service system
        fi
        return 0
    fi
    [[ $manager_available == false ]] || return 1
    enabled=$(system_control is-enabled proxywatch.service) || enabled=''
    if [[ $system_unit_new == true || $enabled == enabled ]]; then
        trusted_path "$binary" || fail 'The installed Proxywatch executable is not trusted'
        env -i HOME=/root XDG_CONFIG_HOME=/root/.config PATH=/usr/local/bin:/usr/bin:/bin \
            "$binary" activate-system-service </dev/null || fail 'Could not activate the Proxywatch system service'
        return 0
    fi
    return 1
}

apply_update() {
    local changed=$1
    if [[ $manager_available == true ]] && needs_recovery owner_systemctl && distributed_user_service; then
        open_recovery_menu owner_systemctl
        return 0
    fi
    [[ $changed == true || $user_unit_changed == true ]] || return 0
    if [[ $manager_available != true ]]; then
        printf 'User service manager unavailable. Restart any running foreground instance to use the updated files.\n'
        return
    fi
    if ! owner_systemctl is-active --quiet proxywatch.service; then
        printf 'No active Proxywatch user service. Restart any running foreground instance to use the updated files.\n'
        return
    fi
    restart_packaged_service owner_systemctl distributed_user_service user
}

finish_install() {
    local changed=$1 recovery=false
    if [[ $platform == entware ]]; then finish_entware "$changed"; return; fi
    install_commands
    if [[ $platform != linux ]]; then
        unlock_install
        if [[ $changed == true ]]; then
            printf 'Restart the running Proxywatch instance with its usual launcher to use the update.\n'
        fi
        if [[ ! -f ${XDG_CONFIG_HOME:-$HOME/.config}/proxywatch/settings.json ]]; then
            if [[ $interactive == true ]]; then
                cleanup
                trap - EXIT HUP INT TERM
                exec env PATH="$user_path" PROXYWATCH_INSTALL_SETUP=1 "PROXYWATCH_SETUP_XRAY=$selected_xray" "$binary" tui
            fi
            printf 'Run "%s" to configure Proxywatch.\n' "$binary"
        fi
        return
    fi
    prepare_owner
    # Newly installed fragments may have been cached as missing by an existing manager.
    if [[ $user_unit_changed == true && $manager_available == true ]] && ! owner_systemctl is-active --quiet proxywatch.service; then
        owner_systemctl daemon-reload || printf 'Could not reload the user service manager.\n'
    fi
    if [[ $system_unit_changed == true && ${SUDO_UID:-0} == 0 && $manager_available == false &&
        -d /run/systemd/system && -x /usr/bin/systemctl ]] && ! system_control is-active --quiet proxywatch.service; then
        system_control daemon-reload || printf 'Could not reload the system service manager.\n'
    fi
    if ! apply_system_service "$changed"; then apply_update "$changed"; fi
    unlock_install
    if "${owner_command[@]}" /bin/sh -c 'test -f "${XDG_CONFIG_HOME-$HOME/.config}/proxywatch/settings.json"'; then
        [[ $recovery == true ]] || return 0
        printf 'Proxywatch service failed to start. Run %s tui to review its settings and local ports.\n' "$binary"
        [[ $interactive == true ]] || return 0
        cleanup
        trap - EXIT HUP INT TERM
        exec "${owner_command[@]}" "$binary" tui
    fi
    if [[ $interactive != true ]]; then
        printf 'Setup is pending. Run proxywatch as the service owner to configure it.\n'
        return
    fi
    printf 'Opening first-time setup.\n'
    cleanup
    trap - EXIT HUP INT TERM
    exec "${owner_command[@]}" PROXYWATCH_INSTALL_SETUP=1 "PROXYWATCH_SETUP_XRAY=$selected_xray" "$binary" tui
}

version=''
source_dir=''
with_xray=true
entware_packages=false
interactive=false
if [[ -t 0 && -t 1 ]]; then interactive=true; fi
parse_options() {
    while (($#)); do
        case "$1" in
            --version|--from)
                (($# >= 2)) && [[ -n $2 && $2 != --* ]] || fail "Missing argument for $1"
                if [[ $1 == --version ]]; then version=$2; else source_dir=$2; fi
                shift 2 ;;
            --with-entware-packages) entware_packages=true; shift ;;
            --with-xray) with_xray=true; shift ;;
            --without-xray) with_xray=false; shift ;;
            --non-interactive) interactive=false; shift ;;
            --help|-h) usage; exit 0 ;;
            *) fail "Unknown option: $1 (see --help)" ;;
        esac
    done
}
parse_options "$@"

semver='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
[[ -z $version || $version =~ ^v${semver}$ ]] || fail 'Expected a stable version like v0.1.0'
[[ -z $source_dir || -n $version && -d $source_dir ]] || fail '--from requires a directory and --version'
[[ $platform == macos || $(uname -s) == Linux ]] || fail "Unsupported operating system: $(uname -s)"
host_arch=$(uname -m)
if [[ $platform == macos && $host_arch == x86_64 && $(/usr/sbin/sysctl -in sysctl.proc_translated) == 1 ]]; then
    host_arch=arm64
fi
case "$host_arch" in
    x86_64|amd64) architecture=x86_64; machine=3e00 ;;
    aarch64|arm64) architecture=aarch64; machine=b700 ;;
    mips|mipsel|mipsle)
        [[ $platform == linux && $EUID == 0 && -x /opt/bin/opkg ]] ||
            fail 'MIPS requires root and Entware mipselsf-k3.4 mounted at /opt'
        platform=entware
        architecture=mipsel
        machine=0800
        export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin
        export HOME=/opt/etc/proxywatch TMPDIR=/opt/tmp
        for tool in stat od timeout install ln mv flock tar gzip; do
            [[ -x /opt/bin/$tool ]] || fail 'Install bash curl coreutils-stat coreutils-od coreutils-timeout coreutils-install coreutils-ln coreutils-mv flock tar gzip with Entware opkg first'
        done
        trusted_path /opt/bin/opkg && trusted_path /opt/etc/entware_release &&
            grep -qx 'arch=mipsel' /opt/etc/entware_release &&
            grep -qx 'float=soft' /opt/etc/entware_release ||
            fail 'Expected a trusted Entware mipselsf-k3.4 installation'
        verify_binary /opt/bin/opkg
        ;;
    armv7|armv7l|armv8l)
        [[ $platform == linux ]] || fail "Unsupported architecture: $host_arch"
        architecture=armv7; machine=2800 ;;
    *) fail "Unsupported architecture: $host_arch" ;;
esac
if [[ $platform == entware ]]; then
    install_prefix=/opt
    temporary_root=/opt/tmp
    if [[ ! -e $temporary_root ]]; then mkdir -m 0700 "$temporary_root"; fi
    [[ -d $temporary_root && ! -L $temporary_root ]] &&
        { trusted_path "$temporary_root" || [[ $(stat -c '%u:%a' "$temporary_root") == 0:1777 ]]; } ||
        fail 'Unsafe Entware temporary directory'
elif [[ $platform == android ]]; then
    [[ $architecture == aarch64 ]] || fail 'Termux requires Android ARM64'
    install_prefix=$PREFIX
    temporary_root=${TMPDIR:-$PREFIX/tmp}
elif [[ $platform == macos ]]; then
    ((EUID != 0)) || fail 'Run the macOS installer as your regular user'
    [[ ${HOME:-} == /* && $HOME != / && -d $HOME ]] || fail 'Expected an absolute home directory'
    if [[ $architecture == aarch64 ]]; then machine=0c000001; else machine=07000001; fi
    install_prefix=$HOME/.local
    temporary_root=${TMPDIR:-/tmp}
else
    if ((EUID != 0)); then
        command -v sudo >/dev/null || fail 'Installing in /usr/local requires sudo. Run bash install.sh as root.'
        # Keep the terminal for setup. An unattended install must never wait for a password.
        if [[ $interactive == true ]]; then exec sudo -- /bin/bash -- "$0" "$@"; fi
        exec sudo -n -- /bin/bash -- "$0" "$@"
    fi
    install_prefix=/usr/local
    temporary_root=/tmp
fi

minimum_xray=26.7.28
xray_version=26.11.9
private_xray=$install_prefix/lib/proxywatch/xray
selected_xray=''
xray_changed=false
binary=$install_prefix/bin/proxywatch
alias_path=$install_prefix/bin/pwch
unit=/usr/local/lib/systemd/user/proxywatch.service
service_changed=false
if [[ $platform == entware ]]; then unit=/opt/etc/init.d/S95proxywatch; fi
system_unit=/usr/local/lib/systemd/system/proxywatch.service
unit_receipt=/usr/local/lib/proxywatch/system-unit.sha256

umask 022
work=$(mktemp -d "$temporary_root/proxywatch-install.XXXXXXXX")
binary_stage=''
unit_stage=''
xray_stage=''
legacy_stage=''
service_stage=''
macos_lock=''
unlock_install() {
    if [[ $platform == macos ]]; then
        if [[ -n $macos_lock ]]; then rm -f -- "$macos_lock"; macos_lock=''; fi
    else
        flock -u 9
        exec 9<&-
    fi
}
cleanup() {
    if [[ -n $macos_lock ]]; then unlock_install; fi
    if [[ -n $service_stage ]]; then rm -f -- "$service_stage/down"; rmdir -- "$service_stage"; fi
    if [[ -n $legacy_stage ]]; then rm -f -- "$legacy_stage/proxywatch"; rmdir -- "$legacy_stage"; fi
    if [[ -n $binary_stage ]]; then rm -f -- "$binary_stage"; fi
    if [[ -n $unit_stage ]]; then rm -f -- "$unit_stage"; fi
    if [[ -n $xray_stage ]]; then rm -f -- "$xray_stage"; fi
    rm -f -- "$work/xray.zip" "$work/xray" "$work/SHA256SUMS" "$work/archive" "$work/proxywatch" "$work/proxywatch.service" "$work/system.service" "$work/run" "$work/notify" "$work/S95proxywatch" "$work/95-proxywatch.sh"
    rmdir -- "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

releases=https://github.com/nahashed/proxywatch/releases
if [[ -n $source_dir ]]; then
    cp -- "$source_dir/SHA256SUMS" "$work/SHA256SUMS"
elif [[ -n $version ]]; then
    download "$releases/download/$version/SHA256SUMS" "$work/SHA256SUMS"
else
    download "$releases/latest/download/SHA256SUMS" "$work/SHA256SUMS"
fi

archive_platform=$platform
if [[ $platform == entware ]]; then archive_platform=linux; fi
pattern="^([[:xdigit:]]{64})[[:blank:]]+\*?(proxywatch-(${semver})-${archive_platform}-${architecture}\.tar\.gz)$"
count=0
while IFS= read -r line || [[ -n $line ]]; do
    [[ $line =~ $pattern ]] || continue
    candidate=v${BASH_REMATCH[3]}
    [[ -z $version || $candidate == "$version" ]] || continue
    digest=${BASH_REMATCH[1]}
    asset=${BASH_REMATCH[2]}
    tag=$candidate
    ((count+=1))
done < "$work/SHA256SUMS"
((count == 1)) || fail "Expected one checksum for the selected $platform-$architecture archive"

if [[ -n $source_dir ]]; then
    cp -- "$source_dir/$asset" "$work/archive"
else
    download "$releases/download/$tag/$asset" "$work/archive"
fi
actual=$(archive_checksum < "$work/archive")
[[ ${actual%% *} == "$(printf '%s' "$digest" | tr '[:upper:]' '[:lower:]')" ]] || fail 'Archive SHA-256 mismatch, nothing installed'
archive_root=${asset%.tar.gz}
regular_member "$archive_root/proxywatch" "$work/proxywatch"
if [[ $platform == entware ]]; then
    regular_member "$archive_root/deploy/entware/S95proxywatch" "$work/S95proxywatch"
    regular_member "$archive_root/deploy/entware/run" "$work/run"
    notify_member="$archive_root/deploy/entware/notify"
    if tar -tzf "$work/archive" -- "$notify_member" >/dev/null 2>&1; then
        regular_member "$notify_member" "$work/notify"
    elif [[ ! $tag =~ ^v(0\.|1\.([0-9]|10|11)\.) ]]; then
        fail "Missing archive member: $notify_member"
    fi
    hook_member="$archive_root/deploy/entware/95-proxywatch.sh"
    if tar -tzf "$work/archive" -- "$hook_member" >/dev/null 2>&1; then
        regular_member "$hook_member" "$work/95-proxywatch.sh"
    elif [[ ! $tag =~ ^v(0\.|1\.([0-9]|10|11)\.|1\.12\.[0-3]$) ]]; then
        fail "Missing archive member: $hook_member"
    fi
elif [[ $platform == linux ]]; then
    regular_member "$archive_root/deploy/proxywatch.service" "$work/proxywatch.service"
    system_member="$archive_root/deploy/system/proxywatch.service"
    if tar --list --gzip --file="$work/archive" -- "$system_member" >/dev/null 2>&1; then
        regular_member "$system_member" "$work/system.service"
    elif [[ $(printf '%s\n' "$tag" v0.1.2 | sort -V | head -n 1) == v0.1.2 ]]; then
        fail "Missing archive member: $system_member"
    fi
fi
verify_binary "$work/proxywatch"

# Compare trusted release contents without executing a pre-existing binary as root.
if [[ $platform == macos ]]; then
    ensure_directory "$install_prefix"
    # shlock atomically takes a PID lock and reclaims it if the owner exited.
    for ((attempt=0; ; attempt++)); do
        if /usr/bin/shlock -f "$install_prefix/.proxywatch-install.lock" -p "$$"; then break; fi
        ((attempt < 30)) || fail 'Another Proxywatch installation is in progress'
        sleep 1
    done
    macos_lock=$install_prefix/.proxywatch-install.lock
else
    exec 9<"$install_prefix"
    flock -x 9
fi
ensure_directory "${binary%/*}"
legacy_launcher=false
if [[ $platform == android ]] && is_termux_launcher; then legacy_launcher=true; fi
if [[ -L $binary ]]; then
    # Some earlier launchers linked the prefix command back to the manual install.
    [[ $legacy_launcher == true && $binary -ef $HOME/bin/proxywatch ]] || fail "Refusing to replace $binary"
elif [[ -e $binary && ! -f $binary ]]; then
    fail "Refusing to replace $binary"
fi
if [[ $platform != linux ]]; then
    chmod 0700 "$work/proxywatch"
    expected_version="proxywatch ${tag#v}"
    if [[ $platform == entware ]]; then expected_version+=' (lite)'; fi
    [[ $(probe_version "$work/proxywatch" --version) == "$expected_version" ]] ||
        fail "Proxywatch cannot run on this $platform system or the version does not match the archive"
fi
if [[ $platform == macos && -f $binary ]]; then
    installed_version=$(probe_version "$binary" --version 2>/dev/null) || installed_version=''
    [[ $installed_version =~ ^proxywatch[[:space:]]${semver}$ ]] || fail "Refusing to replace an unrelated file at $binary"
fi
if [[ $platform == entware && -f $binary ]]; then
    receipt=/opt/lib/proxywatch/binary.sha256
    if ! cmp -s "$work/proxywatch" "$binary"; then
        [[ -f $receipt ]] && trusted_path "$receipt" && trusted_path "$binary" &&
            [[ $(sha256sum < "$binary") == "$(<"$receipt")" ]] ||
            fail "Refusing to replace an unrelated binary at $binary"
    fi
fi
prepare_xray
if [[ $platform == entware ]]; then
    install_entware_service
elif [[ $platform == linux ]]; then
    # Without a receipt accept only the exact shipped fragments. Include the
    # early user unit, Type=simple and Type=notify before ExecStopPost.
    install_unit "$work/proxywatch.service" "$unit" /usr/local/lib/proxywatch/user-unit.sha256 \
        '3f3b0dc7552a938dad3e9a83e4b261f9146f2409f074ee3eaf8f4bd694567745 ee95ad0c7f23338144082a54eb72ac5176b3cb0768f1894598e3ad6139f35dfe 07d82d570b0c824028e05825982ed627cf130578facbc90e3eec3a4de7c8b27e'
    user_unit_changed=$installed_unit_changed
    user_unit_managed=$installed_unit_managed
    install_unit "$work/system.service" "$system_unit" "$unit_receipt" \
        '63ef7fd8cda4dda82771de873530839b022e87a5a0248c55b94f69d8a0cf90ab 4aebfd70984619c780465bf77f5a08287ac823bab6049e2ea2799778f1545570'
    system_unit_new=$installed_unit_new
    system_unit_changed=$installed_unit_changed
    system_unit_managed=$installed_unit_managed
fi
if [[ -x $binary ]] && trusted_path "$binary" && cmp -s "$work/proxywatch" "$binary"; then
    printf 'Proxywatch %s is already installed.\n' "$tag"
    finish_install "$xray_changed"
    exit 0
fi

updating=false
if [[ -f $binary || $legacy_launcher == true ]]; then updating=true; fi
binary_stage=$(mktemp "${binary%/*}/.proxywatch.XXXXXXXX")
install -m 0755 -- "$work/proxywatch" "$binary_stage"
replace_file "$binary_stage" "$binary"

if [[ $updating == true ]]; then
    printf 'Updated Proxywatch on disk to %s.\n' "$tag"
else
    printf 'Installed Proxywatch %s.\n' "$tag"
fi
finish_install "$updating"
