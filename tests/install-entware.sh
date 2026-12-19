#!/usr/bin/env bash
# Run with a disposable Debian image containing qemu-user, bash, util-linux and GNU tools.
# PACKAGES contains unpacked Entware IPKs, each under its package name, e.g. libc/opt/lib.
set -euo pipefail
[[ $# == 3 || $# == 4 ]] || { echo "Usage: $0 IMAGE RELEASE.tar.gz PACKAGES [Xray-linux-mips32le.zip]" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd -P)
archive=$(cd "$(dirname "$2")" && pwd -P)/$(basename "$2")
packages=$(cd "$3" && pwd -P)
name=${archive##*/}
[[ $name =~ ^proxywatch-[0-9]+\.[0-9]+\.[0-9]+-linux-mipsel\.tar\.gz$ ]]
extra=()
if [[ $# == 4 ]]; then extra=(-v "$4:/fallback.zip:ro"); fi
docker run ${extra[@]+"${extra[@]}"} --rm -i --pull never --network none --ulimit core=0 --entrypoint /bin/bash \
    -v "$root/install.sh:/installer:ro" -v "$packages:/ent:ro" \
    -v "$archive:/release/$name:ro" -v "${archive%/*}/SHA256SUMS:/release/SHA256SUMS:ro" \
    "$1" -es <<'TEST'
set -euo pipefail
for p in libc libgcc librt libpthread libssp xray-core entware-opt entware-release opkg daemontools-encore; do cp -a "/ent/$p/opt/." /opt/; done
mkdir -p /opt/tmp /opt/release
for p in stat od install ln mv mkdir flock tar gzip; do ln -s "$(command -v "$p")" "/opt/bin/$p";done
# Emulate the MIPS kernel and transparent binfmt launch without global handlers.
cat > /opt/bin/timeout <<'WRAP'
#!/bin/sh
exec /usr/bin/timeout "$1" "$2" "$3" qemu-mipsel -cpu 24Kc "$4" "$5"
WRAP
chmod 755 /opt/bin/timeout
for t in supervise svok svstat svc;do
   mv "/opt/bin/$t" "/opt/bin/$t.bin"
   echo '#!/bin/sh' > "/opt/bin/$t"
   printf 'exec qemu-mipsel -cpu 24Kc /opt/bin/%s.bin "$@"\n' "$t" >> "/opt/bin/$t"
   chmod 755 /opt/bin/"$t"
done
cat > /opt/bin/xray-emulated <<'XR'
#!/bin/sh
exec qemu-mipsel -cpu 24Kc /opt/sbin/xray "$@"
XR
chmod 755 /opt/bin/xray-emulated
export PATH=/opt/sbin:/opt/bin:$PATH HOME=/opt/etc/proxywatch TMPDIR=/opt/tmp
# Exercise actual platform detection on firmware without a system uname.
cp /bin/bash /opt/bin/bash
mv "$(command -v uname)" /opt/uname.original
cat >/opt/bin/uname <<'UNAME'
#!/bin/sh
case "$1" in
    -s) echo Linux ;;
    -m) echo mips ;;
    *) exec /opt/uname.original "$@" ;;
esac
UNAME
chmod 755 /opt/bin/uname
cd /release
set -- proxywatch-*-linux-mipsel.tar.gz
grep -Fxq "$(sha256sum "$1")" SHA256SUMS
name=${1%.tar.gz}
version=${name#proxywatch-}
version=v${version%-linux-mipsel}
cd /opt/release
tar -xzf "/release/$1" "$name/proxywatch" "$name/deploy/entware/"{S95proxywatch,run,notify,95-proxywatch.sh}
# The Linux kernel has no binfmt registration in this test. Account for the QEMU prefix in ps.
sed -i 's|exec /opt/bin/proxywatch |exec qemu-mipsel -cpu 24Kc /opt/bin/proxywatch |' "$name/deploy/entware/run"
sed -i 's|= "\$binary --directory|= "qemu-mipsel -cpu 24Kc $binary --directory|' "$name/deploy/entware/S95proxywatch"
# Record the supervisor event before running the actual cleanup command under QEMU.
sed -i 's|^exec /opt/bin/proxywatch |echo "$2" >> /opt/tmp/exit-events; exec qemu-mipsel -cpu 24Kc /opt/bin/proxywatch |' "$name/deploy/entware/notify"
# /proc exposes the host emulator for a supervised guest.
sed -i 's|= "$binary" ]|= "$(readlink -f "$(command -v qemu-mipsel)")" ]|' "$name/deploy/entware/S95proxywatch"
pack() { tar czf "$name.tar.gz" "$name";sha256sum "$name.tar.gz" > SHA256SUMS; }
installer() { PATH=/usr/bin:/bin /opt/bin/bash /installer --from "$PWD" --version "$version" --non-interactive; }
pack
cp /opt/bin/opkg /opt/original.opkg
printf '\002' | dd of=/opt/bin/opkg bs=1 seek=5 conv=notrunc status=none
! installer || exit 1
test ! -e /opt/bin/proxywatch
mv /opt/original.opkg /opt/bin/opkg
echo PASS big-endian
echo x >>"$name.tar.gz"
! installer || exit 1
test ! -e /opt/bin/proxywatch
echo PASS corrupt
pack
# Don't install packages with --from.
mv /opt/bin/svc /opt/bin/svc.saved
! installer || exit 1
test ! -e /opt/bin/proxywatch
mv /opt/bin/svc.saved /opt/bin/svc
echo PASS offline
echo foreign >/opt/bin/proxywatch
! installer || exit 1
grep -qx foreign /opt/bin/proxywatch
unlink /opt/bin/proxywatch
ln -s missing /opt/bin/pwch
installer
test "$(readlink /opt/bin/pwch)" = missing
unlink /opt/bin/pwch
installer
test "$(readlink /opt/bin/pwch)" = proxywatch
test ! -e /usr/bin/proxywatch
test ! -e /usr/local/bin/proxywatch
svc=/opt/etc/init.d/S95proxywatch
notify=/opt/var/service/proxywatch/notify
hook=/opt/etc/ndm/netfilter.d/95-proxywatch.sh
test -x "$hook"
cmp "$name/deploy/entware/95-proxywatch.sh" "$hook"
echo '# custom' >> "$hook"
! installer || exit 1
grep -qx '# custom' "$hook"
unlink "$hook"
ln -s missing "$hook"
! installer || exit 1
test "$(readlink "$hook")" = missing
unlink "$hook"
installer
# Only an active monitor's private runtime directory can receive a refresh.
digest=$(printf %s /opt/etc/proxywatch | sha256sum)
runtime=/tmp/proxywatch-intercept-${digest:0:32}
refresh() { table=mangle type=iptables "$hook"; }
refresh
test ! -e "$runtime"
mkdir -m 0700 "$runtime"
refresh
ln -s "$hook" "$runtime/intercept-owner.json"
refresh
unlink "$runtime/intercept-owner.json"
touch "$runtime/intercept-owner.json"
mv "$runtime" "$runtime.real"
ln -s "$runtime.real" "$runtime"
refresh
unlink "$runtime"
mv "$runtime.real" "$runtime"
chmod 0755 "$runtime"
refresh
chmod 0700 "$runtime"
table=nat type=iptables "$hook"
rmdir "$runtime/refresh-iptables"
table=raw type=iptables "$hook"
rmdir "$runtime/refresh-iptables"
table=filter type=ip6tables "$hook"
table=mangle type=other "$hook"
test "$(ls -A "$runtime")" = intercept-owner.json
refresh
test -d "$runtime/refresh-iptables"
test ! -e "$runtime/refresh-ip6tables"
inode=$(stat -c %i "$runtime/refresh-iptables")
refresh
test "$(stat -c %i "$runtime/refresh-iptables")" = "$inode"
table=mangle type=ip6tables "$hook"
rmdir "$runtime"/refresh-{iptables,ip6tables}
unlink "$runtime/intercept-owner.json"
rmdir "$runtime"
echo PASS firewall-hook
test -x "$notify"
cmp "$name/deploy/entware/notify" "$notify"
echo '# custom' >> "$notify"
! installer || exit 1
grep -qx '# custom' "$notify"
cp "$name/deploy/entware/notify" "$notify"
! "$svc" start || exit 1
echo PASS install
qemu-mipsel -cpu 24Kc /opt/bin/pwch configure --stdin <<'JSON'
{"manual_links":["http://127.0.0.1:28081#node"],"check_url":"http://127.0.0.1:28082/check","control_url":"http://127.0.0.1:28082/check","http_port":28083,"socks_port":null,"xray_binary":"/opt/bin/xray-emulated","interval_seconds":2,"reserve_interval_seconds":2}
JSON
sha256sum "$HOME/settings.json" > settings.sha
echo 48MiB > "$HOME/GOMEMLIMIT"
echo 1 > "$HOME/GOMAXPROCS"
"$svc" start
sleep 2
first=$("$svc" pid)
tr '\000' '\n' <"/proc/$first/environ" > monitor.env
grep -Fxq 'GOMEMLIMIT=48MiB' monitor.env
grep -Fxq 'GOMAXPROCS=1' monitor.env
test -s "$HOME/state.sqlite3"
db=$(stat -c %i "$HOME/state.sqlite3")
unlink "$hook"
installer
test -x "$hook"
cmp "$name/deploy/entware/95-proxywatch.sh" "$hook"
test "$first" = "$("$svc" pid)"
echo PASS no-op
kill -9 "$first"
# supervise may report a new PID before the previous daemon lock is
# released under QEMU. Wait for the replacement that actually owns it.
inode=$(stat -c %i "$HOME/daemon.lock")
second=
for _ in {1..60}; do
    if candidate=$("$svc" pid) && [[ $candidate != "$first" ]] &&
        awk -v p="$candidate" -v i="$inode" '
            $2=="FLOCK" && $4=="WRITE" && $5==p && $6 ~ (":" i "$") { found=1 }
            END { exit !found }' /proc/locks; then
        second=$candidate
        break
    fi
    sleep 1
done
[[ -n $second ]]
grep -qx killed /opt/tmp/exit-events
echo PASS respawn
# Preserve the same application version while forcing replacement of the ELF file.
printf '\0' >>"$name/proxywatch"
pack
installer
third=$("$svc" pid)
test "$third" != "$second"
echo PASS update
qemu-mipsel -cpu 24Kc /opt/bin/pwch stop
sleep 3
rc=0
"$svc" check || rc=$?
test "$rc" = 1
sha256sum -c settings.sha
test "$db" = "$(stat -c %i "$HOME/state.sqlite3")"
grep -qx exit /opt/tmp/exit-events
echo PASS stop-and-state
if [[ -f /fallback.zip ]]; then
    ln -s "$(command -v busybox)" /opt/bin/unzip
    mv /opt/sbin/xray /opt/sbin/xray.saved
    cp /fallback.zip Xray-linux-mips32le.zip
    ! installer || exit 1
    test ! -e /opt/lib/proxywatch/xray
    sed -i s/24Kc/24Kf/ /opt/bin/timeout
    installer
    test -x /opt/lib/proxywatch/xray
    echo PASS private-engine-cpu-check
fi
TEST
