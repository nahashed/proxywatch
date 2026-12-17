#!/usr/bin/env bash
# Use only disposable OpenWrt disk copies in a private test directory.
set -euo pipefail
arch=${1:?x86_64, armv7 or armv8}
ram=${2:-256}
phase=${3:?expected small or upgrade}
[[ $phase == small || $phase == upgrade ]]
port=${4:-28732}
[[ $port =~ ^[0-9]{4,5}$ && $ram =~ ^(128|256|512)$ ]]
[[ -f os.raw && -f usb.raw && -x ./origin && ! -L os.raw && ! -L usb.raw ]]
case $arch in
    x86_64) cmd=(qemu-system-x86_64 -machine pc -cpu max) ;;
    armv7) cmd=(qemu-system-arm -machine virt,highmem=off -cpu cortex-a15 -bios u-boot.bin) ;;
    armv8) cmd=(qemu-system-aarch64 -machine virt,highmem=off -cpu cortex-a53 -bios u-boot.bin) ;;
    *) exit 2 ;;
esac
cmd+=(-accel tcg,tb-size=96 -smp 1 -m "$ram" -display none -monitor none -serial stdio -device virtio-rng-pci
  -drive file=os.raw,format=raw,if=none,id=os -device virtio-blk-pci,drive=os,bootindex=1
  -drive file=usb.raw,format=raw,if=none,id=ext -device virtio-blk-pci,drive=ext,serial=PWTEST
  -netdev "user,id=lan,restrict=on,net=192.168.1.0/24,hostfwd=tcp:127.0.0.1:$port-192.168.1.1:18732"
  -device virtio-net-pci,netdev=lan,romfile=
  -netdev "user,id=wan,restrict=on,guestfwd=tcp:10.0.2.100:8080-cmd:$PWD/origin"
  -device virtio-net-pci,netdev=wan,romfile=)
dir=$PWD
mkfifo "$dir/in"
exec 4<>"$dir/in"
log="$PWD/$phase-$ram.serial"
"${cmd[@]}" <"$dir/in" 4>&- >"$log" 2>&1 &
vm=$!
cleanup() {
  local rc=$?
  kill "$vm" 2>/dev/null || :
  wait "$vm" 2>/dev/null || :
  exec 4>&-
  unlink "$dir/in"
  if [[ -f $dir/body ]]; then unlink "$dir/body"; fi
  if (( rc != 0 )); then tail -20 "$log" >&2; fi
}
trap cleanup EXIT
trap 'exit 1' TERM INT
send() { printf '%s\r' "$*" >&4; }
mark() { offset=$(wc -c <"$log"); }
recent() { tail -c "+$((offset+1))" "$log" | tr -d '\r'; }
expect() {
  local end=$((SECONDS+${2:-110}))
  until recent | grep -E "$1" >/dev/null; do
    if ! kill -0 "$vm" 2>/dev/null || (( SECONDS >= end )); then
      echo "Timeout or QEMU exit at $1" >&2
      return 1
    fi
    sleep 1
  done
}
call() {
  local id="RES${RANDOM}END"
  mark
  send "$*; printf '\\n%s=%s\\n' '$id' \$?"
  expect "^$id=[0-9]+$" 480
  recent | grep '^PW_STATS' || :
  recent | grep -x "$id=0" >/dev/null
}
boot() {
  expect 'Please press Enter to activate this console' 360
  sleep 2
  send
  sleep 1
  call 'test -f /etc/openwrt_release && test "$(cat /sys/block/vdb/serial)" = PWTEST'
  if [[ ${1:-} != external ]]; then
    call 'mkdir -p /mnt/pw && mount -t ext4 /dev/vdb /mnt/pw'
  fi
  call 'for i in $(seq 1 210); do ubus list network.interface.lan 2>/dev/null | grep -q lan && break; sleep 1; done; ubus list network.interface.lan | grep -q lan'
  if [[ ${1:-} == external ]]; then
    call 'for n in $(seq 1 65); do test -s /tmp/pw-storage.ready && break; sleep 1; done; test -s /tmp/pw-storage.ready'
  fi
  echo "PASS $arch $ram boot"
}
step() {
  echo "Start $1"
  call "sh /mnt/pw/guest.sh $1"
  echo "PASS $arch $ram $1"
}
request() {
  curl -q -s --noproxy '' -o "$dir/body" -w '%{http_code}' --max-time 6 --proxy "http://127.0.0.1:$port" "$@" http://192.0.2.1/check
}
lan() {
  local end=$((SECONDS+120))
  while (( SECONDS < end )); do
    if [[ $(request || :) == 407 && $(request --proxy-user nahashed:fixture-only || :) == 200 ]] && grep -qx wan-pass "$dir/body"; then
      echo "PASS $arch $ram LAN 407 and 200"; return
    fi
    sleep 1
  done
  echo 'LAN check failed'; return 1
}
offset=0
boot
if [[ $phase == small ]]; then
  step setup
  step check
  lan
  mark
  send 'sync; reboot'
  sleep 3
  boot
  step check
  lan
  step kill
  lan
  step down
  sleep 4
  [[ $(request --proxy-user nahashed:fixture-only || :) != 200 ]]
  step up
  lan
  echo "PASS $arch $ram WAN"
fi
if [[ $phase == upgrade ]]; then
  step check
  step upgrade
  mark
  send 'sysupgrade /tmp/fw.img.gz'
  sleep 6
  boot
  step restore
  step external
  step check
  lan
  mark
  send 'sync; reboot'
  sleep 3
  boot external
  step check
  lan
fi
call 'sync'
sleep 1
echo "PASS $arch $ram $phase"
