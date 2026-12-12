#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# M0 spike for OpenJail.
#
# Validates the runtime assumptions behind the design on a real host:
# unprivileged namespaces, curated mount policy, writable /tmp and /usr
# (overlay), cgroup v2 limits via a systemd user slice, aggregation across
# sessions, and that the host filesystem stays untouched.
#
# Everything is written under /tmp/opencode/openjail-m0 and removed on exit.
# The transient slice openjail-spike.slice is stopped on exit.
#
# Exit code: 0 if every check passed, 1 otherwise.

set -Eeuo pipefail

ROOT="${ROOT:-/tmp/opencode/openjail-m0}"
JAIL="$ROOT/jail"
WS="$ROOT/workspace"
SLICE="openjail-spike.slice"
AGG_SLICE="openjail-agg.slice"
TARGET_SLICE="$SLICE"
HOST_UID="$(id -u)"
# Slice names nest by "-", so openjail-spike.slice lives under openjail.slice.
CG_ROOT="/sys/fs/cgroup/user.slice/user-${HOST_UID}.slice/user@${HOST_UID}.service"
CG_SLICE="$CG_ROOT/openjail.slice/$SLICE"

case "$ROOT" in
  /tmp/opencode/openjail-m0) : ;;
  *) printf 'refusing to use unexpected ROOT: %s\n' "$ROOT" >&2; exit 1 ;;
esac

PASS=0
FAIL=0
OUT=""
RC=0

die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }
section() { printf '\n== %s ==\n' "$*"; }
ok() { PASS=$((PASS + 1)); printf 'PASS  %s\n' "$*"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL  %s\n' "$*"; }
note() { printf '      %s\n' "$*"; }

cleanup() {
  systemctl --user stop "$SLICE" >/dev/null 2>&1 || true
  systemctl --user stop "$AGG_SLICE" >/dev/null 2>&1 || true
  rm -rf -- "$ROOT"
}
trap cleanup EXIT

capture() {
  set +e
  OUT="$("$@" 2>&1)"
  RC=$?
  set -e
}

reset_limits() {
  systemctl --user set-property "$SLICE" \
    MemoryMax=infinity MemoryHigh=infinity MemorySwapMax=infinity \
    TasksMax=infinity CPUQuota= >/dev/null 2>&1 || true
}

# sbx MODE CMD... -> runs CMD inside the sandbox, in the spike slice.
# MODE: ro | ephemeral | persistent (writable /usr strategy)
sbx() {
  local mode="$1"
  shift
  local -a args=(
    --unshare-all --unshare-user --disable-userns
    --clearenv
    --setenv PATH /usr/bin
    --setenv HOME /home/agent
    --setenv TERM dumb
    --setenv LANG C.UTF-8
    --proc /proc
    --dev /dev
    --tmpfs /run
    --size 268435456 --tmpfs /tmp
    --tmpfs /home --bind "$JAIL/home" /home/agent
    --bind "$WS" "$WS" --chdir "$WS"
  )

  case "$mode" in
    ro) args+=(--ro-bind /usr /usr) ;;
    ephemeral) args+=(--overlay-src /usr --tmp-overlay /usr) ;;
    persistent) args+=(--overlay-src /usr --overlay "$JAIL/usr-rw" "$JAIL/usr-work" /usr) ;;
    *) die "unknown usr mode: $mode" ;;
  esac

  args+=(--symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64)

  local f
  for f in passwd group nsswitch.conf ld.so.cache localtime os-release; do
    if [ -e "/etc/$f" ]; then
      args+=(--ro-bind "/etc/$f" "/etc/$f")
    fi
  done
  if [ -d /etc/ssl/certs ]; then
    args+=(--ro-bind /etc/ssl/certs /etc/ssl/certs)
  fi
  if [ -e /etc/ssl/openssl.cnf ]; then
    args+=(--ro-bind /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf)
  fi

  args+=(--new-session --die-with-parent -- "$@")
  # systemd >= 254 expands $VAR/${VAR} in the command line by default, which
  # mangles agent commands; this flag is mandatory, not cosmetic.
  systemd-run --user --scope --quiet --collect --expand-environment=no \
    --slice="$TARGET_SLICE" -- bwrap "${args[@]}"
}

# ---------------------------------------------------------------------------
section "preflight"

command -v bwrap >/dev/null || die "bubblewrap is not installed"
command -v systemd-run >/dev/null || die "systemd-run is missing"
[ "$(stat -fc %T /sys/fs/cgroup)" = "cgroup2fs" ] || die "cgroup v2 is required"
systemctl --user show-environment >/dev/null 2>&1 || die "no systemd user manager"

note "bwrap:  $(bwrap --version)"
note "systemd: $(systemctl --version | head -1)"
note "host uid: $HOST_UID"

rm -rf -- "$ROOT"
mkdir -p "$JAIL/home" "$JAIL/usr-rw" "$JAIL/usr-work" "$WS"

systemctl --user start "$SLICE"
ok "slice $SLICE started"

# ---------------------------------------------------------------------------
section "1. baseline sandbox"

capture sbx ro sh -c '
  printf "uid=%s\n" "$(id -u)"
  printf "home_entries=%s\n" "$(ls -A /home/agent | wc -l)"
  printf "host_home=%s\n" "$(if [ -e /home/sapo ]; then echo visible; else echo absent; fi)"
  printf "ssh_agent_entries=%s\n" "$(env | grep -c '^SSH_AUTH_SOCK=' || true)"
  printf "run_entries=%s\n" "$(ls -A /run | wc -l)"
  printf "hostname=%s\n" "$(cat /proc/sys/kernel/hostname)"
  printf "usr_write=%s\n" "$(if touch /usr/m0-canary 2>/dev/null; then echo WRITABLE; else echo ro; fi)"
'
if [ "$RC" -eq 0 ]; then
  grep -qx "uid=$HOST_UID" <<<"$OUT" && ok "runs as host uid, not root" || bad "unexpected uid: $OUT"
  grep -qx 'home_entries=0' <<<"$OUT" && ok "jail home is empty" || bad "jail home not empty"
  grep -qx 'host_home=absent' <<<"$OUT" && ok "host home is not mounted" || bad "host home is visible"
  grep -qx 'ssh_agent_entries=0' <<<"$OUT" && ok "SSH_AUTH_SOCK is cleared" || bad "SSH_AUTH_SOCK leaked"
  grep -qx 'run_entries=0' <<<"$OUT" && ok "/run is an empty tmpfs" || bad "/run exposes host sockets"
  grep -qx 'usr_write=ro' <<<"$OUT" && ok "/usr is read-only" || bad "/usr is writable"
else
  bad "baseline sandbox failed to start: $OUT"
fi

# ---------------------------------------------------------------------------
section "2. network is off"

capture sbx ro python3 -c '
import socket
try:
    socket.create_connection(("1.1.1.1", 53), 1)
    print("net=open")
except OSError:
    print("net=closed")
'
if [ "$RC" -eq 0 ] && grep -qx 'net=closed' <<<"$OUT"; then
  ok "no egress from the sandbox"
else
  bad "network reachable or probe failed: $OUT"
fi

# ---------------------------------------------------------------------------
section "3. nested user namespaces are denied"

capture sbx ro unshare -U true
if [ "$RC" -ne 0 ]; then
  ok "unshare -U denied (--disable-userns)"
else
  bad "nested user namespace was allowed"
fi

# ---------------------------------------------------------------------------
section "4. ephemeral writable /usr"

capture sbx ephemeral sh -c 'echo probe > /usr/m0-ephemeral && cat /usr/m0-ephemeral'
if [ "$RC" -eq 0 ] && grep -qx 'probe' <<<"$OUT"; then
  ok "wrote to /usr inside the sandbox"
else
  bad "ephemeral overlay write failed: $OUT"
fi
if [ ! -e /usr/m0-ephemeral ]; then
  ok "host /usr stayed clean"
else
  bad "host /usr was modified"
fi

# ---------------------------------------------------------------------------
section "5. persistent writable /usr"

capture sbx persistent sh -c 'echo first-session > /usr/m0-persist && echo write=ok'
if [ "$RC" -eq 0 ] && grep -qx 'write=ok' <<<"$OUT"; then
  ok "persistent overlay write"
else
  bad "persistent overlay write failed: $OUT"
fi

capture sbx persistent sh -c 'cat /usr/m0-persist'
if [ "$RC" -eq 0 ] && grep -qx 'first-session' <<<"$OUT"; then
  ok "write survived into a second session"
else
  bad "persistent overlay did not persist: $OUT"
fi
if [ ! -e /usr/m0-persist ]; then
  ok "host /usr stayed clean"
else
  bad "host /usr was modified"
fi

# ---------------------------------------------------------------------------
section "6. /tmp size limit"

capture sbx ro sh -c 'dd if=/dev/zero of=/tmp/fill bs=1M count=400 2>/dev/null; printf "dd_rc=%s\n" "$?"'
if [ "$RC" -eq 0 ] && ! grep -qx 'dd_rc=0' <<<"$OUT"; then
  ok "writing past the tmpfs size failed"
else
  bad "tmpfs size limit not enforced: $OUT"
fi

# ---------------------------------------------------------------------------
section "7. memory limit"

reset_limits
systemctl --user set-property "$SLICE" MemoryMax=192M MemorySwapMax=0 TasksMax=256
capture sbx ro python3 -c 'a = bytearray(512 * 1024 * 1024); print("allocated")'
if [ "$RC" -ne 0 ] && ! grep -q 'allocated' <<<"$OUT"; then
  ok "512M allocation under MemoryMax=192M was killed (exit $RC)"
else
  bad "memory limit not enforced: rc=$RC out=$OUT"
fi
mem_now="$(systemctl --user show "$SLICE" -p MemoryCurrent --value)"
note "slice MemoryCurrent after kill: ${mem_now} bytes"
if [ "${mem_now:-0}" -lt 100000000 ]; then
  ok "cgroup memory released after the kill"
else
  bad "memory accounting still high: $mem_now"
fi

# ---------------------------------------------------------------------------
section "8. pid limit"

reset_limits
systemctl --user set-property "$SLICE" TasksMax=32
capture sbx ro python3 -c '
import os, time
kids = []
try:
    for _ in range(300):
        pid = os.fork()
        if pid == 0:
            time.sleep(3)
            os._exit(0)
        kids.append(pid)
except OSError as exc:
    print(f"fork-failed-after={len(kids)} errno={exc.errno}")
else:
    print("fork-never-failed")
for pid in kids:
    try:
        os.waitpid(pid, 0)
    except ChildProcessError:
        pass
print("done")
'
if grep -q 'fork-failed-after=' <<<"$OUT"; then
  ok "fork stopped by TasksMax=32 ($(grep -o 'fork-failed-after=[0-9]*' <<<"$OUT"))"
else
  bad "pid limit not enforced: $OUT"
fi

# ---------------------------------------------------------------------------
section "9. cpu quota"

reset_limits
systemctl --user set-property "$SLICE" CPUQuota=50%
u0="$(awk '/^usage_usec/{print $2}' "$CG_SLICE/cpu.stat")"
capture sbx ro python3 -c '
import time
t = time.monotonic()
while time.monotonic() - t < 4.0:
    pass
print("burned")
'
u1="$(awk '/^usage_usec/{print $2}' "$CG_SLICE/cpu.stat")"
used_us=$((u1 - u0))
note "slice cpu.max: $(cat "$CG_SLICE/cpu.max"); cpu used in 4s wall: ${used_us}us"
if [ "$used_us" -ge 1400000 ] && [ "$used_us" -le 2900000 ]; then
  ok "4s of spinning used $((used_us / 1000))ms of CPU at CPUQuota=50%"
else
  bad "cpu quota not enforced: ${used_us}us used, out=$OUT"
fi

# ---------------------------------------------------------------------------
section "10. limits aggregate across sessions"

# A dedicated slice so memory.peak starts at zero and cannot inherit history
# from the earlier limit tests.
AGG_CG="$CG_ROOT/openjail.slice/$AGG_SLICE"
systemctl --user start "$AGG_SLICE"
systemctl --user set-property "$AGG_SLICE" MemoryMax=220M MemorySwapMax=0
TARGET_SLICE="$AGG_SLICE"
note "aggregate slice memory.max: $(cat "$AGG_CG/memory.max") bytes"

# bytearray() alone is backed by lazy zero pages; touching every page is
# required for the allocation to actually be charged to the cgroup.
sbx ro python3 -c '
import time
a = bytearray(150 << 20)
for i in range(0, len(a), 4096):
    a[i] = 1
print("a-alloc", flush=True)
time.sleep(8)
' >"$ROOT/session-a.log" 2>&1 &
a_pid=$!
sleep 1.5
capture sbx ro python3 -c '
a = bytearray(150 << 20)
for i in range(0, len(a), 4096):
    a[i] = 1
print("b-alloc")
'
set +e
wait "$a_pid"
a_rc=$?
set -e
TARGET_SLICE="$SLICE"
peak="$(cat "$AGG_CG/memory.peak" 2>/dev/null || echo 0)"
systemctl --user stop "$AGG_SLICE" >/dev/null 2>&1 || true
note "peak with two 150M sessions under MemoryMax=220M: $peak bytes; session A exit $a_rc"
if [ "$peak" -le 240000000 ] && { [ "$a_rc" -ne 0 ] || ! grep -q 'b-alloc' <<<"$OUT"; }; then
  ok "the two sessions together never exceeded the slice limit"
else
  bad "limits did not aggregate: peak=$peak a_rc=$a_rc a=$(cat "$ROOT/session-a.log") b=$OUT"
fi

section "11. stopping the slice kills sessions"

reset_limits
sbx ro sh -c 'echo hold; sleep 60' >"$ROOT/session-hold.log" 2>&1 &
hold_pid=$!
sleep 1
if grep -q hold "$ROOT/session-hold.log"; then
  ok "session started"
else
  bad "session did not start: $(cat "$ROOT/session-hold.log")"
fi

systemctl --user stop "$SLICE"
for _ in $(seq 1 30); do
  if ! kill -0 "$hold_pid" 2>/dev/null; then
    break
  fi
  sleep 0.1
done
if ! kill -0 "$hold_pid" 2>/dev/null; then
  ok "slice stop terminated the session"
else
  bad "session survived slice stop"
fi
wait "$hold_pid" 2>/dev/null || true

# ---------------------------------------------------------------------------
section "summary"

printf 'passed: %d\nfailed: %d\n' "$PASS" "$FAIL"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
