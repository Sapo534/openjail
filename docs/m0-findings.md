# M0 findings

Date: 2026-12-12
Host: Arch Linux, kernel 7.3.8-zen1-1-zen, systemd 262 (262.2-1-arch),
bubblewrap 0.13.1, cgroup v2, `/` and `/home` on ext4, no `prjquota`,
`/tmp` on tmpfs. Host uid 1000.

Reproduce with `./spike/run.sh`. Full output: `docs/m0-run.log`.
Result: **22/22 checks passed**, no host files modified.

## Verified sandbox specification

Slice and limits (created before the first session, so no race):

```bash
systemctl --user start openjail-<name>.slice
systemctl --user set-property openjail-<name>.slice \
  MemoryMax=... MemoryHigh=... MemorySwapMax=... TasksMax=... CPUQuota=...
```

Session:

```bash
systemd-run --user --scope --quiet --collect --expand-environment=no \
  --slice=openjail-<name>.slice -- \
  bwrap \
    --unshare-all --unshare-user --disable-userns \
    --clearenv --setenv PATH /usr/bin --setenv HOME /home/agent \
    --setenv TERM dumb --setenv LANG C.UTF-8 \
    --proc /proc --dev /dev \
    --tmpfs /run \
    --size 268435456 --tmpfs /tmp \
    --tmpfs /home --bind <jail>/home /home/agent \
    --bind <workspace> <workspace> --chdir <workspace> \
    ( --ro-bind /usr /usr
      | --overlay-src /usr --tmp-overlay /usr
      | --overlay-src /usr --overlay <jail>/usr-rw <jail>/usr-work /usr ) \
    --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind /etc/passwd /etc/passwd ...   # curated allowlist only
    --new-session --die-with-parent -- <cmd>
```

## Results

| Check | Observed |
| --- | --- |
| identity | `id -u` = 1000 inside, not 0 |
| env | only PATH, HOME, TERM, LANG (+ PWD, SHLVL, `_`) |
| host home | `/home/sapo` absent, jail home empty |
| `SSH_AUTH_SOCK` | unset |
| `/run` | empty tmpfs (no docker.sock, no D-Bus, no ssh-agent) |
| `/usr` | read-only |
| network | connect to `1.1.1.1:53` fails (no route) |
| nested userns | `unshare -U` fails |
| `/tmp` | writing 400M into a 256M tmpfs fails with ENOSPC |
| ephemeral `/usr` | writable; host `/usr` unchanged |
| persistent `/usr` | write survives a second session; host `/usr` unchanged |
| `MemoryMax=192M` + 512M alloc | killed (exit 137/143), `memory.current` back to 0.9M |
| `TasksMax=32` | `fork()` fails after 29 children |
| `CPUQuota=50%` | 2047 ms of CPU per 4000 ms wall (`cpu.max = 50000 100000`) |
| aggregate, two 150M sessions, `MemoryMax=220M` | `memory.peak` = 230686720 = exactly the limit; one session killed |
| `systemctl --user stop <slice>` | running session terminated |

## Surprises that changed the design

1. **`systemd-run` expands `$VAR`/`${VAR}` in the command line by default**
   (systemd >= 254). Any agent command containing `$HOME` or a shell
   parameter is mangled or rejected with
   `Invalid environment variable name evaluates to an empty string`.
   `--expand-environment=no` is mandatory in the launcher, not cosmetic.

2. **Slice names nest on `-`.** `openjail-spike.slice` becomes a child of
   `openjail.slice`; `openjail-spike-agg.slice` becomes a child of
   `openjail-spike.slice`, i.e. an extra level and a different cgroup path.
   Consequence: jail names are restricted to `^[a-z0-9][a-z0-9_]{0,31}$`,
   and cgroup paths are computed, never guessed.

3. **`--size` applies to the *next* argument**: `--size N --tmpfs /tmp`.
   The reverse order silently creates an unlimited tmpfs.

4. **`memory.peak` must be read before the slice is stopped** and is only
   trustworthy on a fresh slice. Historical peaks survive limit changes and
   made a first version of the aggregate test lie.

5. **`bytearray(n)` alone does not charge memory.** Large allocations are
   lazily backed by zero pages; every page must be touched before the cgroup
   accounts for it. Our tests now write one byte per 4 KiB page. This also
   means "allocation succeeded" is not "memory was used".

6. **OOM exit code is not stable**: observed both 137 (SIGKILL) and 143
   (SIGTERM) through `systemd-run --scope`. Never pattern-match one code;
   treat non-zero plus missing output as a kill.

7. **Implicit slices are not always garbage-collected.** A slice created as
   a dependency of a transient scope is removed when it empties, but a slice
   started explicitly with `systemctl start` can stay active with zero
   children. `destroy` must stop the slice explicitly and be idempotent.

8. **bwrap maps the caller to the same uid** (`uid_map: 1000 0 1`), so the
   sandbox runs as uid 1000 inside and files on the shared workspace keep
   normal ownership. No root inside by default.

## Design decisions confirmed

- Zero root: everything above runs as the user, no sudo, no setuid helper.
- Per-jail slice with aggregate limits; per-session scopes inside it.
- `--disable-userns` is cheap and blocks the most popular sandbox-escape
  path; keep it on by default.
- Unprivileged overlayfs (kernel >= 5.11) is the way to give an agent a
  writable `/usr` without root and without touching the host.
- `/run` as an empty tmpfs is the single most effective secret-hiding step:
  docker socket, user D-Bus, ssh-agent and Wayland all disappear at once.

## Open for M1

- `LimitNOFILE` is an exec property, not a cgroup one: a scope rejects it with
  `Unknown assignment`. Resolved in M1 by wrapping bwrap in
  `prlimit --nofile=N`.
- `MemoryHigh` behaviour under pressure was not tested (only `MemoryMax`).
- A real disk quota still needs a root helper or a loop mount; M0 confirms
  there is no unprivileged path on ext4 without `prjquota`.
- Seccomp profile shape (`--seccomp`) is deferred to M3.
