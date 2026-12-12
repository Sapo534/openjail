# Limitations

OpenJail protects the host from an agent. It does not protect the workspace from
the agent, and it cannot protect you from code you later run outside the jail.
Read this before running anything you do not trust.

## Tested isolation (M0/M1)

Verified on the development host and covered by `tests/integration`:

- no host home, no `~/.ssh`, no `~/.aws`, no user D-Bus, no Docker socket,
  no SSH agent, no Wayland/X11 (empty `/run`, cleared environment)
- no network namespace route out; DNS does not resolve
- `CapEff=0`, `NoNewPrivs=1`, `Seccomp=2`; `mount`, `chown` and `/proc/sys`
  writes are denied
- host PIDs are not addressable: `kill -0 <host pid>` returns `ESRCH`
- nested user namespaces are refused (`--disable-userns`)
- `/usr` is read-only unless an overlay is requested; the host `/usr` is untouched
- `/tmp` is a sized tmpfs; tmpfs usage is charged to the memory cgroup
- memory, CPU and task limits apply to the slice and aggregate across sessions
- stopping the slice terminates every session

## Not protected

### The kernel is shared

OpenJail uses namespaces, not a VM. A kernel vulnerability is an escape. Since
M3 a classic-BPF filter (`Seccomp=2`) blocks the syscalls behind the common
escape and data-leak classes: `ptrace`, `bpf`, `perf_event_open`, `keyctl`,
`io_uring_*`, `userfaultfd`, `process_vm_*`, the mount API, `setns`/`unshare`,
`open_by_handle_at`, `kexec_*`, module loading, `quotactl`, clock changes and
`reboot`. Kernel-internal `/proc` files (`kcore`, `keys`, `kallsyms`,
`sysrq-trigger`, `timer_list`) are masked with an empty file.

The denylist is not a proof of safety: a syscall outside the list that the
kernel mishandles is still reachable, and the filter does not isolate the
kernel itself. An allowlist is future work.

For genuinely hostile code use a VM (Firecracker, QEMU, gVisor). OpenJail is a
convenience layer for agents, not a replacement for that boundary.

### The workspace is shared and writable

An agent can write `.git/hooks/*`, `package.json` scripts, `Makefile` targets,
`.envrc`, CI configs. When **you** later run `git checkout`, `npm install` or
`cd` on the host, that code runs with your privileges. This needs no exploit.

Mitigations: `git = "ro"` (or `unmounted`), `workspace_mode = "ro"`, review
changes before building outside the jail, and prefer building inside the jail.

### Secrets you hand over

If you mount `auth.json` and later enable network access, the agent can send it
anywhere the network allows. Mount only what the agent needs, and remember that
the sandbox does not inspect what is inside the files you give it.

### Open networking

With `network.mode = "open"` the jail gets a `slirp4netns` NAT with host
loopback blocked. It can reach the LAN and the internet, and it runs as
**uid 0 inside the user namespace with `CapEff=0`** (the host filesystem sees
the real user). There is no allowlist and no TLS inspection. This is a
deliberate escape hatch for package installation, gated by
`allow_open_network`, not a weaker form of isolation.

### Disk

There is no hard disk quota without root on ext4 (`prjquota` is usually off and
loop-mounting needs CAP_SYS_ADMIN). `storage.soft_max` is bookkeeping: `status`
and `inspect` report usage but do not stop a runaway `usr-rw` overlay.

### Host-wide resources cgroups do not cover

- `fs.inotify.max_user_instances` is per user (1024 on the dev host); a jail can
  exhaust it for the whole session.
- AIO, keyrings, file locks and epoll have no per-cgroup limits.
- The `io` controller is not delegated to the user manager, so disk I/O cannot be
  throttled without root.

### Tools that size themselves by the host

JVM and Node read the host's RAM and may allocate far beyond `memory.max`,
resulting in an OOM kill that looks like a crash. Set explicit limits
(`--max-old-space-size`, `--max-semi-space-size`) in `[env.<name>.vars]`.
Because `/sys` is not mounted, container-aware runtimes cannot see the cgroup.

### Git history

The agent can read everything committed to the workspace, including secrets that
were committed in the past and never removed from history.

### Time and side channels

No time namespace (planned post-MVP), so timestamps match the host. Side channels
are not addressed; they are not a practical concern for LLM agents but matter for
covert exfiltration when network access is enabled.

## Roadmap

- **M3 (done)**: seccomp denylist, `/proc` masking, `RLIMIT_CORE=0`.
- **Later**: seccomp allowlist and Landlock as a second layer.
- **M4a (done)**: host-side filtering proxy, allowlist, DNS pinning and the
  policy ceiling.
- **M4b (done)**: in-jail bridge, per-session proxy and audit log.
- **M4c (done)**: `open` mode (host network namespace) with a double policy
  gate and an explicit unsafe marker.
- **Later**: hard disk quota through a root helper or loop mount, time namespace.
