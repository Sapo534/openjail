# Configuration

OpenJail reads configuration in four layers, highest priority last:

1. **built-in defaults** (in `src/openjail/config.py`)
2. **global**: `~/.config/openjail/config.toml` - default profile and policy ceilings
3. **project**: `.openjail/config.toml` - committed, declares environments
4. **CLI flags** (`--profile` at `init`/`create`)

Profiles are named bundles of defaults. Built-in profiles live in
`src/openjail/profiles/`; a file with the same name in
`~/.config/openjail/profiles/` overrides the built-in one.

## Project file

```toml
version = 1

[defaults]
profile = "opencode"

[env.opencode]
profile = "opencode"
workspace = "."
workspace_mode = "rw"        # rw | ro
usr = "persistent"           # ro | ephemeral | persistent
git = "rw"                   # rw | ro | unmounted

[env.opencode.resources]
cpu_quota = "400%"           # 100% == one core
memory_max = "6G"
memory_high = "5G"           # must be <= memory_max
swap_max = "0"
tasks_max = 1024             # threads, not processes
nofile = 8192                # rlimit, applied per session
tmp_size = "512M"            # tmpfs mounted at /tmp

[env.opencode.storage]
soft_max = "30G"             # bookkeeping only, no hard quota

[env.opencode.network]
mode = "off"                 # off | proxy
allow = []                   # hostnames or *.suffix (proxy mode only)
ports = [443, 80]
allow_private = false        # allow loopback/private targets

[env.opencode.secrets]
allow = []                   # absolute paths, constrained by the global policy

[env.opencode.security]
seccomp = "default"         # off | default | strict

[env.opencode.vars]
LANG = "C.UTF-8"
```

Unknown keys are rejected, so a typo cannot silently weaken the sandbox.

## Profiles

| Profile | Use |
| --- | --- |
| `opencode` | interactive coding agent: persistent `/usr`, 6G/5G, 1024 tasks |
| `minimal` | read-only `/usr`, 2G/1536M, 256 tasks |
| `untrusted` | ephemeral `/usr`, 1G/768M, 128 tasks, `.git` read-only |

Add your own in `~/.config/openjail/profiles/<name>.toml` with the same keys as
an `[env.<name>]` table.

## Global policy

`~/.config/openjail/config.toml` sets ceilings that a project config can only
narrow, never widen. This matters because `.openjail/config.toml` arrives with a
clone.

```toml
[defaults]
profile = "opencode"

[policy]
network_modes        = ["off"]
egress_allow         = []
allow_writable_usr   = true
allow_persistent_usr = true
allow_seccomp_off    = false
allow_open_network   = false
max_memory           = "16G"
max_high             = "16G"
max_tasks            = 2048
max_cpu_quota        = "800%"
max_tmp_size         = "2G"
secrets_paths        = []
```

Defaults when the file is absent are exactly the values above, except
`secrets_paths = []` which denies all secrets.

A violation exits with code 4 and names the field and the ceiling.

## Security level

`[security].seccomp` selects the syscall denylist:

| Level | Meaning |
| --- | --- |
| `default` | block ~40 dangerous syscalls (`ptrace`, `bpf`, `keyctl`, `io_uring_*`, mount API, `setns`/`unshare`, ...) |
| `strict` | `default` plus `kcmp`, `pidfd_getfd`, `memfd_secret` (the `untrusted` profile uses this) |
| `off` | no filter; requires `allow_seccomp_off = true` in the global policy |

The denylist currently covers x86_64. On other architectures `create` fails
with a clear message instead of silently running unfiltered; set
`allow_seccomp_off = true` if you accept the weaker sandbox.

## Secrets

Secrets are opt-in twice: the project must list the path and the global policy
must allow it.

```toml
# ~/.config/openjail/config.toml
[policy]
secrets_paths = ["/home/you/.local/share/opencode"]
```

```toml
# .openjail/config.toml
[env.opencode.secrets]
allow = ["/home/you/.local/share/opencode/auth.json"]
```

At `create` the file is copied into the instance with mode `0600` and mounted
read-only. Paths inside your home are mapped to the same relative path under the
jail home (`/home/agent/...`), so tools find their own config. Paths outside the
home keep their absolute path.

Secrets are re-copied on every `create`/`enter`, so a rotated token is picked up
without rebuilding.

## Network

`off` is the default. `proxy` is accepted only when the global policy lists
it in `network_modes`, and every host in `allow` must be covered by
`policy.egress_allow` - a repository can narrow the list but never add a
destination on its own. Wildcards (`*.example.com`) match subdomains only.
The proxy resolves names on the host, pins the address, rejects private
addresses by default and logs every decision. See [egress.md](egress.md).

`open` uses `slirp4netns` NAT (host loopback blocked, internet open) and
additionally requires `allow_open_network = true` in the global policy and the
`slirp4netns`/`unshare` binaries. The session runs as uid 0 inside the user
namespace with `CapEff=0`. `allow`, `ports` and `allow_private` are only valid
with `mode = "proxy"`.

The bridge and the filtering proxy start with the session and exit with it;
`inspect` shows the audit log path.

## Git modes

The workspace is shared with the host; that is the main trust boundary (see
[limitations](limitations.md)).

- `rw` - the agent can commit (default for `opencode`)
- `ro` - `.git` is mounted read-only; the agent can read history but cannot
  plant hooks (default for `untrusted`)
- `unmounted` - `.git` is replaced with an empty tmpfs

## Workspace

`workspace` is relative to the project root and must stay inside it. Absolute
paths and `..` are rejected. If it does not exist, `create` fails with a clear
message; OpenJail never creates directories in your repository behind your back.

## Environment variables

`[env.<name>.vars]` adds variables inside the jail. `HOME`, `OPENJAIL_JAIL` and
anything that is not a valid variable name are rejected. A fixed set is always
set: `PATH`, `HOME=/home/agent`, `TERM`, `USER`, `LOGNAME`, `SHELL`, `LANG`,
`OPENJAIL_JAIL=1`.

## What `create` writes

`create` appends a missing `[env.<name>]` block to `.openjail/config.toml` - a
pure append under `flock`, so comments and formatting are preserved. No other
command writes the project config; `destroy` never touches it.
