# OpenJail

Isolated, disposable Linux environments for AI agents, built on `bubblewrap`,
`systemd` and cgroup v2. No daemon, no setuid helper, no root required.

> Not affiliated with the dormant `waneck/openjail` project (2016), which is an
> unrelated sandbox with the same name.

**Status: M4 (v0.4.0).** Proxy egress with an allowlist and an explicit
slirp-NAT `open` mode. Declarative project config, zero-root sandbox,
aggregate cgroup limits, lifecycle commands, drift detection, a seccomp
denylist and `/proc` masking. Read
[docs/limitations.md](docs/limitations.md) before trusting it with hostile code.

## Why

Agents read code they did not write. One prompt injection in a README is enough
for an agent to try to read your SSH keys, phone home, or fork-bomb the machine.
OpenJail gives the agent autonomy inside a boundary and takes the host out of
reach.

## Requirements

- Linux with cgroup v2 and unprivileged user namespaces
- `bubblewrap` >= 0.9 (unprivileged overlay support)
- `systemd` >= 254 (for `systemd-run --expand-environment=no`)
- a systemd user manager with `cpu memory pids` delegated (default on Arch)

Run `openjail doctor --security` to check.

## Quick start

```bash
pip install -e .
mkdir myproject && cd myproject
git init

openjail init --env opencode --profile opencode
openjail create opencode
openjail enter opencode            # interactive shell inside
openjail run opencode -- npm test  # one-off command
openjail status
openjail inspect opencode
openjail destroy opencode          # config stays; recreate any time
```

## Commands

| Command | What it does |
| --- | --- |
| `init [--env NAME] [--profile P]` | create `.openjail/` (project config, id, gitignore) |
| `create <env> [--profile P]` | materialize runtime; appends `[env.NAME]` if missing |
| `enter <env> [-- cmd]` | interactive session (or command) |
| `run <env> -- cmd` | non-interactive command |
| `status [<env>] [--json]` | declared / created / running / drift |
| `list` | compact list |
| `inspect <env> [--json]` | cgroup values, sessions, mounts, disk, pressure |
| `diff [<env>] [--json]` | config vs applied vs live; exit 1 on drift |
| `apply [<env>|--all] [--dry-run]` | sync the runtime without a session |
| `reset <env> [--yes] [--force]` | wipe home and overlays, keep the config |
| `prune [--dry-run] [--yes] [--force]` | remove orphaned runtime and slices |
| `config [--global] [--print]` | open or print a config file |
| `projects [--json]` | every instance on this machine |
| `destroy <env> [--force]` | stop sessions and remove runtime (config kept) |
| `doctor [--security]` | host prerequisites, policy, live probe |

`enter` and `run` re-apply the limits from the config before every session, so
there is no "forgot to apply" state. See [docs/cli.md](docs/cli.md).

## How it works

```
project/.openjail/config.toml      committed, declarative, the only source of truth
~/.config/openjail/config.toml     global policy ceilings
~/.local/share/openjail/           runtime state (home, overlay, secrets, meta)

systemd slice  openjail.slice
  └ openjail-<project>-<env>.slice        MemoryMax / TasksMax / CPUQuota (aggregate)
      └ openjail-<project>-<env>-<pid>.scope   one session
```

Inside a session:

- `bwrap --unshare-all --unshare-user --disable-userns`
- `/usr` read-only, or a private overlay (`ephemeral` / `persistent`)
- `/run` empty tmpfs, `/tmp` sized tmpfs, minimal `/dev`, fresh `/proc`
- no `/sys`, no host home, no Docker socket, no D-Bus, no SSH agent
- network namespace with no route out; `proxy` mode adds a loopback bridge to
  a filtering host proxy with an allowlist, DNS pinning and an audit log;
  `open` mode adds slirp NAT (host loopback blocked, uid 0 inside) and is
  marked unsafe
- seccomp denylist (`ptrace`, `bpf`, `keyctl`, `io_uring`, mount API, ...)
  and kernel-internal `/proc` files masked
- cgroup limits on the slice, shared by all sessions of the environment

## Development

```bash
python3 -m venv .venv
.venv/bin/pip install -e . pytest ruff
.venv/bin/ruff check src tests
.venv/bin/pytest
```

M0 measurements and the surprising bits (`systemd-run` env expansion, slice name
nesting, tmpfs accounting) are in [docs/m0-findings.md](docs/m0-findings.md).

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
