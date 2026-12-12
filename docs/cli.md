# CLI reference

`openjail --version` prints the installed version. All commands accept `-C PATH`
before the subcommand and discover `.openjail/` by walking up from the current
directory, like Git.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | usage error |
| 2 | invalid configuration |
| 3 | host/runtime failure (bwrap, systemd, cgroup) |
| 4 | global policy violation |
| 5 | not found (project, environment, runtime) |
| 6 | busy (live sessions) |
| 7 | already exists |

A session launched through `enter`/`run` returns the exit code of the command
inside (for example 137 after an OOM kill).

## init

```bash
openjail init [--env NAME] [--profile NAME]
```

Creates `.openjail/` in the current directory:

- `config.toml` - committed; `[defaults]` plus an optional `[env.NAME]`
- `.gitignore` - `*`, `!.gitignore`, `!config.toml`
- `.openjail-id` - random id, ignored by git; identifies the runtime instance

Refuses if `.openjail/` already exists and warns when a parent directory is
already a project.

## create

```bash
openjail create <env> [--profile NAME]
```

If `[env.<env>]` is missing, appends a minimal block to `.openjail/config.toml`
and prints it. Then:

1. validates the config and the global policy;
2. creates `~/.local/share/openjail/instances/<id>/envs/<env>/`;
3. copies allowed secrets with mode `0600`;
4. starts `openjail-<id8>-<env>.slice` and applies cgroup limits;
5. reads `memory.max`, `pids.max`, `cpu.max` back and verifies them.

Idempotent: running it again re-applies the limits.

## enter / run

```bash
openjail enter <env>
openjail enter <env> -- htop
openjail run <env> -- npm test
```

`enter` without a command requires a TTY. `run` requires a command after `--`.
Both re-apply the limits before starting a session, so config edits take effect
on the next run.

If the current directory is inside the workspace, the session starts in the same
relative subdirectory.

## status

```bash
openjail status [<env>] [--json]
```

```
project  /home/sapo/projects/myapp
id       01h8zk...
env       defined  created  running  drift  disk
opencode  yes      yes      2        none   412M
review    yes      no       -        -      -
```

- `drift` compares the hash of the resolved config with the one applied last
  time; a config edit without a new session shows `yes`.
- orphan runtime directories are listed at the bottom.

## list

Compact one-line-per-environment view: `declared`, `created`, `running (N)`.

## inspect

```bash
openjail inspect <env> [--json]
```

Shows the resolved config including the seccomp level and the network
allowlist, cgroup limits, live usage (`memory.current`, `memory.peak`,
`pids.current`, `cpu.max`), sessions with PIDs, mount points of a live
session, disk usage and the egress audit log path in `proxy` mode. It also prints a `pressure` line with the `oom`,
`oom_kill` and `throttled` counters from the cgroup.

## destroy

```bash
openjail destroy <env> [--force]
```

Stops the slice (which terminates all sessions) and removes the instance
directory. **The config entry is kept** - remove it by editing
`.openjail/config.toml`. Refuses with exit 6 while sessions are running unless
`--force` is given.

## doctor

```bash
openjail doctor [--security]
```

Checks cgroup v2, bubblewrap version and overlay support, the systemd user
manager, `--expand-environment` support, user namespaces and cgroup delegation.
Inside a project it also validates the config, workspaces and secret paths.

`--security` runs a live sandbox and reports the actual `CapEff`,
`NoNewPrivs`, `Seccomp` and `Seccomp_filters`, whether `io_uring_setup` is
blocked with `EPERM`, whether `/proc/kallsyms` is masked, `/run` contents and
egress. Seccomp and `/proc` masking are required checks.

## diff

```bash
openjail diff [<env>] [--json]
```

Compares three layers for every declared environment (or a single `<env>`):

- the resolved config;
- the snapshot applied last time, stored in `meta.json`;
- the live cgroup values: `memory.max`, `memory.high`, `memory.swap.max`,
  `pids.max`, `cpu.max`.

Markers: `-` (not created), `=` (in sync) and `~` (differences, listed per field
with the differing layer). Exit 0 = in sync, 1 = differences, 2 = invalid config.

## apply

```bash
openjail apply [<env>|--all] [--dry-run]
```

Materialises an environment, or re-applies limits, secrets and `meta.json`,
without starting a session. One of `<env>` or `--all` is required. `enter` and
`run` already apply before every session, so `apply` is for provisioning and for
fixing drift without a session. `--dry-run` only reports what would change.
Exits 3 if any environment failed.

## reset

```bash
openjail reset <env> [--yes] [--force]
```

Deletes `home/`, `usr-rw/`, `usr-work/` and `secrets/`, then recreates them from
the config. The config entry and the slice stay. Without a TTY `--yes` is
required; `--force` stops live sessions first, otherwise a running session is
refused with exit 6.

## prune

```bash
openjail prune [--dry-run] [--yes] [--force]
```

Removes runtime state for environments no longer declared in the project config
and stops orphaned `openjail-*` slices. Config files are never edited.

Safety rules:

- an environment with running sessions is listed as `busy` and only removed
  with `--force` (which stops its slice first);
- an active slice that still contains processes is never stopped without
  `--force`;
- an instance whose project root is missing is only listed and removed with
  `--force` (the root may live on an unmounted disk);
- an instance whose config cannot be parsed is skipped entirely, even with
  `--force`, so a typo cannot cost an agent's home.

`--yes` is required without a TTY; `--dry-run` only prints the plan.

## egress

```bash
openjail egress <env> [-n N] [--follow]
```

Prints the last N lines of the proxy decision log (`allow`/`deny` with host,
port and reason). Only available in `proxy` mode. `--follow` keeps printing new
lines.

## config

```bash
openjail config [--global] [--print]
```

Opens the project config (or the global policy with `--global`) in `$EDITOR` and
validates it afterwards. An invalid config exits 2 and the file is not rewritten
by openjail. `--print` shows the path and contents instead. `--global` creates
the global policy template when it is missing.

## projects

```bash
openjail projects [--json]
```

Lists every instance under `~/.local/share/openjail/instances` with its project
root, the number of environments and whether the root is still alive
(`ok`/`stale`).

```
id         envs  state   project
01h8zk...  2     ok      /home/sapo/projects/myapp
```

## State layout

```
~/.local/share/openjail/
  instances/<project-id>/
    root                     # absolute path of the project
    envs/<env>/
      home/                  # private $HOME inside the jail
      usr-rw/  usr-work/     # persistent overlay for /usr
      secrets/               # copies of allowed secrets, mode 0600
      meta.json              # applied config hash, slice name, timestamp
      .lock                  # flock for create/destroy
```

The runtime directory is safe to delete: `create` rebuilds it from the config.
