# CLI reference

All commands accept `-C PATH` before the subcommand and discover `.openjail/` by
walking up from the current directory, like Git.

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

Shows the resolved config, cgroup limits, live usage (`memory.current`,
`memory.peak`, `pids.current`, `cpu.max`), sessions with PIDs, mount points of a
live session, and disk usage.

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
`NoNewPrivs`, `Seccomp`, `/run` contents and egress.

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
