# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path

from . import config, doctor, project, resources, sandbox, state
from .config import EnvConfig, GlobalConfig, format_bytes
from .errors import Busy, ConfigError, NotFound, PolicyError, UsageError


@dataclass
class Context:
    root: Path
    raw: dict
    global_cfg: GlobalConfig
    cfg_dir: Path


def load_context(project_dir: str | None) -> Context:
    start = Path(project_dir).expanduser() if project_dir else Path.cwd()
    if not start.exists():
        raise UsageError(f"no such directory: {start}")
    root = project.require_project(start)
    return Context(
        root=root,
        raw=project.load_project(root),
        global_cfg=config.load_global(state.config_dir()),
        cfg_dir=state.config_dir(),
    )


def resolve(ctx: Context, name: str) -> EnvConfig:
    return config.resolve_env(ctx.raw, ctx.global_cfg, name, ctx.cfg_dir, ctx.root)


def config_hash(cfg: EnvConfig) -> str:
    payload = json.dumps(cfg.to_dict(), sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


def _meta_payload(ctx: Context, cfg: EnvConfig, project_id: str) -> dict:
    return {
        "schema": 1,
        "env": cfg.name,
        "profile": cfg.profile,
        "root": str(ctx.root),
        "config_sha256": config_hash(cfg),
        "applied_at": state.now_iso(),
        "slice": state.slice_name(project_id, cfg.name),
        "config": cfg.to_dict(),
    }


def ensure_runtime(ctx: Context, name: str) -> tuple[EnvConfig, str]:
    cfg = resolve(ctx, name)
    sandbox._check_workspace(cfg, ctx.root)
    project_id = state.ensure_project_id(ctx.root)
    with state.instance_lock(project_id, name):
        instance = state.ensure_dir(state.instance_dir(project_id))
        state.atomic_write(instance / "root", str(ctx.root) + "\n")
        env_root = state.ensure_dir(state.env_dir(project_id, name))
        for sub in ("home", "usr-rw", "usr-work", "secrets"):
            state.ensure_dir(env_root / sub)
        sandbox.copy_secrets(cfg, env_root)
        resources.ensure_slice(project_id, cfg)
        state.write_meta(project_id, name, _meta_payload(ctx, cfg, project_id))
    return cfg, project_id


def _profile_for_new_env(ctx: Context, explicit: str | None) -> str:
    if explicit:
        config.load_profile(explicit, ctx.cfg_dir)
        return explicit
    defaults = ctx.raw.get("defaults", {})
    if isinstance(defaults, dict) and defaults.get("profile"):
        return str(defaults["profile"])
    return ctx.global_cfg.default_profile


def _strip_separator(command: list[str]) -> list[str]:
    if command and command[0] == "--":
        return command[1:]
    return command


# ---------------------------------------------------------------------------
# commands


def cmd_init(args) -> int:
    root = Path(args.project_dir).expanduser().resolve() if args.project_dir else Path.cwd()
    if not root.is_dir():
        raise UsageError(f"not a directory: {root}")
    parent = project.find_project(root.parent) if root.parent != root else None
    if parent is not None:
        print(
            f"warning: {parent} is already an OpenJail project; "
            "this will be a nested project",
            file=sys.stderr,
        )
    if args.env:
        if not config.NAME_RE.match(args.env):
            raise ConfigError(f"invalid environment name {args.env!r}")
    profile = args.profile or "opencode"
    config.load_profile(profile, state.config_dir())
    created = project.init_project(root, profile, args.env)
    print(f"initialized OpenJail project in {created}")
    if args.env:
        print(f"next: openjail create {args.env}")
    else:
        print('next: add [env.<name>] to .openjail/config.toml, then `openjail create <name>`')
    return 0


def cmd_create(args) -> int:
    ctx = load_context(args.project_dir)
    if not config.NAME_RE.match(args.env):
        raise ConfigError(f"invalid environment name {args.env!r}")
    names = project.env_names(ctx.raw)
    if args.env not in names:
        profile = _profile_for_new_env(ctx, args.profile)
        block = project.append_env(ctx.root, args.env, profile)
        print(f"added to {project.config_path(ctx.root)}:")
        print(block.rstrip())
        ctx = load_context(args.project_dir)
    elif args.profile:
        raise UsageError(
            f"[env.{args.env}] already exists; edit .openjail/config.toml to change its profile"
        )

    cfg, project_id = ensure_runtime(ctx, args.env)
    res = cfg.resources
    print(f"created {cfg.name} ({cfg.profile})")
    print(f"  slice      {state.slice_name(project_id, cfg.name)}")
    print(f"  workspace  {ctx.root / cfg.workspace} ({cfg.workspace_mode})")
    print(f"  git        {cfg.git}")
    print(f"  usr        {cfg.usr}")
    print(
        f"  limits     cpu={res.cpu_quota}% memory={format_bytes(res.memory_max)}"
        f"/{format_bytes(res.memory_high)} swap={format_bytes(res.swap_max)}"
        f" tasks={res.tasks_max} nofile={res.nofile} tmp={format_bytes(res.tmp_size)}"
    )
    print(f"  network    {cfg.network_mode}")
    print(f"next: openjail enter {cfg.name}")
    return 0


def cmd_enter(args) -> int:
    ctx = load_context(args.project_dir)
    command = _strip_separator(args.command)
    if not command and not sandbox.is_tty():
        raise UsageError("no TTY: pass a command, e.g. `openjail enter <env> -- sh -c ...`")
    cfg, project_id = ensure_runtime(ctx, args.env)
    argv = sandbox.build_argv(
        cfg,
        project_root=ctx.root,
        instance_root=state.env_dir(project_id, cfg.name),
        cwd=Path.cwd(),
        command=command,
    )
    return sandbox.launch(project_id, cfg, argv)


def cmd_run(args) -> int:
    ctx = load_context(args.project_dir)
    command = _strip_separator(args.command)
    if not command:
        raise UsageError("run requires a command after `--`")
    cfg, project_id = ensure_runtime(ctx, args.env)
    argv = sandbox.build_argv(
        cfg,
        project_root=ctx.root,
        instance_root=state.env_dir(project_id, cfg.name),
        cwd=Path.cwd(),
        command=command,
    )
    return sandbox.launch(project_id, cfg, argv)


def _project_id_or_none(ctx: Context) -> str | None:
    try:
        return state.read_project_id(ctx.root)
    except NotFound:
        return None


def _env_state(ctx: Context, name: str, project_id: str | None) -> dict:
    row = {
        "name": name,
        "defined": True,
        "created": False,
        "running": 0,
        "drift": None,
        "disk": 0,
        "error": None,
    }
    try:
        cfg = resolve(ctx, name)
    except (ConfigError, PolicyError, NotFound) as exc:
        row["defined"] = False
        row["error"] = str(exc)
        return row
    if project_id is None or not state.env_exists(project_id, name):
        return row
    row["created"] = True
    row["running"] = len(resources.pids(project_id, name))
    row["disk"] = state.disk_usage(state.env_dir(project_id, name))
    meta = state.read_meta(project_id, name)
    if meta is None:
        row["drift"] = True
    else:
        row["drift"] = meta.get("config_sha256") != config_hash(cfg)
    return row


def cmd_status(args) -> int:
    ctx = load_context(args.project_dir)
    names = project.env_names(ctx.raw)
    if args.env:
        if args.env not in names:
            raise NotFound(f"environment {args.env!r} is not declared")
        names = [args.env]
    project_id = _project_id_or_none(ctx)
    rows = [_env_state(ctx, name, project_id) for name in names]

    orphans: list[str] = []
    if project_id is not None:
        envs_root = state.instance_dir(project_id) / "envs"
        if envs_root.is_dir():
            orphans = sorted(
                entry.name
                for entry in envs_root.iterdir()
                if entry.is_dir() and entry.name not in names
            )

    if args.json:
        print(
            json.dumps(
                {
                    "project": str(ctx.root),
                    "id": project_id,
                    "environments": rows,
                    "orphans": orphans,
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    print(f"project  {ctx.root}")
    print(f"id       {project_id or '-'}")
    header = ("env", "defined", "created", "running", "drift", "disk", "note")
    table = [header]
    for row in rows:
        table.append(
            (
                row["name"],
                "yes" if row["defined"] else "no",
                "yes" if row["created"] else "no",
                "-" if not row["created"] else str(row["running"]),
                "-" if not row["created"] else ("yes" if row["drift"] else "none"),
                format_bytes(row["disk"]) if row["created"] else "-",
                row["error"] or "",
            )
        )
    widths = [max(len(line[i]) for line in table) for i in range(len(header))]
    for line in table:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(line)).rstrip())
    if orphans:
        print()
        print("orphans (not in config; run `openjail destroy <name> --force`):")
        for name in orphans:
            print(f"  {name}")
    return 0


def cmd_list(args) -> int:
    ctx = load_context(args.project_dir)
    project_id = _project_id_or_none(ctx)
    for name in project.env_names(ctx.raw):
        row = _env_state(ctx, name, project_id)
        if not row["defined"]:
            print(f"{name}  invalid")
        elif not row["created"]:
            print(f"{name}  declared")
        elif row["running"]:
            print(f"{name}  running ({row['running']})")
        else:
            print(f"{name}  created")
    return 0


def _mounts(pid: int) -> list[str]:
    try:
        text = Path(f"/proc/{pid}/mountinfo").read_text()
    except OSError:
        return []
    mounts: set[str] = set()
    for line in text.splitlines():
        fields = line.split(" ")
        if len(fields) >= 5:
            mounts.add(fields[4].replace("\\040", " "))
    return sorted(mounts)


def cmd_inspect(args) -> int:
    ctx = load_context(args.project_dir)
    cfg = resolve(ctx, args.env)
    project_id = _project_id_or_none(ctx)
    if project_id is None or not state.env_exists(project_id, args.env):
        raise NotFound(f"environment {args.env!r} has not been created")

    stats = resources.stats(project_id, args.env)
    pids = resources.pids(project_id, args.env)
    mounts = _mounts(pids[0]) if pids else []
    env_root = state.env_dir(project_id, args.env)
    meta = state.read_meta(project_id, args.env) or {}
    payload = {
        "env": cfg.name,
        "profile": cfg.profile,
        "project": str(ctx.root),
        "id": project_id,
        "workspace": str(ctx.root / cfg.workspace),
        "workspace_mode": cfg.workspace_mode,
        "git": cfg.git,
        "usr": cfg.usr,
        "network": cfg.network_mode,
        "secrets": list(cfg.secrets),
        "resources": cfg.to_dict()["resources"],
        "storage_soft_max": cfg.storage_soft_max,
        "disk_used": state.disk_usage(env_root),
        "drift": meta.get("config_sha256") != config_hash(cfg),
        "applied_at": meta.get("applied_at"),
        "slice": stats["slice"],
        "cgroup": stats["cgroup"],
        "sessions": pids,
        "mounts": mounts,
        "live": {
            "memory_current": stats["memory_current"],
            "memory_peak": stats["memory_peak"],
            "memory_swap_current": stats["memory_swap_current"],
            "pids_current": stats["pids_current"],
            "cpu_usage_usec": stats["cpu_usage_usec"],
            "memory_max": stats["memory_max"],
            "pids_max": stats["pids_max"],
            "cpu_max": stats["cpu_max"],
        },
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    print(f"env        {payload['env']} ({payload['profile']})")
    print(f"project    {payload['project']}")
    print(f"workspace  {payload['workspace']} ({payload['workspace_mode']}, git={payload['git']})")
    print(f"usr        {payload['usr']}")
    print(f"network    {payload['network']}")
    print(f"secrets    {', '.join(payload['secrets']) or '-'}")
    res = cfg.resources
    print(
        f"limits     cpu={res.cpu_quota}% memory_max={format_bytes(res.memory_max)} "
        f"memory_high={format_bytes(res.memory_high)} swap={format_bytes(res.swap_max)} "
        f"tasks={res.tasks_max} nofile={res.nofile} tmp={format_bytes(res.tmp_size)}"
    )
    disk = format_bytes(payload['disk_used'])
    soft = format_bytes(cfg.storage_soft_max)
    print(f"disk       {disk} used (soft {soft})")
    drift = 'yes' if payload['drift'] else 'none'
    print(f"drift      {drift} (applied {payload['applied_at'] or '-'})")
    print(f"slice      {payload['slice']}")
    print(f"sessions   {len(pids)}" + (f" pids={pids}" if pids else ""))
    live = payload["live"]
    print(
        "live       "
        f"mem={format_bytes(live['memory_current'] or 0)}"
        f"/{live['memory_max']} peak={format_bytes(live['memory_peak'] or 0)} "
        f"pids={live['pids_current']}/{live['pids_max']} cpu.max={live['cpu_max']}"
    )
    if mounts:
        print(f"mounts     {len(mounts)}")
        for mount in mounts:
            print(f"  {mount}")
    return 0


def cmd_destroy(args) -> int:
    ctx = load_context(args.project_dir)
    project_id = _project_id_or_none(ctx)
    if project_id is None or not state.env_exists(project_id, args.env):
        raise NotFound(f"environment {args.env!r} has not been created")
    pids = resources.pids(project_id, args.env)
    if pids and not args.force:
        raise Busy(
            f"{len(pids)} process(es) are still running in {args.env}; "
            "use --force to terminate them"
        )
    resources.stop_slice(project_id, args.env)
    state.rm_env_dir(project_id, args.env)
    resources.cleanup_project_slice(project_id)
    print(f"destroyed runtime for {args.env} (config entry kept)")
    return 0


def cmd_doctor(args) -> int:
    try:
        ctx = load_context(args.project_dir)
    except NotFound:
        ctx = None
    return doctor.run(ctx, security=args.security)
