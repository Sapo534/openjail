# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from . import config, doctor, maintenance, project, resources, sandbox, state
from .config import EnvConfig, GlobalConfig, format_bytes
from .errors import (
    Busy,
    ConfigError,
    NotFound,
    OpenJailError,
    PolicyError,
    RuntimeFailure,
    UsageError,
)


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
        for sub in ("home", "usr-rw", "usr-work", "secrets", "net"):
            state.ensure_dir(env_root / sub)
        if cfg.network_mode == "proxy" and shutil.which("python3") is None:
            raise RuntimeFailure(
                "network.mode=proxy needs python3 inside the jail"
            )
        if cfg.network_mode == "open":
            for tool in ("slirp4netns", "unshare"):
                if shutil.which(tool) is None:
                    raise RuntimeFailure(
                        f"network.mode=open needs {tool}; install it first"
                    )
            state.atomic_write(
                env_root / "net" / "resolv.conf",
                f"nameserver {sandbox.SLIRP_DNS}\n",
                mode=0o644,
            )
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
    network = cfg.network_mode
    if cfg.network_mode == "proxy":
        allow = ",".join(cfg.network_allow) or "-"
        ports = ",".join(str(port) for port in cfg.network_ports)
        network += f" allow={allow} ports={ports}"
    elif cfg.network_mode == "open":
        network += " (UNSAFE: NAT via slirp4netns, uid 0 inside)"
    print(f"  network    {network}")
    print(f"  seccomp    {cfg.security_seccomp}")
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
        "network_allow": list(cfg.network_allow),
        "network_ports": list(cfg.network_ports),
        "network_allow_private": cfg.network_allow_private,
        "egress_log": str(state.env_dir(project_id, cfg.name) / "net" / "egress.log")
        if cfg.network_mode == "proxy"
        else None,
        "seccomp": cfg.security_seccomp,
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
            "cpu_nr_throttled": stats["cpu_nr_throttled"],
            "cpu_throttled_usec": stats["cpu_throttled_usec"],
            "memory_oom": stats["memory_oom"],
            "memory_oom_kill": stats["memory_oom_kill"],
        },
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0

    print(f"env        {payload['env']} ({payload['profile']})")
    print(f"project    {payload['project']}")
    print(f"workspace  {payload['workspace']} ({payload['workspace_mode']}, git={payload['git']})")
    print(f"usr        {payload['usr']}")
    network = payload["network"]
    if network == "proxy":
        allow = ",".join(payload["network_allow"]) or "-"
        ports = ",".join(str(port) for port in payload["network_ports"])
        network += f" allow={allow} ports={ports}"
    elif cfg.network_mode == "open":
        network += " (UNSAFE: NAT via slirp4netns, uid 0 inside)"
    print(f"network    {network}")
    if payload.get("egress_log"):
        print(f"egress     {payload['egress_log']}")
    print(f"seccomp    {payload['seccomp']}")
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
    print(
        "pressure   "
        f"oom={live['memory_oom'] or 0} oom_kill={live['memory_oom_kill'] or 0} "
        f"throttled={live['cpu_nr_throttled'] or 0}"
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


GLOBAL_TEMPLATE = """\
# OpenJail global policy. A project config can only narrow these values.
[defaults]
profile = "opencode"

[policy]
network_modes        = ["off"]
egress_allow         = []
allow_open_network   = false
allow_seccomp_off    = false
allow_writable_usr   = true
allow_persistent_usr = true
max_memory           = "16G"
max_high             = "16G"
max_tasks            = 2048
max_cpu_quota        = "800%"
max_tmp_size         = "2G"
secrets_paths        = []
"""


def _render_diff(result: dict) -> None:
    if result.get("error"):
        print(f"? {result['env']}: {result['error']}")
        return
    if not result["created"]:
        print(f"- {result['env']} (not created)")
        return
    if not result["differences"]:
        print(f"= {result['env']} (in sync)")
        return
    print(f"~ {result['env']}")
    for diff in result["differences"]:
        old = maintenance.format_value(diff["field"], diff["applied"])
        new = maintenance.format_value(diff["field"], diff["config"])
        print(f"    {diff['field']:<16} {diff['layer']:<8} {old} -> {new}")


def cmd_diff(args) -> int:
    ctx = load_context(args.project_dir)
    names = project.env_names(ctx.raw)
    if args.env:
        if args.env not in names:
            raise NotFound(f"environment {args.env!r} is not declared")
        names = [args.env]
    project_id = _project_id_or_none(ctx)
    results = []
    for name in names:
        try:
            cfg = resolve(ctx, name)
        except OpenJailError as exc:
            results.append({"env": name, "created": False, "differences": [], "error": str(exc)})
            continue
        results.append(maintenance.diff_env(project_id, cfg))

    if args.json:
        print(
            json.dumps(
                {"project": str(ctx.root), "id": project_id, "environments": results},
                indent=2,
                sort_keys=True,
            )
        )
    else:
        for result in results:
            _render_diff(result)

    if any(result.get("error") for result in results):
        return 2
    if any(result["differences"] for result in results):
        return 1
    return 0


def cmd_apply(args) -> int:
    ctx = load_context(args.project_dir)
    names = project.env_names(ctx.raw)
    if args.all:
        targets = names
    elif args.env:
        if args.env not in names:
            raise NotFound(f"environment {args.env!r} is not declared")
        targets = [args.env]
    else:
        raise UsageError("specify an environment or --all")

    project_id = _project_id_or_none(ctx)
    failures = 0
    for name in targets:
        if args.dry_run:
            try:
                cfg = resolve(ctx, name)
            except OpenJailError as exc:
                failures += 1
                print(f"openjail: {name}: {exc}", file=sys.stderr)
                continue
            result = maintenance.diff_env(project_id, cfg)
            if not result["created"]:
                print(f"would create {name}")
            elif result["differences"]:
                print(f"would apply {name}:")
                _render_diff(result)
            else:
                print(f"{name}: in sync")
            continue
        try:
            ensure_runtime(ctx, name)
        except OpenJailError as exc:
            failures += 1
            print(f"openjail: {name}: {exc}", file=sys.stderr)
            continue
        print(f"applied {name}")
    return 3 if failures else 0


def cmd_reset(args) -> int:
    if not config.NAME_RE.match(args.env):
        raise ConfigError(f"invalid environment name {args.env!r}")
    ctx = load_context(args.project_dir)
    names = project.env_names(ctx.raw)
    if args.env not in names:
        raise NotFound(f"environment {args.env!r} is not declared")
    project_id = _project_id_or_none(ctx)
    if project_id is None or not state.env_exists(project_id, args.env):
        raise NotFound(f"environment {args.env!r} has not been created")

    if not args.yes:
        if not sandbox.is_tty():
            raise UsageError("refusing to reset without --yes")
        answer = input(f"reset {args.env}? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            return 1

    running = resources.pids(project_id, args.env)
    if running and not args.force:
        raise Busy(
            f"{len(running)} process(es) are running in {args.env}; "
            "use --force to terminate them"
        )
    if running:
        resources.stop_slice(project_id, args.env)

    env_root = state.env_dir(project_id, args.env)
    for sub in ("home", "usr-rw", "usr-work", "secrets"):
        state.remove_tree(env_root / sub)
    ensure_runtime(ctx, args.env)
    print(f"reset {args.env}")
    return 0


def cmd_prune(args) -> int:
    plan = maintenance.prune_plan(force=args.force)
    for item in plan["envs"]:
        print(f"orphan env  {item['env']}  ({item['project']})")
    for item in plan["busy"]:
        print(f"busy env    {item['env']}  ({item['reason']}; use --force)")
    for item in plan["busy_slices"]:
        print(f"busy slice  {item['unit']}  ({item['reason']}; use --force)")
    for item in plan["unreadable"]:
        print(f"skip        {item['root']}  (config unreadable, not touched)")
    for item in plan["unreachable"]:
        print(f"stale       {item['root'] or item['id']}  (use --force)")
    for item in plan["instances"]:
        print(f"stale       {item['root'] or item['id']}")
    for item in plan["slices"]:
        print(f"slice       {item['unit']}")

    if args.dry_run:
        return 0
    if not maintenance.has_work(plan):
        if plan["busy"] or plan["busy_slices"] or plan["unreadable"]:
            print("nothing to prune without --force")
        else:
            print("nothing to prune")
        return 0
    if not args.yes:
        if not sandbox.is_tty():
            raise UsageError("pass --yes or --dry-run")
        answer = input("remove the listed state? [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            return 1

    removed = 0
    for item in plan["envs"]:
        resources.stop_slice(item["id"], item["env"])
        state.rm_env_dir(item["id"], item["env"])
        removed += 1
    for item in plan["instances"]:
        state.remove_tree(Path(item["path"]))
        removed += 1
    for item in plan["slices"]:
        resources.stop_unit(item["unit"])
        removed += 1
    print(f"removed {removed} item(s); config files were not touched")
    return 0


def cmd_config(args) -> int:
    if args.global_:
        path = state.config_dir() / "config.toml"
        state.ensure_dir(path.parent)
        if not path.exists():
            state.atomic_write(path, GLOBAL_TEMPLATE, mode=0o644)
    else:
        ctx = load_context(args.project_dir)
        path = project.config_path(ctx.root)

    if args.print:
        print(f"# {path}")
        print(path.read_text().rstrip())
        return 0

    editor = shlex.split(os.environ.get("EDITOR") or "") or ["vi"]
    try:
        completed = subprocess.run([*editor, str(path)])
    except (OSError, ValueError) as exc:
        raise RuntimeFailure(f"cannot run editor {editor!r}: {exc}") from None
    if completed.returncode != 0:
        return completed.returncode

    try:
        if args.global_:
            config.load_global(state.config_dir())
        else:
            global_cfg = config.load_global(state.config_dir())
            raw = project.load_project(ctx.root)
            for name in project.env_names(raw):
                config.resolve_env(raw, global_cfg, name, state.config_dir(), ctx.root)
    except OpenJailError as exc:
        print(f"openjail: {exc}", file=sys.stderr)
        return 2
    print("config ok")
    return 0


def cmd_projects(args) -> int:
    instances = maintenance.scan_instances()
    if args.json:
        print(json.dumps(instances, indent=2, sort_keys=True))
        return 0
    if not instances:
        print("no instances")
        return 0
    print(f"{'id':<10} {'envs':<5} {'state':<7} project")
    for info in instances:
        label = "ok" if info["alive"] else "stale"
        print(f"{info['id'][:8]:<10} {len(info['envs']):<5} {label:<7} {info['root'] or '-'}")
    return 0


def cmd_egress(args) -> int:
    ctx = load_context(args.project_dir)
    cfg = resolve(ctx, args.env)
    if cfg.network_mode != "proxy":
        raise UsageError("the egress log exists only in proxy mode")
    if args.lines < 1:
        raise UsageError("--lines must be positive")
    project_id = _project_id_or_none(ctx)
    if project_id is None or not state.env_exists(project_id, args.env):
        raise NotFound(f"environment {args.env!r} has not been created")
    path = state.env_dir(project_id, args.env) / "net" / "egress.log"
    if not path.exists():
        raise NotFound(f"no egress log at {path}")

    with open(path, encoding="utf-8") as handle:
        lines = handle.readlines()
    for line in lines[-args.lines :]:
        print(line.rstrip())
    if not args.follow:
        return 0
    try:
        with open(path, encoding="utf-8") as handle:
            handle.seek(0, os.SEEK_END)
            while True:
                line = handle.readline()
                if line:
                    print(line.rstrip(), flush=True)
                else:
                    time.sleep(0.5)
    except KeyboardInterrupt:
        return 0
