# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import argparse
import sys

from . import __version__, commands
from .errors import OpenJailError, UsageError


class Parser(argparse.ArgumentParser):
    def error(self, message: str):  # type: ignore[override]
        raise UsageError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="openjail",
        description="Isolated, disposable Linux environments for AI agents.",
    )
    parser.add_argument("-C", "--project-dir", metavar="PATH", help="run as if started in PATH")
    parser.add_argument(
        "-V", "--version", action="version", version=f"openjail {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True, parser_class=Parser)

    init = sub.add_parser("init", help="create .openjail/ in the current directory")
    init.add_argument("--env", metavar="NAME", help="also declare this environment")
    init.add_argument("--profile", metavar="NAME", help="profile for --env (default: opencode)")
    init.set_defaults(func=commands.cmd_init)

    create = sub.add_parser("create", help="materialize an environment")
    create.add_argument("env")
    create.add_argument("--profile", metavar="NAME")
    create.set_defaults(func=commands.cmd_create)

    enter = sub.add_parser("enter", help="open a session inside an environment")
    enter.add_argument("env")
    enter.add_argument("command", nargs=argparse.REMAINDER, help="command after --")
    enter.set_defaults(func=commands.cmd_enter)

    run = sub.add_parser("run", help="run a command inside an environment")
    run.add_argument("env")
    run.add_argument("command", nargs=argparse.REMAINDER)
    run.set_defaults(func=commands.cmd_run)

    status = sub.add_parser("status", help="show declared, created and running state")
    status.add_argument("env", nargs="?")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=commands.cmd_status)

    listing = sub.add_parser("list", aliases=["ls"], help="compact environment list")
    listing.set_defaults(func=commands.cmd_list)

    inspect = sub.add_parser("inspect", help="show detailed runtime state")
    inspect.add_argument("env")
    inspect.add_argument("--json", action="store_true")
    inspect.set_defaults(func=commands.cmd_inspect)

    destroy = sub.add_parser("destroy", help="remove runtime state (config is kept)")
    destroy.add_argument("env")
    destroy.add_argument("--force", action="store_true", help="kill running sessions")
    destroy.set_defaults(func=commands.cmd_destroy)

    doctor = sub.add_parser("doctor", help="check host prerequisites and policy")
    doctor.add_argument("--security", action="store_true", help="run a live sandbox probe")
    doctor.set_defaults(func=commands.cmd_doctor)

    diff = sub.add_parser("diff", help="compare config with the applied and live state")
    diff.add_argument("env", nargs="?")
    diff.add_argument("--json", action="store_true")
    diff.set_defaults(func=commands.cmd_diff)

    apply = sub.add_parser("apply", help="sync the runtime with the config")
    apply.add_argument("env", nargs="?")
    apply.add_argument("--all", action="store_true")
    apply.add_argument("--dry-run", action="store_true")
    apply.set_defaults(func=commands.cmd_apply)

    reset = sub.add_parser("reset", help="wipe the environment home and overlays")
    reset.add_argument("env")
    reset.add_argument("--yes", action="store_true")
    reset.add_argument("--force", action="store_true")
    reset.set_defaults(func=commands.cmd_reset)

    prune = sub.add_parser("prune", help="remove orphaned runtime state")
    prune.add_argument("--dry-run", action="store_true")
    prune.add_argument("--yes", action="store_true")
    prune.add_argument("--force", action="store_true")
    prune.set_defaults(func=commands.cmd_prune)

    config = sub.add_parser("config", help="open or print a config file")
    config.add_argument("--global", dest="global_", action="store_true")
    config.add_argument("--print", action="store_true")
    config.set_defaults(func=commands.cmd_config)

    egress = sub.add_parser("egress", help="show the proxy decision log")
    egress.add_argument("env")
    egress.add_argument("-n", "--lines", type=int, default=20)
    egress.add_argument("-f", "--follow", action="store_true")
    egress.set_defaults(func=commands.cmd_egress)

    projects = sub.add_parser("projects", help="list all OpenJail instances")
    projects.add_argument("--json", action="store_true")
    projects.set_defaults(func=commands.cmd_projects)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.func(args) or 0)
    except UsageError as exc:
        print(f"openjail: {exc}", file=sys.stderr)
        print("run `openjail --help` for usage", file=sys.stderr)
        return exc.code
    except OpenJailError as exc:
        print(f"openjail: {exc}", file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        return 130
