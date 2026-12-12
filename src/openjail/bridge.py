#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Loopback-to-unix-socket bridge used inside a jail.

The jail has no route out. This process listens on 127.0.0.1:<port> and
forwards each connection to the host proxy over a unix socket that is mounted
into the sandbox. It then runs the session command and exits with its status.

Standalone on purpose: it must run inside the jail, where the openjail package
is not installed.
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys


async def _pipe(
    source: asyncio.StreamReader, destination: asyncio.StreamWriter
) -> None:
    try:
        while True:
            data = await source.read(65536)
            if not data:
                return
            destination.write(data)
            await destination.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        return


async def _handle(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    socket_path: str,
) -> None:
    try:
        upstream_reader, upstream_writer = await asyncio.open_unix_connection(
            socket_path
        )
    except OSError as exc:
        sys.stderr.write(f"openjail bridge: cannot reach the egress proxy: {exc}\n")
        writer.close()
        return

    tasks = [
        asyncio.create_task(_pipe(reader, upstream_writer)),
        asyncio.create_task(_pipe(upstream_reader, writer)),
    ]
    _, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    for task in pending:
        try:
            await task
        except (asyncio.CancelledError, OSError):
            pass
    for stream in (upstream_writer, writer):
        try:
            stream.close()
        except OSError:
            pass


async def _run(args, command: list[str]) -> int:
    async def handler(reader, writer):
        await _handle(reader, writer, args.socket)

    server = await asyncio.start_server(
        handler, "127.0.0.1", args.port, limit=65536
    )
    try:
        child = await asyncio.create_subprocess_exec(*command)
    except OSError as exc:
        sys.stderr.write(f"openjail bridge: cannot run {command[0]}: {exc}\n")
        server.close()
        await server.wait_closed()
        return 127

    loop = asyncio.get_running_loop()

    def forward() -> None:
        if child.returncode is None:
            try:
                child.terminate()
            except ProcessLookupError:
                pass

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, forward)
        except (NotImplementedError, RuntimeError):
            pass

    try:
        return await child.wait()
    finally:
        server.close()
        await server.wait_closed()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" in argv:
        split = argv.index("--")
        options, command = argv[:split], argv[split + 1 :]
    else:
        options, command = argv, []

    parser = argparse.ArgumentParser(prog="openjail-bridge")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--socket", required=True)
    args = parser.parse_args(options)
    if not command:
        parser.error("no command after --")
    return asyncio.run(_run(args, command))


if __name__ == "__main__":
    raise SystemExit(main())
