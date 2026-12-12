# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side filtering HTTP(S) proxy (M4a).

The jail has no route out; in M4b a small bridge will forward its loopback
proxy port to this process over a unix socket. This module owns the decision:
which hosts and ports may be reached. It resolves names once, rejects
non-public addresses by default and logs every decision.

Run it with ``python -m openjail.egress``.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

MAX_HEADER = 8192
HEADER_TIMEOUT = 10.0
CONNECT_TIMEOUT = 10.0
MAX_CONNECTIONS = 64
DEFAULT_PORTS = (443, 80)

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST_RE = re.compile(rf"^(?:{_LABEL}\.)*{_LABEL}$")


class EgressError(Exception):
    pass


class Denied(EgressError):
    pass


def normalize_host(raw: str) -> str:
    host = raw.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or "@" in host or "/" in host or " " in host or "\t" in host:
        raise EgressError(f"invalid host {raw!r}")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise EgressError(f"invalid host {raw!r}") from exc
    if len(host) > 253 or not HOST_RE.match(host):
        raise EgressError(f"invalid host {raw!r}")
    return host


def is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


@dataclass(frozen=True)
class Rule:
    host: str
    wildcard: bool = False

    def matches(self, host: str) -> bool:
        if self.wildcard:
            return host != self.host and host.endswith("." + self.host)
        return host == self.host


def parse_rule(raw: str) -> Rule:
    text = raw.strip()
    wildcard = text.startswith("*.")
    if wildcard:
        text = text[2:]
    host = normalize_host(text)
    if is_ip_literal(host):
        raise EgressError("IP literals are not allowed in the allowlist; use a hostname")
    return Rule(host=host, wildcard=wildcard)


def pattern_covers(policy_pattern: str, project_pattern: str) -> bool:
    """Return True when the policy pattern covers the project pattern."""
    policy = parse_rule(policy_pattern)
    project = parse_rule(project_pattern)
    if policy.wildcard and project.wildcard:
        return policy.host == project.host
    if policy.wildcard:
        return policy.matches(project.host)
    return not project.wildcard and policy.host == project.host


def find_uncovered(policy_patterns: list[str], project_patterns: list[str]) -> str | None:
    for pattern in project_patterns:
        if not any(pattern_covers(policy, pattern) for policy in policy_patterns):
            return pattern
    return None


@dataclass(frozen=True)
class Allowlist:
    rules: tuple[Rule, ...]
    ports: frozenset[int]
    allow_private: bool = False

    def permits(self, host: str, port: int) -> bool:
        return port in self.ports and any(rule.matches(host) for rule in self.rules)

    @classmethod
    def from_patterns(
        cls, patterns: list[str], ports: list[int], allow_private: bool
    ) -> Allowlist:
        return cls(
            rules=tuple(parse_rule(pattern) for pattern in patterns),
            ports=frozenset(ports),
            allow_private=allow_private,
        )


def _is_public(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return address.is_global and not (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )


async def resolve_pinned(
    host: str, port: int, *, allow_private: bool
) -> list[tuple[int, str]]:
    """Resolve once and reject non-public addresses unless explicitly allowed."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    pinned: list[tuple[int, str]] = []
    seen: set[tuple[int, str]] = set()
    for family, _, _, _, sockaddr in infos:
        address = ipaddress.ip_address(sockaddr[0])
        if not allow_private and not _is_public(address):
            raise Denied(f"{host} resolves to a non-public address ({address})")
        key = (family, str(address))
        if key not in seen:
            seen.add(key)
            pinned.append(key)
    if not pinned:
        raise Denied(f"{host} did not resolve")
    return pinned


def parse_authority(target: str, default_port: int) -> tuple[str, int]:
    if target.startswith("["):
        raise EgressError("IPv6 literals are not allowed")
    if ":" in target:
        host, _, port_text = target.rpartition(":")
        if not port_text.isdigit():
            raise EgressError(f"invalid port in {target!r}")
        port = int(port_text)
    else:
        host, port = target, default_port
    if not 0 < port < 65536:
        raise EgressError(f"invalid port in {target!r}")
    return normalize_host(host), port


class Proxy:
    def __init__(
        self,
        allowlist: Allowlist,
        *,
        log_path: Path | None = None,
        label: str = "env",
        max_connections: int = MAX_CONNECTIONS,
    ) -> None:
        self.allowlist = allowlist
        self.log_path = log_path
        self.label = label
        self._semaphore = asyncio.Semaphore(max_connections)

    def _log(self, host: str, port: int, decision: str, reason: str = "") -> None:
        if self.log_path is None:
            return
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        line = f"{stamp} env={self.label} host={host or '-'} port={port} decision={decision}"
        if reason:
            line += f" reason={reason}"
        with open(self.log_path, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        async with self._semaphore:
            try:
                await self._handle(reader, writer)
            except (ConnectionError, asyncio.IncompleteReadError, OSError):
                pass
            finally:
                try:
                    writer.close()
                except OSError:
                    pass

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            head = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT
            )
        except (TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            await self._deny(writer, 400, "malformed request")
            return
        if len(head) > MAX_HEADER:
            await self._deny(writer, 400, "header too large")
            return

        lines = head.split(b"\r\n")
        try:
            method, target, version = lines[0].decode("latin-1").split(" ", 2)
        except ValueError:
            await self._deny(writer, 400, "malformed request line")
            return

        if method.upper() == "CONNECT":
            await self._tunnel(target, reader, writer)
            return
        if target.startswith("http://"):
            await self._forward_http(method, target, version, lines[1:], reader, writer)
            return
        await self._deny(writer, 400, "expected CONNECT or an absolute http:// URL")

    async def _tunnel(
        self,
        target: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            host, port = parse_authority(target, 443)
        except EgressError as exc:
            await self._deny(writer, 400, str(exc))
            return
        if is_ip_literal(host):
            await self._deny(writer, 403, "IP literals are not allowed", host, port)
            return
        if not self.allowlist.permits(host, port):
            await self._deny(writer, 403, "host or port is not allowed", host, port)
            return
        try:
            upstream_reader, upstream_writer = await self._connect(host, port)
        except Denied as exc:
            await self._deny(writer, 403, str(exc), host, port)
            return
        except EgressError as exc:
            await self._deny(writer, 502, str(exc), host, port)
            return

        self._log(host, port, "allow")
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await self._splice(reader, writer, upstream_reader, upstream_writer)

    async def _forward_http(
        self,
        method: str,
        target: str,
        version: str,
        header_lines: list[bytes],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        url = urlsplit(target)
        try:
            if url.scheme != "http" or not url.hostname:
                raise EgressError("invalid http URL")
            host = normalize_host(url.hostname)
            port = url.port or 80
        except (EgressError, ValueError) as exc:
            await self._deny(writer, 400, str(exc))
            return
        if is_ip_literal(host):
            await self._deny(writer, 403, "IP literals are not allowed", host, port)
            return
        if not self.allowlist.permits(host, port):
            await self._deny(writer, 403, "host or port is not allowed", host, port)
            return
        try:
            upstream_reader, upstream_writer = await self._connect(host, port)
        except Denied as exc:
            await self._deny(writer, 403, str(exc), host, port)
            return
        except EgressError as exc:
            await self._deny(writer, 502, str(exc), host, port)
            return

        path = url.path or "/"
        if url.query:
            path += "?" + url.query
        forwarded: list[bytes] = []
        for line in header_lines:
            if not line:
                continue
            name = line.split(b":", 1)[0].strip().lower()
            if name in (b"proxy-connection", b"connection", b"proxy-authorization"):
                continue
            forwarded.append(line)
        forwarded.append(b"Connection: close")
        request = (
            f"{method} {path} {version}\r\n".encode("latin-1")
            + b"\r\n".join(forwarded)
            + b"\r\n\r\n"
        )
        self._log(host, port, "allow")
        upstream_writer.write(request)
        await upstream_writer.drain()
        await self._splice(reader, writer, upstream_reader, upstream_writer)

    async def _connect(
        self, host: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        pinned = await resolve_pinned(
            host, port, allow_private=self.allowlist.allow_private
        )
        last_error: Exception | None = None
        for family, address in pinned:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(address, port, family=family),
                    CONNECT_TIMEOUT,
                )
            except OSError as exc:
                last_error = exc
        raise EgressError(f"cannot connect to {host}:{port}: {last_error}")

    async def _splice(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        tasks = [
            asyncio.create_task(self._pipe(client_reader, upstream_writer)),
            asyncio.create_task(self._pipe(upstream_reader, client_writer)),
        ]
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in pending:
            try:
                await task
            except (asyncio.CancelledError, OSError):
                pass
        for writer in (upstream_writer, client_writer):
            try:
                writer.close()
            except OSError:
                pass

    async def _pipe(
        self, source: asyncio.StreamReader, destination: asyncio.StreamWriter
    ) -> None:
        while True:
            data = await source.read(65536)
            if not data:
                return
            destination.write(data)
            await destination.drain()

    async def _deny(
        self,
        writer: asyncio.StreamWriter,
        code: int,
        reason: str,
        host: str = "",
        port: int = 0,
    ) -> None:
        self._log(host, port, "deny", reason)
        try:
            writer.write(
                f"HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\n"
                "Connection: close\r\n\r\n".encode("latin-1")
            )
            await writer.drain()
        except OSError:
            pass

    async def start_tcp(self, host: str = "127.0.0.1", port: int = 0):
        return await asyncio.start_server(
            self.handle, host, port, limit=MAX_HEADER
        )

    async def start_unix(self, path: Path):
        if path.exists() or path.is_symlink():
            path.unlink()
        server = await asyncio.start_unix_server(
            self.handle, path=str(path), limit=MAX_HEADER
        )
        os.chmod(path, 0o600)
        return server


async def _watch_parent(pid: int) -> None:
    while True:
        await asyncio.sleep(2)
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            os._exit(0)
        except PermissionError:
            continue


def _build_allowlist(args) -> Allowlist:
    ports = args.port or list(DEFAULT_PORTS)
    return Allowlist.from_patterns(args.allow, ports, args.allow_private)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="openjail-egress")
    parser.add_argument("--socket", help="unix socket to listen on")
    parser.add_argument("--tcp", help="HOST:PORT to listen on (tests only)")
    parser.add_argument("--label", default="env")
    parser.add_argument("--log")
    parser.add_argument("--allow", action="append", default=[])
    parser.add_argument("--port", action="append", type=int, default=[])
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument("--parent-pid", type=int)
    args = parser.parse_args(argv)

    try:
        allowlist = _build_allowlist(args)
    except EgressError as exc:
        parser.error(str(exc))
        return 2
    proxy = Proxy(
        allowlist,
        log_path=Path(args.log) if args.log else None,
        label=args.label,
    )

    async def run() -> None:
        if args.parent_pid:
            asyncio.create_task(_watch_parent(args.parent_pid))
        servers = []
        if args.socket:
            servers.append(await proxy.start_unix(Path(args.socket)))
        if args.tcp:
            host, _, port = args.tcp.rpartition(":")
            servers.append(await proxy.start_tcp(host, int(port) if port else 0))
        if not servers:
            raise SystemExit("no listener: pass --socket or --tcp")
        for server in servers[:1]:
            for sock in server.sockets:
                print(sock.getsockname(), flush=True)
        await asyncio.Event().wait()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
