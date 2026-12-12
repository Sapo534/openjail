# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import asyncio
from pathlib import Path

from openjail import egress


async def start_echo():
    async def handle(reader, writer):
        while True:
            data = await reader.read(4096)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def start_http_ok(state):
    async def handle(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        state["request_line"] = head.split(b"\r\n")[0]
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def start_proxy(allow, ports, allow_private, log_path: Path, label="test"):
    proxy = egress.Proxy(
        egress.Allowlist.from_patterns(allow, ports, allow_private),
        log_path=log_path,
        label=label,
    )
    server = await proxy.start_tcp("127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def request(port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    data = await reader.read()
    writer.close()
    await writer.wait_closed()
    return data


def test_connect_allowed_and_logged(tmp_path):
    async def scenario():
        echo, echo_port = await start_echo()
        proxy, proxy_port = await start_proxy(
            ["localhost"], [echo_port], True, tmp_path / "egress.log"
        )
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
        writer.write(
            f"CONNECT localhost:{echo_port} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode()
        )
        await writer.drain()
        head = await reader.readuntil(b"\r\n\r\n")
        assert head.startswith(b"HTTP/1.1 200")
        writer.write(b"hello")
        await writer.drain()
        assert await reader.readexactly(5) == b"hello"
        writer.close()
        await writer.wait_closed()
        proxy.close()
        await proxy.wait_closed()
        echo.close()
        await echo.wait_closed()
        log = (tmp_path / "egress.log").read_text()
        assert "decision=allow" in log
        assert f"host=localhost port={echo_port}" in log

    asyncio.run(scenario())


def test_connect_denied_host_ip_literal_and_private(tmp_path):
    async def scenario():
        echo, echo_port = await start_echo()
        proxy, proxy_port = await start_proxy(
            ["localhost"], [echo_port], True, tmp_path / "allow.log"
        )
        denied = await request(
            proxy_port, b"CONNECT blocked.example:443 HTTP/1.1\r\n\r\n"
        )
        assert b"403" in denied

        literal = await request(
            proxy_port,
            f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n\r\n".encode(),
        )
        assert b"403" in literal

        proxy.close()
        await proxy.wait_closed()

        strict, strict_port = await start_proxy(
            ["localhost"], [echo_port], False, tmp_path / "strict.log"
        )
        private = await request(
            strict_port,
            f"CONNECT localhost:{echo_port} HTTP/1.1\r\n\r\n".encode(),
        )
        assert b"403" in private

        strict.close()
        await strict.wait_closed()
        echo.close()
        await echo.wait_closed()
        allow_log = (tmp_path / "allow.log").read_text()
        assert "decision=deny" in allow_log
        assert "IP literals" in allow_log
        assert "non-public" in (tmp_path / "strict.log").read_text()

    asyncio.run(scenario())


def test_plain_http_is_forwarded_in_origin_form(tmp_path):
    async def scenario():
        state = {}
        origin, origin_port = await start_http_ok(state)
        proxy, proxy_port = await start_proxy(
            ["localhost"], [origin_port], True, tmp_path / "http.log"
        )
        response = await request(
            proxy_port,
            (
                f"GET http://localhost:{origin_port}/path?x=1 HTTP/1.1\r\n"
                "Host: localhost\r\nProxy-Connection: keep-alive\r\n\r\n"
            ).encode(),
        )
        assert b"200 OK" in response
        assert response.endswith(b"ok")
        assert state["request_line"] == b"GET /path?x=1 HTTP/1.1"
        proxy.close()
        await proxy.wait_closed()
        origin.close()
        await origin.wait_closed()

    asyncio.run(scenario())
