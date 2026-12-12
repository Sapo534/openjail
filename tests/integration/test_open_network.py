# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import shutil
import socketserver
import subprocess
import threading

import pytest

from openjail.cli import main

pytestmark = pytest.mark.skipif(
    not all(
        shutil.which(tool)
        for tool in ("bwrap", "systemd-run", "systemctl", "slirp4netns", "unshare")
    ),
    reason="bubblewrap, systemd, slirp4netns and unshare are required",
)


class _Echo(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            self.request.sendall(data)


@pytest.fixture
def echo_port():
    server = socketserver.ThreadingTCPServer(("0.0.0.0", 0), _Echo)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def project(xdg):
    root = xdg["project"]
    assert main(["-C", str(root), "init", "--env", "work", "--profile", "minimal"]) == 0
    yield root
    main(["-C", str(root), "destroy", "work", "--force"])


def host_ipv4() -> str:
    result = subprocess.run(
        ["ip", "-4", "-o", "addr", "show", "scope", "global"],
        capture_output=True,
        text=True,
    )
    for line in result.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 4:
            return fields[3].split("/")[0]
    return ""


def write_policy(xdg, allow_open: bool) -> None:
    directory = xdg["config"] / "openjail"
    directory.mkdir(parents=True, exist_ok=True)
    flag = "true" if allow_open else "false"
    (directory / "config.toml").write_text(
        '[policy]\nnetwork_modes = ["off", "open"]\n'
        f"allow_open_network = {flag}\n"
    )


def enable_open_mode(project) -> None:
    config = project / ".openjail" / "config.toml"
    config.write_text(
        config.read_text() + '\n[env.work.network]\nmode = "open"\n'
    )


def test_open_mode_nat_and_host_loopback_block(project, xdg, echo_port):
    address = host_ipv4()
    if not address:
        pytest.skip("no global IPv4 address to test NAT against")

    write_policy(xdg, allow_open=True)
    enable_open_mode(project)

    probe = """\
import json, socket

facts = {}
facts["uid"] = __import__("os").getuid()
facts["cap"] = open("/proc/self/status").read().split("CapEff:")[1].split()[0]
facts["tap"] = "tap0" in open("/proc/net/dev").read()
facts["resolv"] = open("/etc/resolv.conf").read()

sock = socket.create_connection(("__ADDR__", __PORT__), 3)
sock.sendall(b"ping")
facts["echo"] = sock.recv(4).decode()
sock.close()

try:
    socket.create_connection(("10.0.2.2", __PORT__), 2)
    facts["host_loopback"] = "open"
except OSError:
    facts["host_loopback"] = "blocked"

open("facts.json", "w").write(json.dumps(facts))
""".replace("__ADDR__", address).replace("__PORT__", str(echo_port))
    (project / "probe.py").write_text(probe)

    assert main(["-C", str(project), "create", "work"]) == 0
    assert main(["-C", str(project), "run", "work", "--", "python3", "probe.py"]) == 0
    facts = json.loads((project / "facts.json").read_text())
    assert facts["uid"] == 0
    assert facts["cap"] == "0000000000000000"
    assert facts["tap"] is True
    assert "10.0.2.3" in facts["resolv"]
    assert facts["echo"] == "ping"
    assert facts["host_loopback"] == "blocked"


def test_open_mode_requires_the_policy_flag(project, xdg):
    write_policy(xdg, allow_open=False)
    enable_open_mode(project)
    assert main(["-C", str(project), "create", "work"]) == 4


def test_egress_log_is_only_for_proxy_mode(project):
    assert main(["-C", str(project), "create", "work"]) == 0
    assert main(["-C", str(project), "egress", "work"]) == 1
