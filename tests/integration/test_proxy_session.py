# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import json
import shutil
import socketserver
import threading

import pytest

from openjail import state
from openjail.cli import main

pytestmark = pytest.mark.skipif(
    not all(shutil.which(tool) for tool in ("bwrap", "systemd-run", "systemctl")),
    reason="bubblewrap and a systemd user manager are required",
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
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Echo)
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


def test_proxy_session_allows_and_denies(project, xdg, echo_port, capsys):
    global_dir = xdg["config"] / "openjail"
    global_dir.mkdir(parents=True, exist_ok=True)
    (global_dir / "config.toml").write_text(
        '[policy]\nnetwork_modes = ["off", "proxy"]\negress_allow = ["localhost"]\n'
    )
    config = project / ".openjail" / "config.toml"
    config.write_text(
        config.read_text()
        + f"""
[env.work.network]
mode = "proxy"
allow = ["localhost"]
ports = [{echo_port}]
allow_private = true
"""
    )

    probe = """\
import json, os, socket

facts = {}
facts["proxy_env"] = os.environ.get("HTTP_PROXY")
facts["https_proxy"] = os.environ.get("HTTPS_PROXY")


def connect(target):
    sock = socket.create_connection(("127.0.0.1", 3128), 3)
    sock.sendall(f"CONNECT {target} HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n".encode())
    head = b""
    while b"\\r\\n\\r\\n" not in head:
        chunk = sock.recv(1024)
        if not chunk:
            break
        head += chunk
    return sock, head.split(b"\\r\\n")[0].decode()


allowed, status = connect("localhost:__PORT__")
facts["allowed"] = status
allowed.sendall(b"ping")
facts["echo"] = allowed.recv(4).decode()
allowed.close()

denied, status = connect("blocked.example:443")
facts["denied"] = status
denied.close()

try:
    socket.create_connection(("127.0.0.1", __PORT__), 1)
    facts["direct"] = "open"
except OSError:
    facts["direct"] = "closed"

open("facts.json", "w").write(json.dumps(facts))
""".replace("__PORT__", str(echo_port))
    (project / "probe.py").write_text(probe)

    assert main(["-C", str(project), "create", "work"]) == 0
    assert main(["-C", str(project), "run", "work", "--", "python3", "probe.py"]) == 0
    facts = json.loads((project / "facts.json").read_text())
    assert facts["proxy_env"] == "http://127.0.0.1:3128"
    assert facts["https_proxy"] == "http://127.0.0.1:3128"
    assert facts["allowed"].startswith("HTTP/1.1 200")
    assert facts["echo"] == "ping"
    assert facts["denied"].startswith("HTTP/1.1 403")
    assert facts["direct"] == "closed"

    capsys.readouterr()
    assert main(["-C", str(project), "inspect", "work", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["egress_log"].endswith("net/egress.log")
    assert payload["network"] == "proxy"
    assert payload["network_allow"] == ["localhost"]

    capsys.readouterr()
    assert main(["-C", str(project), "egress", "work", "-n", "5"]) == 0
    output = capsys.readouterr().out
    assert "decision=allow" in output
    assert "decision=deny" in output

    log = state.env_dir(state.read_project_id(project), "work") / "net" / "egress.log"
    text = log.read_text()
    assert "decision=allow" in text
    assert "host=localhost" in text
    assert "decision=deny" in text
    assert "blocked.example" in text
