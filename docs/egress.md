# Egress control (M4)

M4 replaces "network is off" with an optional, auditable exit. The default is
still `off`.

## Modes

| Mode | What it does | Use |
| --- | --- | --- |
| `off` | network namespace with only loopback, no DNS | default, untrusted code |
| `proxy` | no route out; a loopback bridge to the filtering proxy | agent work against APIs and registries |
| `open` | NAT through `slirp4netns`; host loopback blocked, internet open | package installs, explicitly unsafe |

`proxy` is only accepted when the global policy lists it in `network_modes`.

## Two levels of trust

The project config arrives with a clone, so it cannot choose destinations on its
own. The global policy defines the universe and the project may only narrow it:

```toml
# ~/.config/openjail/config.toml - trusted
[policy]
network_modes = ["off", "proxy"]
egress_allow  = ["api.github.com", "*.npmjs.org"]
```

```toml
# .openjail/config.toml - untrusted
[env.open.network]
mode = "proxy"
allow = ["api.github.com"]
ports = [443]
```

A host outside `egress_allow` is a policy violation (exit 4). Wildcards match
subdomains only: `*.example.com` does not cover `example.com`.

## Open mode (unsafe)

`open` is a real NAT boundary built from `slirp4netns`, not a shared host
network:

- the CLI starts an outer `unshare -Un --map-root-user` user+network namespace;
- `slirp4netns -c --disable-host-loopback` configures `tap0`, a default route
  and DNS at `10.0.2.3`;
- bubblewrap then runs with `--unshare-all --share-net`, `--uid 0 --gid 0
  --cap-drop ALL`, so the session is **uid 0 inside the user namespace with
  `CapEff=0`**; files on the host are still owned by the real user.

Host loopback (`10.0.2.2`) is blocked; the internet and the LAN are reachable.
That makes `open` suitable for `npm install`/`pip install` but not for
untrusted code. `doctor` warns, and `create`/`inspect` print
`UNSAFE: NAT via slirp4netns, uid 0 inside`.

It requires both `network_modes = ["off", "open"]` and
`allow_open_network = true` in the global policy, plus the `slirp4netns` and
`unshare` binaries. `/etc/resolv.conf` is replaced with `nameserver 10.0.2.3`
so DNS goes through slirp.

## What the proxy enforces

- `CONNECT host:port` and plain HTTP absolute-form requests.
- Host normalization (lowercase, trailing dot removed, IDNA) and rejection of
  IP literals.
- Ports are restricted (default 443 and 80).
- DNS is resolved **on the host**, once, and the connection is made to the
  pinned address. With `allow_private = false` (the default) any loopback,
  private, link-local, multicast or reserved address is refused, which blocks
  DNS-rebinding to host services.
- Every decision is appended to `egress.log` in the instance directory:
  `time env=... host=... port=... decision=allow|deny reason=...`. No payload
  content is logged.
- Connection count, header size and handshake time are bounded.

## Architecture

```
jail netns (no route)
  └ 127.0.0.1:3128  in-jail bridge
        └ unix socket (short private runtime path)
              └ host proxy (one per session)
                    └ allowlist + DNS pinning + log
```

The bridge is a standalone Python script mounted read-only into the jail. It
starts the loopback listener, then runs the session command and exits with
its status. The host proxy is started by the CLI before the sandbox and
terminated with it; it also watches the CLI pid so a hard kill cannot leave
it behind. `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` (and the lowercase forms)
point at the bridge, and `NO_PROXY` only covers localhost.

The socket lives under `$XDG_RUNTIME_DIR/openjail-<uid>/` (or
`/tmp/openjail-<uid>/`) because unix socket paths are limited to about 108
bytes; the runtime directory is created with mode `0700` and symlinks are
refused.

## What it does not do

- **No raw TCP or UDP.** Only HTTP(S) through the proxy; SSH, databases and
  arbitrary protocols do not work.
- **No DNS in the jail.** Tools must use the proxy; anything that resolves
  names locally fails.
- **No TLS interception.** The allowlist is by host and port; an allowed host
  can still receive anything the agent sends. That is the exfiltration channel
  and it must be documented, not hidden.
- **No TLS content filtering**, path rules or bandwidth limits.
- **Open mode has no allowlist.** It is full NAT: any reachable host can be
  contacted. It is a deliberate escape hatch, not a weaker proxy.

## Bypass analysis

- The jail's netns has no route, so a direct connection fails immediately.
- The only reachable filesystem socket is the mounted proxy socket.
- The agent may connect to the socket directly; the host proxy applies the same
  rules.
- The agent may resolve names with its own DoH client; there is no route to any
  resolver.
- A compromised proxy is a host-side process running as the user; it is the
  smallest practical attack surface (no shell, no third-party code).
