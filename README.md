# cping

Minimal Cisco-style ping. Single C file per platform, no dependencies. IPv4 and IPv6.
Unix uses unprivileged DGRAM ICMP sockets; Windows uses the iphlpapi ICMP APIs.

## Build

```sh
cc -O2 -o cping cping.c
```

Windows (separate file, uses `iphlpapi` instead of sockets):

```sh
cl /O2 /MT -Fe:cping.exe cping-windows.c /link iphlpapi.lib ws2_32.lib
```

No libraries, no configure step. Compiles clean under `-Wall -Wextra -pedantic`
(C89/C99/C11).

## Usage

```sh
./cping [-4|-6] <host> [count] [timeout_ms] [interval_ms]
```

| Arg | Default | Meaning |
|---|---|---|
| `-4` | (off) | force IPv4 (fails if host has no A record) |
| `-6` | (off) | force IPv6 (fails if host has no AAAA record) |
| `host` | (required) | hostname or IP, v4 or v6 |
| `count` | 5 | number of echoes to send |
| `timeout_ms` | 2000 | per-echo reply timeout, must be > 0 |
| `interval_ms` | 1000 | delay between sends, must be >= 0 |

Without `-4`/`-6`, the first resolved address wins (IPv6 first if DNS returns both).
`timeout_ms` and `interval_ms` are validated: invalid values exit with an error
instead of hanging or misbehaving.

Exit code is 0 only if every sent echo got a reply.

```sh
./cping 1.1.1.1 5            # 5 pings, 2s timeout, 1s interval
./cping 2606:4700:4700::1111 # IPv6
./cping ::1 3 1000 200       # loopback, 1s timeout, 200ms interval
./cping -4 example.com 3     # force IPv4
```

## Compatibility

| Platform | Status | Notes |
|---|---|---|
| macOS | works | unprivileged DGRAM ICMP; kernel does not fill the IPv4 checksum, so cping computes it |
| Linux | works | unprivileged DGRAM ICMP (needs `ping_group_range` to include your group, default on most distros); kernel fills the IPv4 checksum, cping's own is harmless |
| Windows | works | `cping-windows.c` via `IcmpSendEcho`/`Icmp6SendEcho2`; unprivileged, same APIs `ping.exe` uses; ICMPv6 needs Vista+ |

### How it works

- Sends ICMP echo requests on `SOCK_DGRAM` + `IPPROTO_ICMP`/`ICMPv6` sockets — no root needed.
- The kernel computes the ICMPv6 checksum; for IPv4 cping computes it in userspace because
  macOS does not fill it on DGRAM sockets.
- On loopback the kernel echoes the request back to the same socket; cping skips those
  self-echoes and matches the reply by type and sequence number.
- Reply packets are parsed by detecting an IP header via the version nibble, so the same code
  handles macOS (delivers the full IP packet) and Linux (delivers ICMP only).
- Windows: `IcmpSendEcho`/`Icmp6SendEcho2` handle the ICMP header, checksum, and reply
  matching in the OS; the reply struct carries status and round-trip time directly.

### Limitations

- ICMP id is `getpid() & 0xffff`; two processes with the same low 16 bits of pid could collide.
- Linux with a restricted `ping_group_range` will fail to open the socket (needs root or
  `CAP_NET_RAW` for a raw-socket fallback, which is not implemented).
- Windows: outbound echo requests must be allowed by the firewall (default on most setups;
  the stateful reply is always allowed).