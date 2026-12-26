# gretls — Encrypted GRE over TLS 1.3 tunnels (Iran ⇄ Foreign)

GRE tunnels whose transport is N parallel TLS 1.3 connections (looks like normal HTTPS).
Raw GRE never leaves the server. Ubuntu 24.04, x86_64 / arm64.

## Install / open menu (both servers)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/vmmks/gretls/main/greinstall.sh)
```

After install: `gretls-menu`  (update later with menu **12**)

## Reverse mode (recommended — foreign server needs no open tunnel port)

1. Iran: menu **2 → 2** → choose SNI auto-rotate → copy the `gretls://...` token
2. Foreign: menu **1 → 2** → paste the token
3. Optional: Foreign menu **10** → Firewall lock (only SSH stays open)
4. Iran Xray outbound address: `172.30.<ID>.2`

## Normal mode (Iran connects to Foreign)

1. Foreign: menu **1 → 1** → copy the token
2. Iran: menu **2 → 1** → paste the token (choose SNI auto-rotate)

## Features (v1.3)

- **SNI auto-rotation**: the Iran server scans popular domains with real TLS handshakes from Iran,
  keeps the best 6 (rescans every 24h) and switches SNI on fixed Tehran-time slots
  (e.g. every 4h: 00-04, 04-08, ...); links are renewed make-before-break, no traffic loss.
  In reverse mode the schedule is pushed to the foreign server inside the tunnel.
- Both servers get the same timezone (Asia/Tehran) and NTP time sync when the token is pasted
- One service runs all tunnels; changes reload only the affected tunnel
- 1 foreign : N iran and 1 iran : N foreign (different Tunnel IDs), tunnels can share one port
- Stalled TLS links detected within seconds, flows moved to healthy links
- Periodic link renewal (default 10 min) against long-lived flow throttling
- Firewall lock (nftables) with 120 s safety timer
- Pinned certificate, PSK auth v2 (nonce challenge-response, one-time; v1 peers
  still accepted unless `AUTH=required` in the tunnel config), handshake rate
  limiting, active probes get an nginx page
- Smart link scheduler: per-link RTT (PING/PONG control frames) + queue depth
  score, flows pinned while active and rebalanced on idle gaps (flowlets)
- Early SNI failover if the current SNI stops working mid-slot, and optional
  multi-endpoint dialing (`SERVERS=host:port,host:port` in the tunnel config)
- Doctor health check (menu **14**): service, versions, timezone/NTP, config
  validation (`gretls -check`), per-tunnel links/RTT, GRE ping, firewall lock
- Verified releases: payload SHA-256 in the installer, `greinstall.sh.sha256`
  checked on update, reproducible `bash build.sh` + CI
- BBR + fq, large buffers, jumbo inner MTU, RPS/offloads

## Layers

```
Xray (Iran) -> GRE 172.30.ID.1 -> TUN 10.250.ID.1 -> TLS 1.3 x N (TCP) -> other server
```

Core source: `src/`

## Development / build

```bash
bash build.sh              # vet + tests, cross-compile amd64/arm64, embed into installer, verify
bash build.sh --skip-tests # same, without the test suite
bash build.sh --verify-only
bash build.sh --set-version 1.3.0
```

`VERSION` is the single source of truth; `build.sh` syncs it into the core and
installer, records payload SHA-256 values in the script, keeps
`greinstall-beta.sh` identical to `greinstall.sh`, and writes
`greinstall.sh.sha256` (checked by menu **12** update before applying).

## Planned (experimental, needs real-server testing first)

- Stage 6: TUN multi-queue with GSO/GRO offload, and small-packet duplication
  over two links for lossy paths. Not in v1.3.
