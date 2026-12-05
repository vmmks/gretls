# gretls — Encrypted GRE over TLS 1.3 tunnels (Iran ⇄ Foreign)

GRE tunnels whose transport is N parallel TLS 1.3 connections (looks like normal HTTPS).
Raw GRE never leaves the server. Ubuntu 24.04, x86_64 / arm64.

## Install / open menu (both servers)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/vmmks/gretls/main/greinstall.sh)
```

After install: `gretls-menu`

## Normal mode (Iran connects to Foreign)

1. Foreign: menu **1 → 1** → copy the `gretls://...` token
2. Iran: menu **2 → 1** → paste the token
3. Iran Xray outbound address: `172.30.<ID>.2`

## Reverse mode (Foreign connects to Iran — no open tunnel port on foreign)

1. Iran: menu **2 → 2** → copy the token
2. Foreign: menu **1 → 2** → paste the token
3. Optional: Foreign menu **10** → Firewall lock (only SSH stays open)

## Features (v1.1)

- One service runs all tunnels; changes reload only the affected tunnel
- 1 foreign : N iran and 1 iran : N foreign (different Tunnel IDs), tunnels can share one port
- Stalled TLS links detected within seconds, flows moved to healthy links
- Links renewed periodically (make-before-break) to avoid long-lived flow throttling
- Firewall lock (nftables) with 120 s safety timer
- Pinned certificate, PSK auth, active probes get an nginx page
- BBR + fq, large buffers, jumbo inner MTU, RPS/offloads

## Layers

```
Xray (Iran) -> GRE 172.30.ID.1 -> TUN 10.250.ID.1 -> TLS 1.3 x N (TCP) -> other server
```

## Beta (v1.2): SNI auto-rotation

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/vmmks/gretls/main/greinstall-beta.sh)
```

- The Iran server scans popular domains (real TLS handshake from Iran) and keeps the best 6, rescans every 24h
- SNI switches on fixed Tehran-time slots (e.g. every 4h: 00-04, 04-08, ...), links renewed without traffic loss
- In reverse mode the Iran server pushes the schedule to the foreign server inside the tunnel
- Both servers get the same timezone (Asia/Tehran) and NTP time sync when the token is pasted
- Existing tunnels: update both servers, then on Iran: Edit -> 7) SNI rotation -> turn on
