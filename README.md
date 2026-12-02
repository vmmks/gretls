# gretls — Encrypted GRE over TLS 1.3 tunnel (Iran ⇄ Foreign)

GRE tunnel whose transport is N parallel TLS 1.3 connections (looks like normal HTTPS).
Raw GRE never leaves the server. Ubuntu 24.04, x86_64 / arm64.

## Install (run on both servers)

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/vmmks/gretls/main/greinstall.sh)
```

or

```bash
curl -fsSL https://raw.githubusercontent.com/vmmks/gretls/main/greinstall.sh -o greinstall.sh && sudo bash greinstall.sh
```

After install, open the menu any time with:

```bash
gretls-menu
```

## Steps

1. Foreign server → option **1** → copy the `gretls://...` token
2. Iran server → option **2** → paste the token
3. In the Iran Xray outbound use address `172.30.<ID>.2` instead of the foreign IP

## Layers

```
Xray (Iran) -> GRE 172.30.ID.1 -> TUN 10.250.ID.1 -> TLS 1.3 x N (TCP) -> Foreign
```

- Server certificate pinned, PSK authentication, active probes get an nginx page
- Per-flow hashing across TLS links, BBR + fq, large buffers, jumbo inner MTU, RPS
