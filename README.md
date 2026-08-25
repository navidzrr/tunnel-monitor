# Tunnel Monitor

A self-hosted web panel that measures the health of a tunnel between two
servers — latency, packet loss, jitter, MOS, path MTU, throughput, interface
counters and IPsec SA state — with Telegram alerting that works even when the
monitoring host cannot reach Telegram directly.

Built for a two-region topology where **Server A** cannot reach Telegram
directly (egress to it is blocked or unreliable from that network) while
**Server B** has clean transit. Server B runs a small relay so the bot can
still deliver alerts on A's behalf.

```
    SERVER A                                             SERVER B
    203.0.113.10                                         203.0.113.20
    2002:cb00:710a::1  ◄────── GRE, mtu 1476 ──────►    2002:cb00:7114::1
    │                                                   │
    │ panel + prober :8088                              │ telegram-relay :8081
    │                                                   │
    └──── bot API calls, over the tunnel ──────────────►┤
                                                        │ clean transit
                                                        ▼
                                                 api.telegram.org
```

Server A never talks to `api.telegram.org`. It sends
`/bot<TOKEN>/sendMessage` to `http://[2002:cb00:7114::1]:8081` across the
tunnel; the relay forwards it out over B's transit.

### About this tunnel specifically

The GRE tunnel is **6to4-addressed and carries IPv6 only** — there is no IPv4
address on the tunnel interface. Both endpoints' IPv6 addresses are derived
from their public IPv4:

| | public IPv4 | hex | 6to4 address |
|---|---|---|---|
| A | 203.0.113.10 | `cb00710a` | `2002:cb00:710a::1` |
| B | 203.0.113.20 | `cb007114` | `2002:cb00:7114::1` |

Three consequences worth knowing:

- **All tunnel probing is ICMPv6.** Header overhead is 48 bytes (40 IPv6 +
  8 ICMPv6), not 28 — the PMTU numbers account for this automatically.
- **IPv6 literals in URLs need square brackets**, which is why
  `TELEGRAM_API_BASE` looks the way it does.
- **The relay uses host networking**, because Docker's IPv6 port publishing
  requires daemon-level `enable_ipv6` and is unreliable. nginx binds straight
  to B's 6to4 address and restricts access with its own `allow`/`deny`.

MTU 1476 is textbook GRE-over-IPv4 (1500 − 24). PMTU discovery should report
exactly that; anything lower means something in the path clamps further.

---

## What it measures

| Metric | Detail |
|---|---|
| **Latency** | min / avg / max / mdev, plus p50, p95, p99 per probe round |
| **Packet loss** | % per round, and aggregate availability over any window |
| **Jitter** | mean consecutive deviation (what a graph shows) **and** RFC 3550 smoothed interarrival jitter |
| **MOS** | ITU E-model quality score 1.0–4.5 — one number for "is this link usable" |
| **TCP handshake** | real connect() time to a port on B; catches ICMP being deprioritised relative to data traffic |
| **Path MTU** | binary-searched with DF set — the #1 cause of "ping works but transfers stall" on GRE |
| **Interface** | rx/tx bps and pps, byte totals, errors, drops, MTU, link flaps, operstate |
| **Tunnel device** | kind (gre/ipip/sit/vti), local → remote endpoints, addresses |
| **IPsec** | SA count, per-SA SPI and byte counters, policy count, optional strongSwan detail |
| **Routing** | confirms traffic to B actually leaves via the tunnel device, not the default route |
| **Throughput** | optional iperf3 up/down with retransmit count |

Two targets are worth configuring from the start: B's **tunnel IP** and B's
**public IP**. When they degrade together the problem is upstream transit; when
only the tunnel one degrades, the problem is the tunnel itself.

---

## Install

### 1. Server B — the relay

```bash
scp -r relay/ user@203.0.113.20:~/tunnel-relay/
```

On Server B, confirm its tunnel address first:

```bash
ip -6 addr show dev <tunnel-interface>
```

Then `cp .env.example .env` and set `BIND_IP6` to that address. `ALLOW_PREFIX`
is **Server A's** prefix, because A is the client:

```ini
BIND_IP6=2002:cb00:7114::1
ALLOW_PREFIX=2002:cb00:710a::/48
RELAY_PORT=8081
```

```bash
docker compose up -d --build
```

Verify from **Server A** that it is reachable across the tunnel:

```bash
curl -6 "http://[2002:cb00:7114::1]:8081/healthz"
```

That must print `relay ok` before you go further — if it doesn't, the panel
will run fine but no alert will ever reach you.

### 2. Server A — the panel

```bash
scp -r tunnel-monitor/ user@203.0.113.10:~/
```

`config.yml` is already filled in for this topology. Put secrets in `.env`:

```bash
cd ~/tunnel-monitor && cp .env.example .env
```

```ini
TELEGRAM_TOKEN=8123456789:AAF...
TELEGRAM_CHAT_ID=123456789
TELEGRAM_API_BASE=http://[2002:cb00:7114::1]:8081
PANEL_AUTH_USER=admin
PANEL_AUTH_PASS=pick-something-real
```

```bash
docker compose up -d --build
```

Open `http://203.0.113.10:8088`. Firewall that port to your own IP — basic
auth is a lock, not a wall.

## Getting your Telegram chat id

Message your bot once, then from Server A:

```bash
curl -s "http://[2002:cb00:7114::1]:8081/bot<YOUR_TOKEN>/getUpdates" | grep -o '"id":[0-9-]*' | head -1
```

Or start the panel with the token set and send `/id` to the bot.

---

## Bot commands

| Command | Does |
|---|---|
| `/status` | live health of every target and interface |
| `/stats [target] [hours]` | aggregate over a window (default 24h) |
| `/ping [target]` | run a probe round right now |
| `/mtu [target]` | path MTU discovery over the tunnel |
| `/trace [target]` | ICMP traceroute |
| `/speed` | iperf3 throughput test |
| `/iface` | interface counters and IPsec SAs |
| `/events [n]` | recent alerts and recoveries |
| `/mute [minutes]` / `/unmute` | silence alerts during maintenance |

Only chat ids in `allowed_chat_ids` (defaulting to your `chat_id`) may issue
commands.

---

## Alerting behaviour

Rules fire only after a condition holds continuously for `for_seconds`, and
resolve only after it has been clear for the same span. A single dropped packet
on a flaky link does not page you.

If the tunnel is down, the alert about it cannot be delivered — the delivery
path *is* the tunnel. Undelivered alerts are **queued and flushed in
chronological order** once the relay is reachable again, each stamped with how
long it was delayed. You get the full incident story after recovery, in the
order it happened.

Adjust thresholds in `config.yml` under `alerts.rules`. Metrics available to
rules: `loss`, `rtt_avg`, `rtt_min`, `rtt_max`, `rtt_p95`, `rtt_p99`, `jitter`,
`jitter_rfc`, `mos`, `tcp_ms`.

---

## Why the container needs privileges

`docker-compose.yml` uses host networking plus two capabilities:

- **`network_mode: host`** — the prober must see the tunnel interface and send
  packets over it. A bridged container would measure the wrong path entirely.
- **`NET_RAW`** — raw ICMP sockets for ping, PMTU discovery and traceroute.
- **`NET_ADMIN`** — reading `ip xfrm state` for IPsec SA counters.

`/sys/class/net` is mounted read-only for interface counters. Nothing is
mounted writable except the database volume.

---

## Troubleshooting

**Panel shows 100% loss to the tunnel address but the link is fine.**
First check the address is right — B's 6to4 address is inferred in
`config.yml` and marked with a CHECK comment. Then confirm the route actually
uses the tunnel; the card footer shows `via <dev>`:

```bash
ip -6 route get 2002:cb00:7114::1
```

If that names anything other than your tunnel device, routing needs fixing,
not the monitor.

**Path MTU comes back below ~1400 and large transfers hang.**
That is the classic GRE symptom. Clamp MSS on both ends:

This tunnel carries IPv6, so clamp with `ip6tables` (on both ends):

```bash
ip6tables -t mangle -A FORWARD -o tun0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
```

Expect PMTU to report **1476**. A lower number means something clamps further
down the path.

**Interfaces show "not present".**
The container reads `/sys/class/net`. Confirm the device name matches
`config.yml` exactly — `ip -br link` on the host.

**Telegram shows an error in the panel footer.**
Test the path end to end with the **Test bot** button, or from Server A:

```bash
curl -6 -v "http://[2002:cb00:7114::1]:8081/healthz"
```

A connection refused means the relay isn't bound to that address; a 403 means
`ALLOW_PREFIX` on B doesn't cover A's tunnel address; a timeout means the
tunnel itself is down.

**`socket: Operation not permitted`.**
`NET_RAW` was dropped. Confirm `cap_add` survived any edits to the compose file.

---

## Configuration reference

Everything lives in `config.yml`, which is commented throughout. Secrets in
`.env` override the file, so `config.yml` is safe to keep in version control
while `.env` is not.

Data is stored in SQLite on the `tunnel-data` volume. Raw samples are kept for
`retention_days` (default 7), then folded into hourly rollups kept for
`rollup_retention_days` (default 180). Ranges longer than 48h read from the
rollups automatically, so the 30-day view stays fast.
