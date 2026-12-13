# mikrotik-suricata

Suricata IDS built from source, wired up to ingest a **TZSP-mirrored**
traffic stream from a MikroTik RouterOS device (e.g. a CCR series
router) via `sniff-tzsp` mangle rules, no dedicated span port or
hardware TAP required. An optional bridge, `alert-bridge`, turns
Suricata alerts into temporary bans on the router (MikroTik
address-list + RAW firewall rules) and Telegram notifications.

Built and tested on a MikroTik CCR2116 (ARM64) running Docker natively
through RouterOS's container feature, with the container orchestrated
via Portainer. Should work on any arm64/amd64 Docker host with a
RouterOS device mirroring traffic to it.

## Why this exists

RouterOS can mirror routed traffic to an external target using
`action=sniff-tzsp` in a mangle rule. The receiving end gets a UDP
stream of TZSP-encapsulated packets, a format Suricata can't read
directly. This project decodes that stream and feeds it into Suricata
as if it were a live interface:

```
WAN traffic (mirrored)
        │  RouterOS mangle: action=sniff-tzsp
        ▼
   UDP:37008 (TZSP)
        │
   tzsp2pcap  ──decodes──►  tcpreplay  ──injects──►  veth-tzsp0
                                                          │
                                                    (veth pair)
                                                          │
                                                     veth-tzsp1
                                                          │
                                                      Suricata
                                                    (af-packet)
                                                          │
                                                      eve.json
                                                          │
                                                    alert-bridge
                                                     │        │
                                  RouterOS REST API ◄┘        └► Telegram
                              (address-list suricata-block)
```

`tzsp2pcap` and `tcpreplay` never touch a real NIC, the veth pair is
just an in-container pipe, isolated from the container's actual
network interface.

## What's in the image

- Suricata built from the latest source tarball on
  openinfosecfoundation.org (auto-detected at build time, see the
  `LATEST_FILE` logic in the Dockerfile), with a Rust toolchain
  installed via rustup just for the build and removed afterwards
  (Debian's packaged Rust is too old for current Suricata releases).
- `tzsp2pcap` (https://github.com/thefloweringash/tzsp2pcap), compiled
  from source.
- Emerging Threats Open ruleset, refreshed via `suricata-update` on
  every container start and hot-reloaded every 6 hours.
- `alert-bridge` (`alert-bridge/alert-bridge.py`), Python standard
  library only.
- A few `suricata.yaml` adjustments baked into the image (see
  "Configuration changes" below), checked at build time.

## Configuration changes baked into the image

| Change | Why |
|---|---|
| `af-packet` interface `eth0` → `veth-tzsp1` | Suricata needs to listen on the decoded side of the veth pair, not a real NIC. |
| `checksum-checks: no` on that interface | Mirrored packets never carry a valid hardware-offloaded checksum, so Suricata would otherwise flag every packet as `SURICATA TCPv4 invalid checksum`. |
| `threads: 4` on that interface, `--runmode=workers` | Single-threaded capture dropped about 4.5 % of 95 million packets on a CCR2116; 4 worker threads dropped none, even with two simultaneous speed tests. |
| `stats: enabled: no` + the `eve-log` `- stats:` sub-type commented out | Disables the periodic stats dump. The eve-log stats sub-type errors out at startup if left enabled while the global stats block is off. |
| `threshold-file:` uncommented | Enables `/etc/suricata/threshold.config` for rule tuning (suppressing noisy signatures). |
| `eve-log` → `types:` trimmed to `- alert:` only | `eve.json` otherwise fills up with `flow`, `dns`, `http`, `tls`, etc. records for every connection. See `scripts/comment_eve_types.py`. |

The build ends with a check step: if a future Suricata release changes
the default `suricata.yaml` layout and one of the patches above silently
does nothing, or if `suricata -T` rejects the result, the build fails
with `PATCH FAILED: ...` instead of producing a broken image.

`start.sh` (the container entrypoint) additionally:

- Detects the host's current public IPv4/IPv6 (via ipify.org) and adds
  it to `HOME_NET` at startup, alongside the RFC1918 ranges. Without the
  public IP in `HOME_NET`, Suricata can't correctly tag traffic
  direction (`to_server` / `to_client`) for a lot of rules, since the
  mirrored traffic is captured on the WAN side.
- Re-checks the public IP every 15 minutes and restarts the container
  (via its restart policy) if it changed, so `HOME_NET` doesn't go stale
  on a dynamic IP connection.
- Creates the `veth-tzsp0`/`veth-tzsp1` pair with MTU 65535 (mirrored
  frames can arrive larger than a typical 1500/9000 MTU depending on
  what the router captured before segmentation; a lower MTU produces
  `Message too long (errno=90)` warnings from tcpreplay).
- Runs `suricata-update` before starting.
- Starts `alert-bridge` in the background and restarts it if it exits.

## alert-bridge

`alert-bridge` follows `eve.json` and, for every alert of severity 1 or
2, decides whether to ban the remote IP on the router, notify, both, or
neither. It runs in observe-only mode (`DRY_RUN=1`) by default: it logs
what it would have blocked, without touching the router.

### Who is the attacker?

The direction comes from the **flow**, i.e. who opened the connection,
not from the packet that matched. A file sent by a server to a LAN
client belongs to a connection the LAN client opened, so that server is
not treated as an attacker. Events without a flow object fall back to
the packet addresses.

### Decisions

| Who opened the connection | Alert | Action |
|---|---|---|
| Internet | Reputation list (`ET DROP`, `ET CINS`, `ET DSHIELD`, `ET TOR`...) | Ban, silent, counted in the daily digest |
| Internet | `ET SCAN` over TCP | Ban, silent, counted in the daily digest |
| Internet | Any other TCP alert (exploit, `ATTACK_RESPONSE`...) | Ban + Telegram message |
| Internet | UDP / ICMP, not reputation-listed | No ban (the source may be spoofed), logged only |
| LAN | Malware, C2, phishing, `ATTACK_RESPONSE`, reputation | Ban the destination + Telegram message |
| LAN | Informational families (`ET INFO`, `ET P2P`, `ET POLICY`, `ET USER_AGENTS`, `ET HUNTING`) | No ban, logged only |
| LAN | Anything else (e.g. an outbound scan) | Telegram message |
| Either | Private ranges, own public IP, public resolvers, `EXTRA_WHITELIST` | Never banned |

UDP and ICMP sources can be forged, so a UDP alert that is not
reputation-listed never causes a ban: otherwise anyone could make the
router ban an arbitrary address. Informational signatures fire on the
server side of normal sessions (an ELF download, a game client, a P2P
peer), so they never cause a ban either.

The same IP and signature are handled at most once every 5 minutes, and
an IP that is already banned (e.g. two signatures on the same packet)
does not trigger a second router call.

### Progressive bans

| Offence | Ban |
|---|---|
| First | 1 hour |
| Back within 7 days after the previous ban ended | next tier: 24 hours, then 7 days, then 30 days |
| Back later than that | same length as last time |
| Not seen for 30 days after the ban ended | history forgotten, back to 1 hour |

The tiers and delays are configurable (`BLOCK_TIERS`, `RECIDIVE_WINDOW`,
`FORGET_AFTER`). The strike history is kept in
`/var/log/suricata/alert-bridge-state.json`.

### Router reboots and upgrades

RouterOS treats address-list entries that have a timeout as dynamic and
drops them on every reboot or upgrade. At start-up the bridge reads the
`suricata-block` list from the router and puts back every ban it still
holds, with the time it has left, retrying while the REST API is not up
yet. When the container runs on the router itself, a router reboot
restarts the bridge too, so the restore is automatic.

### Notifications

- One Telegram message per notified alert (see the table above).
- A daily digest with the number of silent bans per tier, sent with the
  first alert of the day.
- A message when bans were restored after a restart, and when the ban
  cap (`MAX_BLOCKS`) is reached.

### Settings

All settings are environment variables, set in `docker-compose.yml` or
as Portainer stack variables. Nothing secret is stored in the image or
the repository.

| Variable | Default | Meaning |
|---|---|---|
| `DRY_RUN` | `1` | `1` = observe only, `0` = really ban |
| `MT_HOST` | `172.18.0.1` | Router address as seen from the container |
| `MT_USER` / `MT_PASS` | `suricata` / empty | REST API account (see below) |
| `TG_TOKEN` / `TG_CHAT` | empty | Telegram bot token and chat id, empty = no Telegram |
| `EXTRA_WHITELIST` | empty | Comma-separated IPs/CIDRs never to ban |
| `MAX_BLOCKS` | `20000` | Cap on simultaneous bans |
| `BLOCK_TIERS` | `3600,86400,604800,2592000` | Ban lengths in seconds |
| `RECIDIVE_WINDOW` | `604800` | A return within this delay after a ban moves up one tier |
| `FORGET_AFTER` | `2592000` | After this delay, an IP starts again at the first tier |

The bridge logs every decision to `/var/log/suricata/alert-bridge.log`.
To check what it would do before enabling bans:

```sh
grep "would block" /var/log/suricata/alert-bridge.log | awk -F'sid=' '{print $2}' | cut -d' ' -f1-8 | sort | uniq -c | sort -rn | head -30
```

### Kill switch

To stop all blocking at once, from the router, without touching the
container:

```
/ip firewall raw disable [find comment~"Suricata"]
```

Removing the entries from the address-list is not enough on its own:
the bridge would put them back at its next start. To clear every ban
for good, also delete `/var/log/suricata/alert-bridge-state.json`
before restarting the container.

## RouterOS side

### Mirroring

Three mangle rules mirror the WAN traffic to wherever this container's
port 37008/udp is reachable:

```
/ip firewall mangle
add chain=forward in-interface=<wan> action=sniff-tzsp sniff-target=<docker-host-ip> sniff-target-port=37008 comment="Suricata IDS: TZSP mirror"
add chain=forward out-interface=<wan> action=sniff-tzsp sniff-target=<docker-host-ip> sniff-target-port=37008 comment="Suricata: LAN vers WAN"
add chain=input in-interface=<wan> action=sniff-tzsp sniff-target=<docker-host-ip> sniff-target-port=37008 comment="Suricata: attaques sur le routeur"
```

The first two cover traffic routed between the LAN and the internet,
the third covers traffic aimed at the router itself (scans, brute
force on its services).

If your Docker host's own container network isn't directly routable
from RouterOS (common when running Docker nested inside a RouterOS
container/App), publish the port on the host instead of relying on a
route into the overlay network, see the `ports:` mapping in
`docker-compose.yml`. Point `sniff-target` at the Docker host's
routable IP, not the container's internal overlay IP.

### Blocking (only needed for alert-bridge)

A dedicated REST API account, restricted to the Docker host, over
HTTPS with a self-signed certificate:

```
/user group add name=suricata policy=read,write,rest-api
/user add name=suricata group=suricata address=<docker-host-ip>/32 password=<long-random-password>

/certificate add name=rest-local common-name=<router-ip-seen-from-docker> subject-alt-name=IP:<router-ip-seen-from-docker> key-usage=digital-signature,key-encipherment,tls-server days-valid=3650
/certificate sign rest-local
/ip service set www-ssl certificate=rest-local available-from=<docker-host-ip>/32 disabled=no
```

Two RAW rules drop everything to and from the banned addresses, before
connection tracking:

```
/ip firewall raw
add chain=prerouting action=drop in-interface=<wan> src-address-list=suricata-block comment="Suricata: bloque entrant"
add chain=prerouting action=drop in-interface-list=<lan-interface-list> dst-address-list=suricata-block comment="Suricata: bloque sortant"
```

The rules stay fixed: the bridge only adds addresses to the
`suricata-block` list, with a timeout, so the list empties itself.

RouterOS cannot restrict an account to a single menu: with `write`, the
`suricata` account can change the whole configuration. The `address=`
restriction and `available-from` on `www-ssl` limit who can use it.

Recommended before enabling bans: an `input` chain that ends with a
drop on the WAN, DNS closed on the WAN, and no management service
reachable from the WAN. The bridge cuts reconnaissance short; it does
not replace a closed firewall.

## Building

```sh
docker build -t suricata-tzsp:latest .
```

Build time is roughly 15 to 25 minutes on a modest ARM64 host, most of
it compiling Suricata and its Rust components from source.

## Running

```sh
docker compose up -d
```

or deploy `docker-compose.yml` directly as a Portainer stack, see
[docs/INSTALL.md](docs/INSTALL.md) for the full walkthrough on a
MikroTik router.

Required capabilities: `NET_ADMIN` and `NET_RAW` (needed to create the
veth pair and run Suricata in af-packet mode).

`/var/log/suricata` is a named volume (`suricata-logs`), so `eve.json`,
`alert-bridge.log` and the ban history survive rebuilds and redeploys.
There is no rotation: `eve.json` keeps growing, by design, for long
retention.

## Known limitations

- **DNS lookups from the LAN are not seen.** LAN hosts usually ask the
  router, and the router asks its upstream resolver from its own
  `output` chain, which none of the mirrors cover. A host looking up a
  command-and-control domain raises no alert. Mirroring DNS from the LAN
  VLANs to the router, plus a bridge rule for LAN-to-gateway alerts,
  would close this gap.
- **Traffic between VLANs is not mirrored**, only WAN traffic, so
  lateral movement inside the network is invisible.
- **A banned IP is invisible to Suricata while banned**, since RAW runs
  before the mangle mirrors.
- **No liveness signal yet.** If the capture chain stops, alerts stop,
  which looks like a quiet day. The daily digest is only sent with the
  first alert of the day.
- The `sed`/`awk` config patches in the Dockerfile are anchored to the
  structure of the default `suricata.yaml` of the version fetched at
  build time; the check step makes a mismatch fail the build rather
  than ship a broken image.
- `HOME_NET` only tracks a single public IPv4/IPv6 pair; multi-WAN
  setups aren't handled.

## License

This repository (the Dockerfile, `start.sh`, `comment_eve_types.py`,
`alert-bridge.py`, the tests and `docker-compose.yml`) is licensed under
the [GNU Affero General Public License v3.0](LICENSE).

Note that AGPLv3's key obligation, providing source to anyone who
interacts with the software over a network, applies to the code in
*this* repository. It does not relicense Suricata itself (GPLv2),
tzsp2pcap, or the Emerging Threats Open ruleset, none of which are
vendored here; the Dockerfile only fetches and builds them from their
own upstream sources at build time, under their own respective
licenses.

## Credits

This project came out of a long, iterative debugging session, the kind
where you think you're an hour from done and you're actually still
eight hours out. Getting Suricata to actually see traffic mirrored
from inside a RouterOS container turned into a real troubleshooting
marathon: CRLF line endings silently breaking a shell script, `sed`
patterns matching the wrong line three times over, a network routing
problem caused by Docker running nested two layers deep inside
RouterOS's own container system, an MTU ceiling that only showed up
once real WAN traffic hit it, and a Suricata point release shipping
mid-project that had to be handled without breaking the build.

The core idea, decoding TZSP-mirrored traffic with `tzsp2pcap` and
`tcpreplay` to feed Suricata, isn't original to this repo; it follows
the same shape documented by
[filip-lebiecki/suricata](https://github.com/filip-lebiecki/suricata)
(see Dependencies below). `alert-bridge.py` started as an adaptation of
the `alert-bridge.py` script from that repository, then was largely
reworked for this environment (flow-based direction, spoofing
protection, progressive bans, restore after router reboots, standard
library only). This project reimplements these ideas for a different
environment: Docker running natively inside RouterOS itself, rather
than on a separate Linux box.

## Dependencies

- [Suricata](https://suricata.io/) / OISF, the IDS engine itself,
  built from source in the Dockerfile
- [tzsp2pcap](https://github.com/thefloweringash/tzsp2pcap) by
  thefloweringash, decodes the TZSP stream from RouterOS
- [Emerging Threats Open](https://rules.emergingthreats.net/), the
  ruleset used for detection
