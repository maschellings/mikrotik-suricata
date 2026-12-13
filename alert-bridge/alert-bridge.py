#!/usr/bin/env python3
"""Suricata eve.json -> Telegram alert + MikroTik auto-block bridge.

Adapted from filip-lebiecki/suricata for a RouterOS container deployment
fed by three sniff-tzsp mirrors (forward in/out on the WAN, input on the WAN).

Follows eve.json like `tail -F` (survives truncation and re-creation), and for
every alert with severity <= MAX_SEVERITY decides what to do:

  inbound alert  (attacker = source, outside HOME_NETS)
      TCP                      -> block source
      UDP / ICMP / other       -> block only if reputation-listed, else alert
  outbound alert (attacker = destination, a LAN host talked to it)
      malware / C2 / phishing  -> block destination
      reputation-listed        -> block destination
      anything else            -> alert only (POLICY / INFO hits are often
                                  legitimate services)

UDP and ICMP sources can be spoofed, so a non-reputation UDP alert never
causes a block: otherwise anyone could make the router ban an arbitrary IP.

Progressive bans: the ban length grows for repeat offenders. With the default
tiers, a first offence is banned 1 h, an IP that comes back within
RECIDIVE_WINDOW (7 days) after its ban ended moves up one tier (24 h, then
7 days, then 30 days), and an IP unseen for FORGET_AFTER (30 days) after its
ban ended starts again at 1 h.
The strike history is kept in a small JSON file so it survives restarts.

Router restarts: address-list entries with a timeout are dynamic, so RouterOS
drops them on every reboot or upgrade. At start-up the bridge reads the list
from the router and puts back every ban it still holds, with the time it has
left. The container lives on the router, so a router reboot always restarts
the bridge too.
While an IP is still banned, further alerts for it (e.g. a second reputation
signature on the same packet) neither call the router nor count as a strike.

Safety nets: whitelist (RFC1918, own WAN IP, upstream resolvers, extra IPs
from the env), a cap on simultaneous blocks, and DRY_RUN mode which logs
what would have been blocked without touching the router.

Config via environment (see env.example):
  DRY_RUN          1 = observe only (default), 0 = really block
  TG_TOKEN         Telegram bot token (empty = no Telegram)
  TG_CHAT          Telegram chat id
  MT_HOST          router address seen from the container, e.g. 172.18.0.1
  MT_USER          REST API user (default: suricata)
  MT_PASS          REST API password (required unless DRY_RUN=1)
  SURICATA_YAML    path of suricata.yaml (default /etc/suricata/suricata.yaml);
                   own networks are read from its HOME_NET and reloaded when
                   the file changes, so a new WAN IP is picked up automatically
  WAN_IP           optional extra own IPv4 (CIDR), normally left empty
  WAN_IPV6_PREFIX  optional extra own IPv6 prefix (CIDR), normally left empty
  EXTRA_WHITELIST  comma-separated IPs/CIDRs never to block
  MAX_BLOCKS       max simultaneous blocks tracked by the bridge (default 20000)
  BLOCK_TIERS      ban lengths in seconds, comma-separated
                   (default 3600,86400,604800,2592000 = 1 h, 24 h, 7 days, 30 days)
  RECIDIVE_WINDOW  seconds after a ban ends during which a return escalates
                   to the next tier (default 604800 = 7 days)
  FORGET_AFTER     seconds after a ban ends after which the IP is forgotten
                   and starts again at the first tier (default 2592000 = 30 days)
  STATE_FILE       strike history (default /var/log/suricata/alert-bridge-state.json;
                   ".dryrun" is appended in DRY_RUN mode)
"""

from __future__ import annotations  # type hints stay valid on older Python 3

import base64
import collections
import ipaddress
import json
import os
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# Standard library only: no `requests` needed in the container image.
# The router's www-ssl uses a self-signed cert, so its TLS check is disabled;
# Telegram keeps normal certificate verification.
_ROUTER_TLS = ssl.create_default_context()
_ROUTER_TLS.check_hostname = False
_ROUTER_TLS.verify_mode = ssl.CERT_NONE

EVE_LOG = "/var/log/suricata/eve.json"
MAX_SEVERITY = 2          # 1=high, 2=medium; 3=informational is ignored
COOLDOWN = 300            # seconds before re-alerting same ip+signature
BLOCK_LIST = "suricata-block"
SAVE_EVERY = 60           # seconds between strike-history writes

# Reputation-list hits: the IP itself is known bad, so blocking it is safe
# even for UDP. Blocked silently and rolled up into a daily digest.
QUIET_PREFIXES = ("ET DROP", "ET CINS", "ET TOR", "ET 3CORESec",
                  "ET COMPROMISED", "ET DSHIELD")

# Inbound scans: blocked as usual (TCP) or alerted (UDP), but never sent to
# Telegram one by one. Blocked ones are counted in the daily digest.
# Outbound scans (a LAN host scanning out) still notify.
SILENT_INBOUND_PREFIXES = ("ET SCAN",)

# Informational signatures: never a reason to block anybody.
INFO_PREFIXES = ("ET INFO", "ET P2P", "ET POLICY", "ET USER_AGENTS", "ET HUNTING")

# Outbound alerts (LAN host -> remote) that justify blocking the remote side.
OUTBOUND_BLOCK_PREFIXES = ("ET MALWARE", "ET TROJAN", "ET CNC",
                           "ET MOBILE_MALWARE", "ET PHISHING",
                           "ET ATTACK_RESPONSE")

DRY_RUN = os.environ.get("DRY_RUN", "1").strip() != "0"
TG_TOKEN = os.environ.get("TG_TOKEN", "")
TG_CHAT = os.environ.get("TG_CHAT", "")
MT_HOST = os.environ.get("MT_HOST", "")
MT_USER = os.environ.get("MT_USER", "suricata")
MT_PASS = os.environ.get("MT_PASS", "")
WAN_IP = os.environ.get("WAN_IP", "").strip()
WAN_IPV6_PREFIX = os.environ.get("WAN_IPV6_PREFIX", "").strip()
EXTRA_WHITELIST = [s.strip() for s in os.environ.get("EXTRA_WHITELIST", "").split(",") if s.strip()]
MAX_BLOCKS = int(os.environ.get("MAX_BLOCKS", "20000"))
BLOCK_TIERS = [int(s) for s in os.environ.get("BLOCK_TIERS", "3600,86400,604800,2592000").split(",") if s.strip()]
RECIDIVE_WINDOW = int(os.environ.get("RECIDIVE_WINDOW", "604800"))
FORGET_AFTER = int(os.environ.get("FORGET_AFTER", "2592000"))
STATE_FILE = os.environ.get("STATE_FILE", "/var/log/suricata/alert-bridge-state.json")
if DRY_RUN:
    STATE_FILE += ".dryrun"  # a dry run never pollutes the real strike history

if not BLOCK_TIERS or min(BLOCK_TIERS) <= 0:
    raise SystemExit("BLOCK_TIERS must list positive durations in seconds")
if not DRY_RUN and not (MT_HOST and MT_PASS):
    raise SystemExit("MT_HOST and MT_PASS are required when DRY_RUN=0")

SURICATA_YAML = os.environ.get("SURICATA_YAML", "/etc/suricata/suricata.yaml")

PRIVATE_NETS = ("192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12",
                "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
                "fc00::/7", "fe80::/10", "::1/128")

STATIC_WHITELIST = [
    ipaddress.ip_network(n, strict=False)
    for n in PRIVATE_NETS + (
        "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32",
        "9.9.9.9/32", "149.112.112.112/32",
    )
] + [ipaddress.ip_network(n, strict=False)
     for n in [WAN_IP, WAN_IPV6_PREFIX] + EXTRA_WHITELIST if n]

STATIC_HOME_NETS = [ipaddress.ip_network(n) for n in PRIVATE_NETS] + [
    ipaddress.ip_network(n, strict=False) for n in (WAN_IP, WAN_IPV6_PREFIX) if n
]

# Rebuilt by refresh_home_net() from the live HOME_NET in suricata.yaml, which
# start.sh keeps in sync with the current WAN IP. No public IP is hard-coded:
# when the ISP changes the address, the bridge follows on its own.
HOME_NETS: list = list(STATIC_HOME_NETS)   # which side of a flow is ours
WHITELIST: list = list(STATIC_WHITELIST)   # never blocked
_yaml_mtime = None
_yaml_checked = 0.0
YAML_CHECK_EVERY = 30  # seconds between mtime checks


def ros_time(seconds: int) -> str:
    """RouterOS duration, same format the router prints: 01:00:00, 7d00:00:00."""
    d, rest = divmod(int(seconds), 86400)
    h, rest = divmod(rest, 3600)
    m, s = divmod(rest, 60)
    hms = f"{h:02d}:{m:02d}:{s:02d}"
    return f"{d}d{hms}" if d else hms


def human(seconds: int) -> str:
    """Short label for logs and Telegram: 1h, 24h, 7d, 90m."""
    if seconds % 86400 == 0 and seconds >= 2 * 86400:
        return f"{seconds // 86400}d"
    if seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def parse_home_net(path: str) -> list:
    """Networks from the first uncommented `HOME_NET:` line of suricata.yaml."""
    with open(path, "r") as f:
        for raw in f:
            line = raw.strip()
            if not line.startswith("HOME_NET:"):
                continue  # skips commented copies (they start with '#')
            value = line.split(":", 1)[1].strip().strip("\"'").strip("[]")
            nets = []
            for token in value.split(","):
                token = token.strip()
                if not token or token.startswith(("!", "$")):
                    continue
                try:
                    nets.append(ipaddress.ip_network(token, strict=False))
                except ValueError:
                    print(f"HOME_NET: ignoring {token!r}", flush=True)
            return nets
    return []


def refresh_home_net(force: bool = False) -> None:
    """Reload HOME_NET when suricata.yaml changed (checked every 30 s)."""
    global HOME_NETS, WHITELIST, _yaml_mtime, _yaml_checked
    now = time.time()
    if not force and now - _yaml_checked < YAML_CHECK_EVERY:
        return
    _yaml_checked = now
    try:
        mtime = os.stat(SURICATA_YAML).st_mtime
        if not force and mtime == _yaml_mtime:
            return
        nets = parse_home_net(SURICATA_YAML)
    except OSError as e:
        print(f"HOME_NET: cannot read {SURICATA_YAML}: {e}", flush=True)
        return
    _yaml_mtime = mtime
    if not nets:
        print("HOME_NET: no usable value found, keeping previous one", flush=True)
        return
    public = [n for n in nets if not n.is_private]
    HOME_NETS = list(STATIC_HOME_NETS) + nets
    WHITELIST = list(STATIC_WHITELIST) + public  # own public IPs never blocked
    shown = ", ".join(str(n) for n in public) or "none"
    print(f"HOME_NET loaded: own public networks = {shown}", flush=True)


_recent: dict[str, float] = {}      # ip|sid -> last time handled (cooldown)
_quiet_blocks: collections.Counter = collections.Counter()  # tier label -> count today
_digest_day = time.strftime("%Y-%m-%d")
_cap_warned = 0.0

# Strike history: ip -> {"tier": index in BLOCK_TIERS, "until": ban end, "last": ban start}
_state: dict[str, dict] = {}
_state_dirty = False
_state_saved = 0.0


def load_state() -> None:
    global _state
    try:
        with open(STATE_FILE, "r") as f:
            data = json.load(f)
    except FileNotFoundError:
        data = {}
    except (OSError, ValueError) as e:
        print(f"state: cannot read {STATE_FILE} ({e}), starting empty", flush=True)
        data = {}
    now = time.time()
    top = len(BLOCK_TIERS) - 1
    _state = {}
    for ip, s in data.items():
        try:
            entry = {"tier": min(int(s["tier"]), top),
                     "until": float(s["until"]), "last": float(s["last"]),
                     "sig": str(s.get("sig", ""))[:60]}
        except (KeyError, TypeError, ValueError):
            continue
        if now - entry["until"] <= FORGET_AFTER:
            _state[ip] = entry
    print(f"state: {len(_state)} known IPs, {active_blocks()} still banned "
          f"({STATE_FILE})", flush=True)


def save_state(force: bool = False) -> None:
    """Write the strike history atomically, at most every SAVE_EVERY seconds."""
    global _state_dirty, _state_saved
    now = time.time()
    if not _state_dirty or (not force and now - _state_saved < SAVE_EVERY):
        return
    for ip in [ip for ip, s in _state.items() if now - s["until"] > FORGET_AFTER]:
        del _state[ip]
    tmp = STATE_FILE + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(_state, f, separators=(",", ":"))
        os.replace(tmp, STATE_FILE)
        _state_dirty = False
        _state_saved = now
    except OSError as e:
        print(f"state: cannot write {STATE_FILE}: {e}", flush=True)


def is_banned(ip: str) -> bool:
    s = _state.get(ip)
    return bool(s) and s["until"] > time.time()


def next_tier(ip: str) -> int:
    """Tier for a new ban of this IP, from its strike history."""
    s = _state.get(ip)
    if not s:
        return 0
    since_end = time.time() - s["until"]
    if since_end > FORGET_AFTER:
        return 0
    if since_end <= RECIDIVE_WINDOW:
        return min(s["tier"] + 1, len(BLOCK_TIERS) - 1)
    return s["tier"]  # came back late: same length again, no escalation


def record_ban(ip: str, tier: int, sig: str = "") -> None:
    global _state_dirty
    now = time.time()
    _state[ip] = {"tier": tier, "until": now + BLOCK_TIERS[tier], "last": now,
                  "sig": sig[:60]}
    _state_dirty = True


def active_blocks() -> int:
    now = time.time()
    return sum(1 for s in _state.values() if s["until"] > now)


def in_nets(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in nets)


def whitelisted(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return True  # not an IP: never send it to the router
    return in_nets(ip, WHITELIST)


def pick_remote(ev: dict) -> tuple[str, bool]:
    """Return (remote_ip, inbound). inbound=True when the remote side opened the flow.

    The direction comes from the flow (who opened the connection), not from the
    packet that matched: a file sent by a server to a LAN client is part of an
    outbound session, its server is not an attacker. Falls back to the packet
    addresses for events without a flow object."""
    flow = ev.get("flow") or {}
    src = flow.get("src_ip") or ev.get("src_ip", "")
    dst = flow.get("dest_ip") or ev.get("dest_ip", "")
    if in_nets(src, HOME_NETS):
        return dst, False
    return src, True


def decide(sig: str, proto: str, inbound: bool) -> tuple[bool, str]:
    """Return (block, reason)."""
    reputation = sig.startswith(QUIET_PREFIXES)
    # Informational families fire on the server side of normal sessions
    # (an ELF download, a P2P peer...): the "attacker" would be a legit server.
    if not reputation and sig.startswith(INFO_PREFIXES):
        return False, "informational, never blocked"
    if inbound:
        if proto == "TCP":
            return True, "inbound TCP"
        if reputation:
            return True, f"inbound {proto} reputation"
        return False, f"inbound {proto}: spoofable, alert only"
    if reputation or sig.startswith(OUTBOUND_BLOCK_PREFIXES):
        return True, "outbound malicious destination"
    return False, "outbound non-malware: alert only"


def cooled_down(key: str) -> bool:
    now = time.time()
    if now - _recent.get(key, 0) < COOLDOWN:
        return False
    _recent[key] = now
    for k in [k for k, t in _recent.items() if now - t > COOLDOWN * 4]:
        del _recent[k]
    return True


def http_json(method: str, url: str, payload: dict | None, timeout: int,
              auth: tuple[str, str] | None = None,
              context: ssl.SSLContext | None = None) -> tuple[int, str]:
    """Send a JSON request, return (status, body). HTTP errors are returned, not raised."""
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=context) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")


def telegram_send(text: str) -> None:
    if not TG_TOKEN or not TG_CHAT:
        return
    try:
        status, body = http_json(
            "POST", f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
            {"chat_id": TG_CHAT, "text": text}, timeout=10)
        if status != 200:
            print(f"telegram failed: HTTP {status} {body[:200]}", flush=True)
    except (urllib.error.URLError, OSError) as e:
        print(f"telegram failed: {e}", flush=True)


def mikrotik_extend(base: str, ip: str, timeout: str) -> bool:
    """The router already holds an entry for ip: set its timeout to the new length."""
    query = urllib.parse.urlencode({"list": BLOCK_LIST, "address": ip})
    status, body = http_json("GET", f"{base}?{query}", None, timeout=5,
                             auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
    if status != 200:
        print(f"mikrotik lookup failed for {ip}: HTTP {status} {body[:200]}", flush=True)
        return False
    try:
        entries = json.loads(body)
    except ValueError:
        entries = []
    if not entries:
        return True  # expired in between: nothing left to extend
    entry_id = urllib.parse.quote(entries[0][".id"], safe="*")
    status, body = http_json("PATCH", f"{base}/{entry_id}", {"timeout": timeout},
                             timeout=5, auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
    if status in (200, 201):
        return True
    print(f"mikrotik extend failed for {ip}: HTTP {status} {body[:200]}", flush=True)
    return False


def mikrotik_block(ip: str, signature: str, seconds: int) -> bool:
    family = "ipv6" if ipaddress.ip_address(ip).version == 6 else "ip"
    base = f"https://{MT_HOST}/rest/{family}/firewall/address-list"
    timeout = ros_time(seconds)
    try:
        status, body = http_json(
            "PUT", base,
            {
                "list": BLOCK_LIST,
                "address": ip,
                "timeout": timeout,
                "comment": signature[:60],
            },
            timeout=5, auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
        if status in (200, 201):
            return True
        # 400 "already have such entry": the router still holds an older ban
        # (e.g. the strike history was lost), so bring it to the new length.
        if "already" in body:
            return mikrotik_extend(base, ip, timeout)
        print(f"mikrotik block failed for {ip}: HTTP {status} {body[:200]}", flush=True)
        return False
    except (urllib.error.URLError, OSError) as e:
        print(f"mikrotik block failed for {ip}: {e}", flush=True)
        return False


def mikrotik_listed(family: str) -> set | None:
    """Addresses currently in BLOCK_LIST on the router, None if unreachable."""
    query = urllib.parse.urlencode({"list": BLOCK_LIST})
    try:
        status, body = http_json("GET", f"https://{MT_HOST}/rest/{family}/firewall/address-list?{query}",
                                 None, timeout=30, auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
    except (urllib.error.URLError, OSError) as e:
        print(f"resync: router unreachable ({e})", flush=True)
        return None
    if status != 200:
        print(f"resync: list read failed, HTTP {status} {body[:200]}", flush=True)
        return None
    try:
        return {str(e.get("address", "")).split("/")[0] for e in json.loads(body)}
    except (ValueError, AttributeError):
        return None


def resync_router(snapshot: list, attempts: int = 20, wait: int = 30) -> None:
    """Put back the bans the router lost (reboot, upgrade), with their time left.

    snapshot: [(ip, until, tier, sig)] taken from the strike history at start-up.
    Runs in a background thread so that alerts keep being handled meanwhile;
    retries while the router's REST API is not up yet after a reboot."""
    if DRY_RUN or not snapshot:
        return
    families = {"ipv6" if ipaddress.ip_address(ip).version == 6 else "ip" for ip, *_ in snapshot}
    listed: set = set()
    for family in families:
        for attempt in range(attempts):
            found = mikrotik_listed(family)
            if found is not None:
                listed |= found
                break
            time.sleep(wait)
        else:
            print(f"resync: gave up reading the {family} list, bans not restored", flush=True)
            return
    restored = failed = 0
    for ip, until, tier, sig in snapshot:
        left = int(until - time.time())
        if left < 60 or ip in listed:
            continue
        if mikrotik_block(ip, sig or f"restored, tier {tier + 1}", left):
            restored += 1
        else:
            failed += 1
    print(f"resync: {len(listed)} bans on the router, {restored} restored, {failed} failed",
          flush=True)
    if restored or failed:
        telegram_send(f"Suricata bridge: {restored} bans restored on the router "
                      f"(lost after a restart)" + (f", {failed} failed" if failed else ""))


def maybe_send_digest() -> None:
    """First alert of a new day flushes yesterday's quiet-block counts."""
    global _quiet_blocks, _digest_day
    today = time.strftime("%Y-%m-%d")
    if today == _digest_day:
        return
    total = sum(_quiet_blocks.values())
    if total:
        verb = "would have blocked" if DRY_RUN else "silently blocked"
        detail = ", ".join(f"{label}: {_quiet_blocks[label]}"
                           for label in (human(t) for t in BLOCK_TIERS)
                           if _quiet_blocks[label])
        telegram_send(f"{_digest_day}: {verb} {total} IPs (reputation lists + inbound scans) "
                      f"({detail}), {active_blocks()} bans active")
    _digest_day = today
    _quiet_blocks = collections.Counter()


def follow(path: str):
    """tail -F: follow the file across rotation, truncation and re-creation."""
    f = None
    inode = None
    pos = 0
    while True:
        try:
            st = os.stat(path)
            if f is None or st.st_ino != inode or st.st_size < pos:
                if f:
                    f.close()
                f = open(path, "r")
                inode = st.st_ino
                f.seek(0, os.SEEK_END)  # only new events
                pos = f.tell()
            line = f.readline()
            if line:
                pos = f.tell()
                yield line
            else:
                save_state()  # quiet moment: flush pending strike history
                time.sleep(0.5)
        except FileNotFoundError:
            time.sleep(1)


def handle(ev: dict) -> None:
    global _cap_warned
    refresh_home_net()
    alert = ev.get("alert", {})
    if alert.get("severity", 3) > MAX_SEVERITY:
        return

    remote, inbound = pick_remote(ev)
    if not remote or whitelisted(remote):
        return
    if not cooled_down(f"{remote}|{alert.get('signature_id')}"):
        return

    maybe_send_digest()
    sig = alert.get("signature", "")
    proto = str(ev.get("proto", "")).upper()
    want_block, reason = decide(sig, proto, inbound)

    # Already banned (alerts still in flight when the ban was set, or a second
    # signature on the same packet): no router call, no extra strike, no message.
    if want_block and is_banned(remote):
        left = int(_state[remote]["until"] - time.time())
        print(f"alert sid={alert.get('signature_id')} {sig} remote={remote} "
              f"inbound={inbound} proto={proto} action=already banned "
              f"({human(BLOCK_TIERS[_state[remote]['tier']])}, {left}s left)", flush=True)
        return

    if want_block and active_blocks() >= MAX_BLOCKS:
        want_block, reason = False, f"cap of {MAX_BLOCKS} blocks reached"
        if time.time() - _cap_warned > 3600:
            _cap_warned = time.time()
            telegram_send(f"Suricata bridge: block cap ({MAX_BLOCKS}) reached, "
                          "new attackers are alerted but not blocked")

    tier = next_tier(remote) if want_block else 0
    length = human(BLOCK_TIERS[tier])
    step = f"tier {tier + 1}/{len(BLOCK_TIERS)}"
    if want_block and DRY_RUN:
        record_ban(remote, tier, sig)
        action = f"DRY-RUN would block {length} ({step})"
    elif want_block:
        if mikrotik_block(remote, sig, BLOCK_TIERS[tier]):
            record_ban(remote, tier, sig)
            action = f"blocked {length} ({step})"
        else:
            action = "block FAILED"  # not recorded: the next alert retries
    else:
        action = "alert only"

    # Inbound alerts that did not lead to a block are UDP/ICMP probes towards
    # closed ports (spoofable, never blocked): logged, never sent one by one.
    silent_inbound = inbound and (not want_block or sig.startswith(SILENT_INBOUND_PREFIXES))
    # Informational families (ET INFO, P2P, POLICY...) are logged, never sent.
    quiet = ((want_block and sig.startswith(QUIET_PREFIXES)) or silent_inbound
             or reason.startswith("informational"))
    if quiet:
        if want_block:
            _quiet_blocks[length] += 1
    else:
        telegram_send(
            "Suricata alert\n"
            f"{sig}\n"
            f"{ev.get('src_ip')}:{ev.get('src_port', '')} -> "
            f"{ev.get('dest_ip')}:{ev.get('dest_port', '')} {proto}\n"
            f"severity {alert.get('severity')} | {action} ({reason})"
        )
    print(f"alert sid={alert.get('signature_id')} {sig} remote={remote} "
          f"inbound={inbound} proto={proto} action={action} reason={reason}",
          flush=True)
    save_state()


def main() -> None:
    mode = "DRY-RUN (no blocking)" if DRY_RUN else f"blocking via {MT_HOST}"
    print(f"following {EVE_LOG}, {mode}", flush=True)
    tiers = ", ".join(human(t) for t in BLOCK_TIERS)
    print(f"ban tiers: {tiers} | escalate if back within {human(RECIDIVE_WINDOW)} "
          f"| forget after {human(FORGET_AFTER)} | cap {MAX_BLOCKS}", flush=True)
    refresh_home_net(force=True)
    load_state()
    now = time.time()
    snapshot = [(ip, s["until"], s["tier"], s.get("sig", ""))
                for ip, s in _state.items() if s["until"] > now]
    threading.Thread(target=resync_router, args=(snapshot,), daemon=True).start()
    try:
        for line in follow(EVE_LOG):
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            if ev.get("event_type") == "alert":
                handle(ev)
    finally:
        save_state(force=True)


if __name__ == "__main__":
    main()
