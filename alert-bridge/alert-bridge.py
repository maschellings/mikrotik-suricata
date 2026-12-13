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
  TZ, REPORT_TIME  daily report time (default Europe/Brussels via compose, 06:00)
  SILENCE_MINUTES  alert when no alert at all arrives for this long (default 30)
  DNS_SINKHOLE     1 = answer NXDOMAIN on the router for malicious LAN lookups
  DNS_WHITELIST    comma-separated names never sinkholed
  Less common: STALL_MINUTES, SPIKE_RATIO, DIP_RATIO, DROP_ALERT_PCT,
  DROP_REPORT_PCT, DISK_MIN_FREE, HOURLY_KEEP_DAYS, DNS_COOLDOWN,
  DNS_SINKHOLE_SECONDS, METRICS_FILE, SINKHOLE_FILE, SURICATA_SOCKET.

Monitoring and the daily report are described in the monitoring section
below and in the README.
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
from datetime import datetime, timedelta, timezone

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

# Monitoring and daily report (see the monitoring section below).
SURICATA_SOCKET = os.environ.get("SURICATA_SOCKET", "/var/run/suricata/suricata-command.socket")
TZSP_PORT = int(os.environ.get("TZSP_PORT", "37008"))
REPORT_TIME = os.environ.get("REPORT_TIME", "06:00")          # local time, see TZ
SILENCE_MINUTES = int(os.environ.get("SILENCE_MINUTES", "30"))  # no alert at all
STALL_MINUTES = int(os.environ.get("STALL_MINUTES", "5"))       # no packet at all
SPIKE_RATIO = float(os.environ.get("SPIKE_RATIO", "5"))         # x usual median: alert now
DIP_RATIO = float(os.environ.get("DIP_RATIO", "0.2"))           # x usual median: in the report
DROP_ALERT_PCT = float(os.environ.get("DROP_ALERT_PCT", "5"))
DROP_REPORT_PCT = float(os.environ.get("DROP_REPORT_PCT", "0.5"))
DISK_MIN_FREE = float(os.environ.get("DISK_MIN_FREE", "10"))
HOURLY_KEEP_DAYS = int(os.environ.get("HOURLY_KEEP_DAYS", "90"))
METRICS_FILE = os.environ.get("METRICS_FILE", "/var/log/suricata/alert-bridge-metrics.json")
CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
try:
    from zoneinfo import ZoneInfo
    LOCAL_TZ = ZoneInfo(os.environ.get("TZ", "UTC"))
except Exception:                      # no tzdata: fall back to UTC
    LOCAL_TZ = timezone.utc

# DNS lookups from LAN hosts to their gateway (needs the DNS mirror rule).
DNS_ALERT_PREFIXES = ("ET MALWARE", "ET TROJAN", "ET CNC", "ET MOBILE_MALWARE",
                      "ET PHISHING", "ET EXPLOIT_KIT", "ET COINMINING")
SINKHOLE_PREFIXES = ("ET MALWARE", "ET TROJAN", "ET CNC", "ET MOBILE_MALWARE", "ET PHISHING")
DNS_COOLDOWN = int(os.environ.get("DNS_COOLDOWN", "3600"))      # per host and domain
DNS_SINKHOLE = os.environ.get("DNS_SINKHOLE", "0").strip() == "1"
DNS_SINKHOLE_SECONDS = int(os.environ.get("DNS_SINKHOLE_SECONDS", "86400"))
DNS_WHITELIST = [d.strip().lower().rstrip(".") for d in
                 os.environ.get("DNS_WHITELIST", "").split(",") if d.strip()]
SINKHOLE_COMMENT = "suricata-sinkhole"
SINKHOLE_FILE = os.environ.get("SINKHOLE_FILE", "/var/log/suricata/alert-bridge-sinkholes.json")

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

PRIVATE_NETWORKS = [ipaddress.ip_network(n) for n in PRIVATE_NETS]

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
_cap_warned = 0.0
_alerts_total = 0                   # every alert read, never reset (for the samples)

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


def cooled_down(key: str, window: int = COOLDOWN) -> bool:
    now = time.time()
    if now - _recent.get(key, 0) < window:
        return False
    _recent[key] = now
    for k in [k for k, t in _recent.items() if now - t > max(COOLDOWN * 4, DNS_COOLDOWN)]:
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


# ---------------------------------------------------------------------------
# Monitoring: counters, health checks, anomaly detection, daily report
# ---------------------------------------------------------------------------
# A background thread samples Suricata's counters (through its unix socket),
# the TZSP socket, the process and the volume once a minute. Samples are
# rolled up per hour and kept for HOURLY_KEEP_DAYS; each closed hour is
# compared with the median of the same hour over the previous 7 days, so a
# busy evening or the nightly update window is not mistaken for an anomaly.
# Problems that need action now are sent at once (rate-limited per kind);
# the rest go into the daily report, which also proves the bridge is alive.

_lock = threading.Lock()
_period: collections.Counter = collections.Counter()   # since the last report
_period_start = time.time()
_dns_events: list = []          # (client, domain, signature, action), this period
_anomalies: list = []           # report lines collected during the period
_hourly: list = []              # closed hours, oldest first
_hour_acc: dict = {}            # hour being collected
_samples: collections.deque = collections.deque(maxlen=60 * 48)
_last_report_day = ""
_last_alert_seen = time.time()
_started_at = time.time()
_immediate_sent: dict = {}      # kind -> time of last immediate message
_conditions: dict = {}          # ongoing problems (silence, stall...) for recovery messages
_metrics_dirty = False
_metrics_saved = 0.0
_sinkholes: dict = {}           # domain -> sinkhole end time
_sinkholes_dirty = False


def bump(key: str, n: int = 1) -> None:
    with _lock:
        _period[key] += n


def note_anomaly(text: str) -> None:
    """Record a line for the next daily report (deduplicated)."""
    global _metrics_dirty
    with _lock:
        if text not in _anomalies:
            _anomalies.append(text)
            _metrics_dirty = True


def immediate(kind: str, text: str, every: int = 3600) -> None:
    """Send a message at once, at most once per `every` seconds for this kind."""
    now = time.time()
    if now - _immediate_sent.get(kind, 0) < every:
        return
    _immediate_sent[kind] = now
    print(f"monitor: {kind}: {text}", flush=True)
    telegram_send(text)
    note_anomaly(text.split("\n")[0])


def condition(kind: str, active: bool, raise_text: str, clear_text: str) -> None:
    """Edge-triggered alert: one message when a problem starts, one when it ends."""
    was = _conditions.get(kind, False)
    if active and not was:
        _conditions[kind] = True
        print(f"monitor: {kind} started", flush=True)
        telegram_send(raise_text)
        note_anomaly(raise_text.split("\n")[0])
    elif not active and was:
        _conditions[kind] = False
        print(f"monitor: {kind} cleared", flush=True)
        telegram_send(clear_text)


# --- readers (small and separate, so the tests can replace them) -----------

def suricata_command(command: str, timeout: float = 10.0) -> dict | None:
    """Run a command on Suricata's unix socket, return its "message" or None."""
    import socket
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(SURICATA_SOCKET)
        def exchange(payload: dict) -> dict:
            # Suricata 8 reads newline-terminated messages: without the "\n"
            # it logs "incomplete client message" and closes the connection.
            s.sendall((json.dumps(payload) + "\n").encode())
            buf = b""
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
                try:
                    return json.loads(buf.decode(errors="replace"))
                except ValueError:
                    continue
            return json.loads(buf.decode(errors="replace"))
        hello = exchange({"version": "0.2"})
        if hello.get("return") != "OK":
            s.close()
            return None
        reply = exchange({"command": command})
        s.close()
        if reply.get("return") != "OK":
            return None
        return reply.get("message")
    except (OSError, ValueError):
        return None


def read_tzsp_drops() -> int | None:
    """Datagrams dropped by the kernel on the TZSP socket (UDP 37008)."""
    port = f":{TZSP_PORT:04X}"
    total, found = 0, False
    for path in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(path) as f:
                next(f, None)
                for line in f:
                    cols = line.split()
                    if len(cols) > 12 and cols[1].endswith(port):
                        total += int(cols[-1])
                        found = True
        except OSError:
            continue
    return total if found else None


def read_process(pid: int = 1) -> tuple[int | None, int | None]:
    """(resident memory in bytes, cpu time in clock ticks) of Suricata (PID 1)."""
    rss = ticks = None
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1]) * 1024
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
            ticks = int(fields[11]) + int(fields[12])
    except (OSError, IndexError, ValueError):
        pass
    return rss, ticks


def read_disk() -> tuple[float | None, int | None]:
    """(free space on the log volume in %, size of eve.json in bytes)."""
    free = size = None
    try:
        st = os.statvfs(os.path.dirname(EVE_LOG))
        free = 100.0 * st.f_bavail / st.f_blocks if st.f_blocks else None
    except OSError:
        pass
    try:
        size = os.stat(EVE_LOG).st_size
    except OSError:
        pass
    return free, size


def counter(tree: dict, *path: str) -> int | None:
    """Value at path in Suricata's counters, summed over per-thread blocks."""
    def walk(node, keys):
        if not keys:
            return node if isinstance(node, (int, float)) else None
        if isinstance(node, dict):
            if keys[0] in node:
                return walk(node[keys[0]], keys[1:])
            if "threads" in node:
                vals = [walk(t, keys) for t in node["threads"].values()]
                vals = [v for v in vals if v is not None]
                return sum(vals) if vals else None
        return None
    return walk(tree or {}, list(path))


def take_sample() -> dict:
    c = suricata_command("dump-counters") or {}
    rss, ticks = read_process()
    free, eve_size = read_disk()
    return {
        "ts": time.time(),
        "ok": bool(c),
        "packets": counter(c, "capture", "kernel_packets"),
        "kdrops": counter(c, "capture", "kernel_drops"),
        "bytes": counter(c, "decoder", "bytes"),
        "detect_alerts": counter(c, "detect", "alert"),
        "flow_mem": counter(c, "flow", "memuse"),
        "tcp_mem": counter(c, "tcp", "memuse"),
        "tzsp_drops": read_tzsp_drops(),
        "rss": rss, "ticks": ticks, "disk_free": free, "eve_size": eve_size,
        "alerts": _alerts_total,
    }


def delta(a, b) -> int:
    """Increase of a monotonic counter, tolerant to restarts and gaps."""
    if a is None or b is None:
        return 0
    return b - a if b >= a else b


def median(values: list):
    v = sorted(x for x in values if x is not None)
    if not v:
        return None
    m = len(v) // 2
    return v[m] if len(v) % 2 else (v[m - 1] + v[m]) / 2


# --- per-minute work --------------------------------------------------------

def on_sample(prev: dict | None, cur: dict) -> None:
    """Accumulate one minute, run the immediate checks, close hours."""
    global _hour_acc, _metrics_dirty
    _samples.append(cur)
    hour = int(cur["ts"] // 3600 * 3600)
    if _hour_acc and _hour_acc["ts"] != hour:
        close_hour(_hour_acc)
        _hour_acc = {}
    if not _hour_acc:
        _hour_acc = {"ts": hour, "packets": 0, "kdrops": 0, "tzsp_drops": 0, "bytes": 0,
                     "alerts": 0, "eve_bytes": 0, "rss": [], "cpu": [], "flow_mem": [],
                     "disk_free": [], "minutes": 0}
    acc = _hour_acc
    acc["minutes"] += 1
    for key in ("rss", "flow_mem", "disk_free"):
        if cur.get(key) is not None:
            acc[key].append(cur[key])
    if prev:
        elapsed = max(cur["ts"] - prev["ts"], 1)
        d = {k: delta(prev.get(k), cur.get(k))
             for k in ("packets", "kdrops", "tzsp_drops", "bytes", "alerts", "eve_size")}
        for k in ("packets", "kdrops", "tzsp_drops", "bytes", "alerts"):
            acc[k] += d[k]
        acc["eve_bytes"] += d["eve_size"]
        if prev.get("ticks") is not None and cur.get("ticks") is not None:
            cpu = 100.0 * delta(prev["ticks"], cur["ticks"]) / CLK_TCK / elapsed
            acc["cpu"].append(cpu)
        with _lock:
            _period["packets"] += d["packets"]
            _period["kdrops"] += d["kdrops"]
            _period["tzsp_drops"] += d["tzsp_drops"]
            _period["eve_bytes"] += d["eve_size"]
    _metrics_dirty = True
    check_now(cur)


def check_now(cur: dict) -> None:
    """Checks that cannot wait for the report."""
    now = cur["ts"]
    grace = now - _started_at > STALL_MINUTES * 60
    recent = list(_samples)[-(STALL_MINUTES + 1):]

    # Suricata unreachable: its socket does not answer.
    dead = grace and len(recent) > STALL_MINUTES and not any(s["ok"] for s in recent)
    condition("suricata_down", dead,
              f"Suricata : le moteur ne répond plus depuis {STALL_MINUTES} min "
              "(socket de contrôle muette). Le conteneur tourne-t-il encore ?",
              "Suricata : le moteur répond de nouveau.")

    # Capture stalled: Suricata answers but receives no packet.
    pk = [s["packets"] for s in recent if s["ok"] and s["packets"] is not None]
    stalled = grace and len(pk) > STALL_MINUTES and pk[-1] == pk[0]
    condition("capture_stalled", stalled,
              f"Suricata : capture à l'arrêt, aucun paquet reçu depuis {STALL_MINUTES} min. "
              "Vérifie les règles mangle sniff-tzsp et tzsp2pcap.",
              "Suricata : la capture a repris.")

    # Alert silence: packets may flow, but nothing matches any more.
    silent = (now - _started_at > SILENCE_MINUTES * 60
              and now - _last_alert_seen > SILENCE_MINUTES * 60)
    condition("silence", silent,
              f"Suricata : aucune alerte depuis {SILENCE_MINUTES} min, alors qu'il en arrive "
              "normalement des centaines par heure. Règles chargées ? eve.json écrit ?",
              "Suricata : les alertes arrivent de nouveau.")

    # Volume almost full.
    if cur.get("disk_free") is not None and cur["disk_free"] < DISK_MIN_FREE:
        immediate("disk", f"Suricata : volume des logs presque plein, "
                          f"{cur['disk_free']:.1f} % libre.", every=86400)


def close_hour(acc: dict) -> None:
    """Store a finished hour and compare it with the same hour of past days."""
    global _hourly, _metrics_dirty
    rec = {
        "ts": acc["ts"], "minutes": acc["minutes"],
        "packets": acc["packets"], "kdrops": acc["kdrops"], "tzsp_drops": acc["tzsp_drops"],
        "bytes": acc["bytes"], "alerts": acc["alerts"], "eve_bytes": acc["eve_bytes"],
        "rss": median(acc["rss"]), "cpu": median(acc["cpu"]),
        "flow_mem": median(acc["flow_mem"]), "disk_free": min(acc["disk_free"]) if acc["disk_free"] else None,
    }
    _hourly.append(rec)
    cutoff = acc["ts"] - HOURLY_KEEP_DAYS * 86400
    _hourly = [h for h in _hourly if h["ts"] >= cutoff]
    _metrics_dirty = True
    if rec["minutes"] >= 45:          # ignore partial hours (restarts)
        check_hour(rec)


def baseline(key: str, ts: int) -> float | None:
    """Median of the same hour over the previous 7 days (needs 3 of them)."""
    past = {h["ts"]: h for h in _hourly}
    values = [past[ts - k * 86400][key] for k in range(1, 8)
              if ts - k * 86400 in past and past[ts - k * 86400].get("minutes", 0) >= 45
              and past[ts - k * 86400].get(key) is not None]
    return median(values) if len(values) >= 3 else None


def local_hour(ts: float) -> str:
    return datetime.fromtimestamp(ts, LOCAL_TZ).strftime("%d/%m %Hh")


def check_hour(rec: dict) -> None:
    when = local_hour(rec["ts"])
    # Capture losses, kernel side (Suricata) and TZSP side (before Suricata).
    for key, label in (("kdrops", "noyau"), ("tzsp_drops", "TZSP")):
        seen = rec["packets"] + rec[key]
        if seen <= 0 or rec[key] <= 0:
            continue
        pct = 100.0 * rec[key] / seen
        if pct >= DROP_ALERT_PCT:
            immediate(f"drops_{key}", f"Suricata : {pct:.1f} % de paquets perdus côté {label} "
                                      f"({when}), la détection est dégradée.")
        elif pct >= DROP_REPORT_PCT:
            note_anomaly(f"Pertes {label} {pct:.2f} % ({when})")
    # Traffic and alert volume against the usual level for this hour.
    for key, label in (("packets", "Trafic"), ("alerts", "Volume d'alertes")):
        ref = baseline(key, rec["ts"])
        if not ref:
            continue
        ratio = rec[key] / ref
        if ratio >= SPIKE_RATIO:
            immediate(f"spike_{key}", f"Suricata : {label.lower()} anormalement élevé ({when}), "
                                      f"{ratio:.1f} fois la médiane habituelle à cette heure "
                                      f"({fmt_count(rec[key])} contre {fmt_count(ref)}).")
        elif ratio <= DIP_RATIO:
            note_anomaly(f"{label} anormalement bas ({when}) : {ratio * 100:.0f} % "
                         "de la médiane habituelle")


def check_trends() -> None:
    """Slow drifts, looked at once a day: memory growth, rules lost after an update."""
    now = time.time()
    days = []
    for k in range(3, -1, -1):          # 4 consecutive days, oldest first
        lo, hi = now - (k + 1) * 86400, now - k * 86400
        days.append(median([h["rss"] for h in _hourly if lo <= h["ts"] < hi]))
    if all(days) and all(b > a for a, b in zip(days, days[1:])) and days[-1] > days[0] * 1.2:
        note_anomaly(f"Mémoire de Suricata en hausse continue depuis 3 jours "
                     f"({fmt_bytes(days[0])} → {fmt_bytes(days[-1])}), fuite possible")
    rs = suricata_command("ruleset-stats")
    loaded = None
    if isinstance(rs, list) and rs:
        loaded = rs[0].get("rules_loaded")
    if loaded is not None:
        global _metrics_dirty
        prev = _rules_seen.get("last")
        if prev and loaded < prev * 0.9:
            note_anomaly(f"Règles chargées en baisse : {loaded} contre {prev} la veille "
                         "(mise à jour des règles ratée ?)")
        _rules_seen["last"] = loaded
        _metrics_dirty = True


_rules_seen: dict = {}


# --- daily report -----------------------------------------------------------

def fmt_count(n) -> str:
    n = float(n or 0)
    for unit, size in (("G", 1e9), ("M", 1e6), ("k", 1e3)):
        if n >= size:
            return f"{n / size:.1f} {unit}".replace(".", ",")
    return f"{n:.0f}"


def fmt_bytes(n) -> str:
    n = float(n or 0)
    for unit, size in (("Go", 1 << 30), ("Mo", 1 << 20), ("Ko", 1 << 10)):
        if n >= size:
            return f"{n / size:.1f} {unit}".replace(".", ",")
    return f"{n:.0f} o"


def fr(seconds: int) -> str:
    """Tier label for the French report: 1 h, 24 h, 7 j, 30 j."""
    label = human(seconds)
    return label[:-1] + (" j" if label.endswith("d") else " " + label[-1])


def pct(part, whole) -> str:
    return f"{100.0 * part / whole:.2f} %".replace(".", ",") if whole else "n/a"


def build_report(router_count: int | None) -> str:
    with _lock:
        p = dict(_period)
        dns = list(_dns_events)
        anomalies = list(_anomalies)
    now = time.time()
    day = datetime.fromtimestamp(now, LOCAL_TZ).strftime("%d/%m")
    hours = (now - _period_start) / 3600
    packets, kd, td = p.get("packets", 0), p.get("kdrops", 0), p.get("tzsp_drops", 0)
    tiers = ", ".join(f"{fr(t)} {p.get('ban_' + human(t), 0)}" for t in BLOCK_TIERS)
    verb = "Bans simulés (DRY-RUN)" if DRY_RUN else "Bans posés"
    router = "" if router_count is None else f" (routeur : {router_count})"
    lines = [
        f"Suricata, rapport du {day} (sur {hours:.0f} h)",
        "",
        f"Capture : {fmt_count(packets)} paquets, pertes {pct(kd, packets + kd)} (noyau) "
        f"/ {pct(td, packets + td)} (TZSP)",
        f"Alertes : {fmt_count(p.get('alerts', 0))}, dont {fmt_count(p.get('sev3', 0))} "
        "ignorées (sévérité 3)",
        f"{verb} : {tiers} | déjà bannies : {p.get('already', 0)}",
        f"Bans actifs : {active_blocks()}{router}",
        f"Sondes non bloquées : {p.get('udp_silent', 0)} | Échecs routeur : {p.get('failed', 0)}",
    ]
    if dns:
        lines.append(f"DNS suspect côté LAN : {len(dns)}")
        for client, domain, sig, action in dns[:5]:
            lines.append(f"  {client} → {domain} ({action})")
        if len(dns) > 5:
            lines.append(f"  … et {len(dns) - 5} autres")
    else:
        lines.append("DNS suspect côté LAN : aucun")
    recent = [h for h in _hourly if h["ts"] >= now - 86400]
    rss = _samples[-1]["rss"] if _samples else None
    old = median([h["rss"] for h in _hourly if now - 4 * 86400 <= h["ts"] < now - 3 * 86400])
    trend = "stable"
    if rss and old:
        change = (rss - old) / old
        trend = "en hausse" if change > 0.2 else "en baisse" if change < -0.2 else "stable"
    cpu = median([h["cpu"] for h in recent])
    free = _samples[-1]["disk_free"] if _samples else None
    res = [f"Suricata {fmt_bytes(rss)} RAM ({trend})" if rss else "RAM n/a"]
    if cpu is not None:
        res.append(f"CPU {cpu:.0f} %")
    if free is not None:
        res.append(f"volume {free:.0f} % libre")
    res.append(f"eve.json +{fmt_bytes(p.get('eve_bytes', 0))}")
    lines += ["", "Ressources : " + ", ".join(res)]
    if anomalies:
        lines.append("Anomalies :")
        lines += [f"  {a}" for a in anomalies[:10]]
        if len(anomalies) > 10:
            lines.append(f"  … et {len(anomalies) - 10} autres")
    else:
        lines.append("Anomalies : aucune")
    return "\n".join(lines)


def router_list_size() -> int | None:
    if DRY_RUN:
        return None
    found = mikrotik_listed("ip")
    return len(found) if found is not None else None


def maybe_report() -> None:
    """Send the daily report once, between REPORT_TIME and two hours later."""
    global _last_report_day, _period, _period_start, _dns_events, _anomalies, _metrics_dirty
    now = datetime.now(LOCAL_TZ)
    today = now.strftime("%Y-%m-%d")
    hh, mm = (int(x) for x in REPORT_TIME.split(":"))
    due = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
    if today == _last_report_day or not (due <= now < due + timedelta(hours=2)):
        return
    check_trends()
    telegram_send(build_report(router_list_size()))
    print("monitor: daily report sent", flush=True)
    with _lock:
        _last_report_day = today
        _period = collections.Counter()
        _period_start = time.time()
        _dns_events = []
        _anomalies = []
        _metrics_dirty = True
    save_metrics(force=True)


# --- persistence --------------------------------------------------------------

def load_metrics() -> None:
    global _hourly, _period, _period_start, _dns_events, _anomalies, _last_report_day, _rules_seen
    try:
        with open(METRICS_FILE) as f:
            m = json.load(f)
    except (OSError, ValueError):
        return
    cutoff = time.time() - HOURLY_KEEP_DAYS * 86400
    _hourly = [h for h in m.get("hourly", []) if h.get("ts", 0) >= cutoff]
    _period = collections.Counter(m.get("period", {}))
    _period_start = m.get("period_start", time.time())
    _dns_events = [tuple(e) for e in m.get("dns_events", [])]
    _anomalies = list(m.get("anomalies", []))
    _last_report_day = m.get("last_report_day", "")
    _rules_seen = dict(m.get("rules", {}))
    print(f"metrics: {len(_hourly)} hours of history loaded", flush=True)


def save_metrics(force: bool = False) -> None:
    global _metrics_dirty, _metrics_saved
    now = time.time()
    if not _metrics_dirty or (not force and now - _metrics_saved < 300):
        return
    with _lock:
        data = {"hourly": _hourly, "period": dict(_period), "period_start": _period_start,
                "dns_events": _dns_events[:200], "anomalies": _anomalies[:50],
                "last_report_day": _last_report_day, "rules": _rules_seen}
    tmp = METRICS_FILE + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(data, f, separators=(",", ":"))
        os.replace(tmp, METRICS_FILE)
        _metrics_dirty = False
        _metrics_saved = now
    except OSError as e:
        print(f"metrics: cannot write {METRICS_FILE}: {e}", flush=True)


def monitor_loop() -> None:
    """Background thread: one sample a minute, sinkhole expiry, daily report."""
    prev = None
    while True:
        try:
            cur = take_sample()
            on_sample(prev, cur)
            prev = cur
            expire_sinkholes()
            maybe_report()
            save_metrics()
        except Exception as e:      # never let monitoring kill the bridge
            print(f"monitor: error {type(e).__name__}: {e}", flush=True)
        time.sleep(60)


# --- DNS: suspicious lookups seen between a LAN host and its gateway -----------

def dns_domain(ev: dict) -> str:
    """Queried name from the alert's DNS metadata (Suricata 7 and 8 layouts)."""
    dns = ev.get("dns") or {}
    for key in ("queries", "query"):
        items = dns.get(key)
        if isinstance(items, list) and items and isinstance(items[0], dict):
            name = items[0].get("rrname")
            if name:
                return str(name).rstrip(".").lower()
    name = dns.get("rrname")
    return str(name).rstrip(".").lower() if name else ""


def is_lan_dns(ev: dict, remote: str, inbound: bool) -> bool:
    """A LAN host asking a resolver inside the network (its gateway, port 53)."""
    flow = ev.get("flow") or {}
    port = flow.get("dest_port") or ev.get("dest_port")
    return (not inbound and in_nets(remote, PRIVATE_NETWORKS)
            and str(port) == "53")


def domain_whitelisted(domain: str) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in DNS_WHITELIST)


def handle_dns(ev: dict, sig: str) -> None:
    flow = ev.get("flow") or {}
    client = flow.get("src_ip") or ev.get("src_ip", "?")
    resolver = flow.get("dest_ip") or ev.get("dest_ip", "?")
    domain = dns_domain(ev) or "(nom inconnu)"
    if not cooled_down(f"dns|{client}|{domain}", DNS_COOLDOWN):
        return
    action = "notification seule"
    if (DNS_SINKHOLE and sig.startswith(SINKHOLE_PREFIXES) and domain != "(nom inconnu)"
            and not domain_whitelisted(domain)):
        if DRY_RUN:
            action = "sinkhole simulé (DRY-RUN)"
        elif domain in _sinkholes and _sinkholes[domain] > time.time():
            action = "déjà en sinkhole"
        elif mikrotik_sinkhole(domain):
            add_sinkhole(domain)
            action = f"sinkhole {fr(DNS_SINKHOLE_SECONDS)}"
            bump("dns_sinkholed")
        else:
            action = "sinkhole ÉCHOUÉ"
            bump("failed")
    bump("dns_suspicious")
    with _lock:
        _dns_events.append((client, domain, sig, action))
    telegram_send("Suricata : requête DNS suspecte côté LAN\n"
                  f"{client} a demandé {domain} (via {resolver})\n"
                  f"{sig}\n{action}")
    print(f"dns sid={ev.get('alert', {}).get('signature_id')} {sig} client={client} "
          f"domain={domain} action={action}", flush=True)


def mikrotik_sinkhole(domain: str) -> bool:
    """Make the router answer NXDOMAIN for domain and its subdomains."""
    base = f"https://{MT_HOST}/rest/ip/dns/static"
    try:
        status, body = http_json("PUT", base, {
            "name": domain, "type": "NXDOMAIN", "match-subdomain": "yes",
            "comment": SINKHOLE_COMMENT}, timeout=5, auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
        if status in (200, 201) or "already" in body:
            http_json("POST", f"https://{MT_HOST}/rest/ip/dns/cache/flush", {}, timeout=5,
                      auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
            return True
        print(f"sinkhole failed for {domain}: HTTP {status} {body[:200]}", flush=True)
    except (urllib.error.URLError, OSError) as e:
        print(f"sinkhole failed for {domain}: {e}", flush=True)
    return False


def mikrotik_unsinkhole(domain: str) -> bool:
    base = f"https://{MT_HOST}/rest/ip/dns/static"
    query = urllib.parse.urlencode({"name": domain, "comment": SINKHOLE_COMMENT})
    try:
        status, body = http_json("GET", f"{base}?{query}", None, timeout=5,
                                 auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
        if status != 200:
            return False
        for entry in json.loads(body):
            entry_id = urllib.parse.quote(entry[".id"], safe="*")
            http_json("DELETE", f"{base}/{entry_id}", None, timeout=5,
                      auth=(MT_USER, MT_PASS), context=_ROUTER_TLS)
        return True
    except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
        print(f"sinkhole removal failed for {domain}: {e}", flush=True)
        return False


def add_sinkhole(domain: str) -> None:
    global _sinkholes_dirty
    _sinkholes[domain] = time.time() + DNS_SINKHOLE_SECONDS
    _sinkholes_dirty = True
    save_sinkholes()


def expire_sinkholes() -> None:
    """Remove sinkholes whose time is over (they survive reboots on their own)."""
    global _sinkholes_dirty
    now = time.time()
    for domain in [d for d, t in _sinkholes.items() if t <= now]:
        if DRY_RUN or mikrotik_unsinkhole(domain):
            del _sinkholes[domain]
            _sinkholes_dirty = True
            print(f"sinkhole: {domain} released", flush=True)
    save_sinkholes()


def load_sinkholes() -> None:
    global _sinkholes
    try:
        with open(SINKHOLE_FILE) as f:
            _sinkholes = {str(k): float(v) for k, v in json.load(f).items()}
    except (OSError, ValueError, AttributeError):
        _sinkholes = {}


def save_sinkholes() -> None:
    global _sinkholes_dirty
    if not _sinkholes_dirty:
        return
    try:
        tmp = SINKHOLE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(_sinkholes, f)
        os.replace(tmp, SINKHOLE_FILE)
        _sinkholes_dirty = False
    except OSError as e:
        print(f"sinkhole: cannot write {SINKHOLE_FILE}: {e}", flush=True)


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
    global _cap_warned, _last_alert_seen, _alerts_total
    refresh_home_net()
    _last_alert_seen = time.time()
    _alerts_total += 1
    bump("alerts")
    alert = ev.get("alert", {})
    if alert.get("severity", 3) > MAX_SEVERITY:
        bump("sev3")
        return

    sig = alert.get("signature", "")
    remote, inbound = pick_remote(ev)
    # A LAN host looking up a malicious name through its gateway: both ends
    # are private, so this must be checked before the whitelist drops it.
    if remote and is_lan_dns(ev, remote, inbound) and sig.startswith(DNS_ALERT_PREFIXES):
        handle_dns(ev, sig)
        return
    if not remote or whitelisted(remote):
        return
    if not cooled_down(f"{remote}|{alert.get('signature_id')}"):
        return

    proto = str(ev.get("proto", "")).upper()
    want_block, reason = decide(sig, proto, inbound)

    # Already banned (alerts still in flight when the ban was set, or a second
    # signature on the same packet): no router call, no extra strike, no message.
    if want_block and is_banned(remote):
        bump("already")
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
        bump("ban_" + length)
    elif want_block:
        if mikrotik_block(remote, sig, BLOCK_TIERS[tier]):
            record_ban(remote, tier, sig)
            action = f"blocked {length} ({step})"
            bump("ban_" + length)
        else:
            action = "block FAILED"  # not recorded: the next alert retries
            bump("failed")
            immediate("router_fail", "Suricata : échec d'un ban sur le routeur (API REST). "
                                     "Les nouveaux bans ne sont peut-être plus posés, "
                                     "voir alert-bridge.log.")
    else:
        action = "alert only"

    # Inbound alerts that did not lead to a block are UDP/ICMP probes towards
    # closed ports (spoofable, never blocked): logged, never sent one by one.
    silent_inbound = inbound and (not want_block or sig.startswith(SILENT_INBOUND_PREFIXES))
    # Informational families (ET INFO, P2P, POLICY...) are logged, never sent.
    quiet = ((want_block and sig.startswith(QUIET_PREFIXES)) or silent_inbound
             or reason.startswith("informational"))
    if inbound and not want_block:
        bump("udp_silent")
    if not quiet:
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
    load_metrics()
    load_sinkholes()
    print(f"monitor: report at {REPORT_TIME} ({LOCAL_TZ}), silence alert after "
          f"{SILENCE_MINUTES} min, DNS sinkhole {'on' if DNS_SINKHOLE else 'off'}", flush=True)
    threading.Thread(target=monitor_loop, daemon=True).start()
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
        save_metrics(force=True)


if __name__ == "__main__":
    main()
