#!/bin/sh
# Entrypoint for the Suricata + TZSP container.
#
# 1. Detects the current public IPv4/IPv6 and injects it into HOME_NET
#    alongside the private ranges, so Suricata correctly tags direction
#    for traffic mirrored from the WAN interface.
# 2. Creates a veth pair used purely as a local pipe: tzsp2pcap decodes
#    the TZSP stream and tcpreplay feeds it in on one end, Suricata
#    listens on the other end in af-packet mode.
# 3. Refreshes Emerging Threats Open rules on every start.
# 4. Watches for WAN IP changes every 15 minutes and restarts the
#    container (via its restart policy) so HOME_NET stays accurate.
# 5. Starts alert-bridge, which turns alerts into MikroTik address-list
#    bans and Telegram messages (observe-only unless DRY_RUN=0).
set -e

WAN4=$(curl -s -4 --max-time 5 https://api.ipify.org || true)
WAN6=$(curl -s -6 --max-time 5 https://api64.ipify.org || true)

HOMENET="192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
[ -n "$WAN4" ] && HOMENET="$HOMENET,$WAN4/32"
[ -n "$WAN6" ] && HOMENET="$HOMENET,$WAN6/128"

sed -i "s|HOME_NET:.*|HOME_NET: \"[$HOMENET]\"|" /etc/suricata/suricata.yaml
echo "HOME_NET updated: [$HOMENET]"

ip link add veth-tzsp0 type veth peer name veth-tzsp1
ip link set veth-tzsp0 mtu 65535
ip link set veth-tzsp1 mtu 65535
ip link set veth-tzsp0 up
ip link set veth-tzsp1 up

suricata-update

# Background watcher: if the public IPv4 changes, stop Suricata so the
# container's restart policy (`restart: unless-stopped`) brings it back
# up with a freshly detected HOME_NET. Suricata runs as PID 1 (see the
# exec at the end), so signalling PID 1 stops the container; this needs
# no pkill/procps, which the image does not ship.
(
  while true; do
    sleep 900
    N=$(curl -s -4 --max-time 5 https://api.ipify.org || true)
    if [ -n "$N" ] && [ "$N" != "$WAN4" ]; then
      echo "WAN IP changed ($WAN4 -> $N), restarting container"
      kill -TERM 1
      exit 0
    fi
  done
) &

# Background watcher: refresh ET Open rules every 6 hours and hot-reload
# them into the running Suricata process via its unix-socket control
# interface, no restart needed.
(
  while true; do
    sleep 21600
    echo "Refreshing Suricata rules..."
    suricata-update
    suricatasc -c "reload-rules"
  done
) &

tzsp2pcap -f | tcpreplay --topspeed -i veth-tzsp0 - &

# alert-bridge: settings come from the container environment (set in
# docker-compose.yml / the Portainer stack). An optional env file is still
# read if present, for manual setups. Restarted if it ever exits.
(
  if [ -f /opt/alert-bridge/env ]; then
    set -a; . /opt/alert-bridge/env; set +a
  fi
  while true; do
    python3 /opt/alert-bridge/alert-bridge.py >> /var/log/suricata/alert-bridge.log 2>&1 || true
    sleep 30
  done
) &

exec suricata -c /etc/suricata/suricata.yaml --af-packet=veth-tzsp1 --runmode=workers
