FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
ARG SURICATA_VERSION=8.0.9
ARG SURICATA_SHA256=fcf4f12278cce0670633b91c9dd87b73d1939cdc86a08572e0f7632d56dcf518

# --- Build dependencies + latest Suricata source + tzsp2pcap -------------
RUN apt-get update && apt-get install -y \
    build-essential libpcap-dev libnet1-dev libyaml-0-2 libyaml-dev \
    zlib1g zlib1g-dev libcap-ng-dev libcap-ng0 libmagic-dev \
    libjansson-dev libpcre2-dev pkg-config \
    python3 python3-yaml python3-setuptools \
    wget curl git iproute2 tcpreplay jq ca-certificates tzdata && \
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path && \
    . "$HOME/.cargo/env" && \
    wget https://www.openinfosecfoundation.org/download/suricata-${SURICATA_VERSION}.tar.gz && \
    echo "${SURICATA_SHA256}  suricata-${SURICATA_VERSION}.tar.gz" | sha256sum -c - && \
    tar xzf suricata-${SURICATA_VERSION}.tar.gz && \
    cd suricata-${SURICATA_VERSION} && \
    ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var --disable-gccmarch-native && \
    make && make install-full && \
    cd / && rm -rf suricata-*/ suricata-*.tar.gz && \
    git clone https://github.com/thefloweringash/tzsp2pcap.git /tmp/tzsp2pcap && \
    cd /tmp/tzsp2pcap && make && make install && \
    apt-get purge -y build-essential git wget && apt-get autoremove -y && \
    rm -rf /tmp/tzsp2pcap /var/lib/apt/lists/* "$HOME/.rustup" "$HOME/.cargo"

# --- suricata.yaml adjustments -------------------------------------------
# Point af-packet at the internal veth pair instead of eth0, disable
# checksum validation (mirrored traffic never carries a valid hardware
# checksum, so this avoids a flood of false-positive "invalid checksum"
# alerts), and use 4 capture threads (single-threaded capture dropped
# about 4.5 % of packets on a CCR2116 under load, 4 workers dropped none).
RUN awk 'BEGIN{in_block=0} \
    /^af-packet:/{in_block=1} \
    in_block && !/^af-packet:/ && /^[^ ]/{in_block=0} \
    { \
      if(in_block && /interface: eth0/){sub(/eth0/,"veth-tzsp1")} \
      print; \
      if(in_block && /interface: veth-tzsp1/){print "    checksum-checks: no"; print "    threads: 4"} \
    }' /etc/suricata/suricata.yaml > /tmp/s.yaml && mv /tmp/s.yaml /etc/suricata/suricata.yaml

# Keep Suricata's counters running in memory (the global `stats:` block
# stays enabled: alert-bridge reads them through the unix socket with
# `dump-counters` for its health checks and daily report), but write them
# nowhere: the stats.log output is switched off. It used to grow by
# hundreds of MB.
RUN sed -i '/^  - stats:$/,/filename: stats.log/ s/enabled: yes/enabled: no/' /etc/suricata/suricata.yaml

# Keep counters out of eve.json as well: comment out the eve-log `- stats:`
# sub-type (context-anchored, not by line number).
RUN sed -i -z 's/\( *\)- stats:\n\( *\)totals: yes       # stats for all threads merged together/\1#- stats:\n\2totals: yes       # stats for all threads merged together/' /etc/suricata/suricata.yaml

# Enable the threshold file (used for rule tuning later).
RUN sed -i 's|^# threshold-file: /etc/suricata/threshold.config|threshold-file: /etc/suricata/threshold.config|' /etc/suricata/suricata.yaml

# Trim eve-log types down to `- alert:` only (drops flow/dns/http/tls/...
# noise from eve.json). See scripts/comment_eve_types.py for details.
COPY scripts/comment_eve_types.py /tmp/comment_eve_types.py
RUN python3 /tmp/comment_eve_types.py /etc/suricata/suricata.yaml && \
    rm /tmp/comment_eve_types.py

# Fail the build loudly if a future Suricata release changed the default
# suricata.yaml layout and one of the patches above silently did nothing.
RUN set -e; y=/etc/suricata/suricata.yaml; \
    grep -q '^  - interface: veth-tzsp1' $y || { echo "PATCH FAILED: af-packet interface"; exit 1; }; \
    grep -q '^    checksum-checks: no' $y || { echo "PATCH FAILED: checksum-checks"; exit 1; }; \
    grep -q '^    threads: 4' $y || { echo "PATCH FAILED: threads"; exit 1; }; \
    grep -q '^threshold-file: /etc/suricata/threshold.config' $y || { echo "PATCH FAILED: threshold-file"; exit 1; }; \
    sed -n '/^stats:/,/enabled:/p' $y | grep -q 'enabled: yes' || { echo "PATCH FAILED: stats (counters must stay on)"; exit 1; }; \
    sed -n '/^  - stats:$/,/filename: stats.log/p' $y | grep -q 'enabled: no' || { echo "PATCH FAILED: stats.log output"; exit 1; }; \
    suricata -T -c $y -S /dev/null > /tmp/t.log 2>&1 || { cat /tmp/t.log; echo "PATCH FAILED: suricata -T"; exit 1; }; \
    rm -f /tmp/t.log; echo "suricata.yaml patches verified"

# --- alert-bridge ----------------------------------------------------------
# Python standard library only, python3 is already installed above.
# Configuration comes from environment variables, see docker-compose.yml.
COPY alert-bridge/alert-bridge.py /opt/alert-bridge/alert-bridge.py

# --- Entrypoint ------------------------------------------------------------
COPY scripts/start.sh /start.sh
RUN chmod +x /start.sh

ENTRYPOINT ["/start.sh"]
