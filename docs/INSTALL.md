# Deploying on a MikroTik router (RouterOS native container + Portainer)

This guide walks through getting Docker running natively on a MikroTik
device via RouterOS's built-in container feature and MikroTik's
`docker-with-portainer` App, then deploying this repo as a Portainer
stack. It assumes an ARM64 CCR-series router (or similar) with an NVMe
or other disk attached for container storage, running a RouterOS
version that supports containers and the App store.

This is not the only way to run this project: any Docker host that
can reach your router's mirrored traffic works. This guide documents
the specific path that was actually tested end-to-end: Docker running
*inside* RouterOS itself, orchestrated via Portainer, with no separate
physical or virtual machine involved.

None of this requires manually creating a veth interface, a route, or
NAT rule for the Docker network yourself. RouterOS and its App system
create those automatically as part of deploying `docker-with-portainer`.
The steps below tell you what to check for, not what to build from
scratch.

## 1. Enable the container feature

From a terminal (Winbox's "New Terminal", or SSH):

```
/system device-mode update container=yes
```

RouterOS will ask for a physical confirmation (press the router's
reset button briefly, or hit Enter if connected locally/directly,
depending on your setup and architecture). This will likely reboot the
router, so do this at a time a short network interruption is acceptable.

Confirm afterwards:

```
/system device-mode print
```

`container` should read `yes`.

## 2. Format a disk for container storage

If not already done, format your NVMe/SSD in Winbox:

- **Disk** menu, select your disk, **Format Drive**, filesystem
  `ext4`, **Start**

## 3. Configure the App system's disk, bridge, and router IP

- Sidebar → **App**
- A **Setup** wizard should appear (or find it under App settings).
  It needs:
  1. **Apps Disk**: the disk you just formatted
  2. **Lan Bridge**: your main bridge interface
  3. **Router IP**: the IP address you use to manage the router (your
     management VLAN's address, not `0.0.0.0` or the factory default
     `192.168.88.1`)
- You can re-check these later under **App → Settings**.

## 4. Deploy the `docker-with-portainer` App

- In the **App** list, double-click **docker-with-portainer**
- Set:
  - **Enabled**: checked
  - **Network**: `internal`
  - **Network PVID**: `1` (default)
  - **Use HTTPS**: **unchecked**. Leaving this checked triggers an
    automatic Let's Encrypt certificate request that goes through
    MikroTik's own cloud DDNS service to get a publicly reachable
    hostname pointed at your router, which is not something you want
    for an admin panel with full Docker control. Unchecking it keeps
    everything local (plain HTTP on your management network).
- Apply. `Status` should move to `downloading` then `running`.

This step creates two things automatically, which you'll rely on later
but never need to create yourself:

- A veth interface named `veth-app-docker-with-portainer`
- A static route for `172.18.0.0/24` (the App's `internal` Docker
  network) via that veth

## 5. Firewall: allow reaching the Docker network and the WAN

By default, RouterOS's typical inter-VLAN isolation rules will block
this new `172.18.0.0/16` network both ways. Add two Filter Rules
(**IP → Firewall → Filter Rules**), positioned *above* your general
isolation/deny rules:

**Rule 1, let your management/admin VLAN reach the Docker network:**

- Chain: `forward`
- In. Interface: your management/admin VLAN (wherever you'll browse to
  Portainer from)
- Dst. Address: `172.18.0.0/16`
- Action: `accept`

**Rule 2, let the Docker network reach the internet** (needed for
image pulls, `suricata-update`, apt, etc. during the build):

- Chain: `forward`
- In. Interface: `veth-app-docker-with-portainer`
- Out. Interface: your real WAN interface
- Action: `accept`

The `docker-with-portainer` App already sets up its own outbound NAT
(masquerade) rule automatically, so you don't need to add one.

## 6. Log into Portainer

Browse to `http://<Router IP>:9000`.

**Time-sensitive step:** Portainer locks itself out if no admin
account is created within about 5 minutes of first starting. If you
see a "timed out for security purposes" message, go back to
**App → docker-with-portainer → Restart** and try again immediately,
without leaving the tab idle before setting the password.

## 7. Open the `local` environment

From Portainer's home screen, click into the `local` Docker
environment (not just "Manage" from the environments list: click the
environment name itself to load its full sidebar).

## 8. Deploy the stack from this repository

**Stacks → Add stack**

- Name: `suricata-ids`
- Build method: **Repository**
- Repository URL: this repo's GitHub URL
- Repository reference: `refs/heads/main` (or leave default)
- Compose path: `docker-compose.yml`
- Environment variables: leave them out for a first deployment.
  The bridge then runs in observe-only mode (`DRY_RUN=1`) and needs
  nothing else. Steps 13 to 15 cover enabling bans.

**Deploy the stack.** Compose creates the `suricata-net` network and
the `suricata-logs` volume for you automatically at this point. The
`docker-compose.yml` pins their names explicitly, so they don't get a
stack-name prefix like `suricata-ids_suricata-net`, and no manual
network creation is needed. The first build compiles Suricata from source, expect 15 to 25 minutes.
Don't navigate away while it's still building; if your browser sleeps
mid-build, Portainer may report a spurious "unable to build image"
error even if the build actually succeeded in the background. Check
**Images** afterwards for a `suricata-tzsp:latest` entry before
assuming it failed.

## 9. Note the container's IP address

**Containers → suricata-ids**: note its IP on `suricata-net` (e.g.
`172.19.0.2`). You won't route to this IP directly from RouterOS; it's
just useful for reference (see step 11).

## RouterOS-side wiring

## 10. Verify the automatic route to Portainer's network

**IP → Routes**: you should see a route for `172.18.0.0/24` via
`internal` (or similar), already active. This was created
automatically when you deployed the App in step 4, don't create it
yourself. If it's missing, something went wrong earlier in steps 3–4.

## 11. Understand why the mangle rule targets the Docker host, not the container

Suricata's own `suricata-net` (e.g. `172.19.0.0/16`) is **not**
directly routable from RouterOS: it's a network nested one level
deeper inside the Docker daemon that itself lives inside the
`docker-with-portainer` App's container. Rather than trying to route
into it, this repo's `docker-compose.yml` publishes Suricata's UDP
port directly on the Docker host:

```yaml
ports:
  - "37008:37008/udp"
```

That Docker host is reachable at the same IP Portainer uses,
`172.18.0.2` in a typical setup (check yours in **App →
docker-with-portainer**, or ping it to confirm from a terminal). The
mangle rule below targets *that* IP, not the container's own
`suricata-net` address from step 9.

## 12. Add the mangle rules to mirror WAN traffic

Three rules, all with action `sniff-tzsp` and sniff target
`172.18.0.2` port `37008` (your Docker host IP):

```
/ip firewall mangle
add chain=forward in-interface=<wan> action=sniff-tzsp sniff-target=172.18.0.2 sniff-target-port=37008 comment="Suricata IDS: TZSP mirror"
add chain=forward out-interface=<wan> action=sniff-tzsp sniff-target=172.18.0.2 sniff-target-port=37008 comment="Suricata: LAN vers WAN"
add chain=input in-interface=<wan> action=sniff-tzsp sniff-target=172.18.0.2 sniff-target-port=37008 comment="Suricata: attaques sur le routeur"
```

The two `forward` rules cover traffic between the LAN and the internet
in both directions; the `input` rule covers traffic aimed at the router
itself. Use your real WAN interface for `<wan>` (for a VLAN-tagged
uplink, the VLAN interface, not the physical port).

Two more rules mirror the DNS lookups that LAN hosts and WireGuard peers
make to the router, so that alert-bridge can report a host looking up a
malicious name (see the README):

```
/ip firewall mangle
add chain=input in-interface=!<wan> protocol=udp dst-port=53 action=sniff-tzsp sniff-target=172.18.0.2 sniff-target-port=37008 comment="Suricata: DNS LAN et WireGuard"
add chain=input in-interface=!<wan> protocol=tcp dst-port=53 action=sniff-tzsp sniff-target=172.18.0.2 sniff-target-port=37008 comment="Suricata: DNS LAN et WireGuard (TCP)"
```

## Verifying it all works

From the Suricata container's console (**Containers → suricata-ids →
Console**):

```sh
tail -f /var/log/suricata/eve.json
```

From a different device on your network (not the router or the
Suricata container itself, so the traffic actually goes out the WAN):

```sh
curl -A "BlackSun" http://testmyids.com/
```

If everything is wired correctly, an `"event_type":"alert"` entry
should appear in `eve.json` within a second or two.

## Enabling bans with alert-bridge

Everything above gives you an IDS that only writes alerts. The steps
below let `alert-bridge` ban attackers on the router. Skip them if
detection is all you want.

## 13. REST API account for the bridge

From a RouterOS terminal. `172.18.0.1` is the router as seen from the
Docker host, `172.18.0.2` is the Docker host itself; adjust if yours
differ.

```
/user group add name=suricata policy=read,write,rest-api
/user add name=suricata group=suricata address=172.18.0.2/32 password=<long-random-password>

/certificate add name=rest-local common-name=172.18.0.1 subject-alt-name=IP:172.18.0.1 key-usage=digital-signature,key-encipherment,tls-server days-valid=3650
/certificate sign rest-local
/ip service set www-ssl certificate=rest-local available-from=172.18.0.2/32 disabled=no
```

Generate the password with e.g.
`python3 -c "import secrets; print(secrets.token_urlsafe(24))"`.

## 14. RAW rules that drop banned addresses

```
/ip firewall raw
add chain=prerouting action=drop in-interface=<wan> src-address-list=suricata-block comment="Suricata: bloque entrant"
add chain=prerouting action=drop in-interface-list=<lan-interface-list> dst-address-list=suricata-block comment="Suricata: bloque sortant"
```

They are safe to add right away: the `suricata-block` list stays empty
while the bridge is in observe-only mode.

## 15. Stack variables, observe first, then block

In Portainer, **Stacks → suricata-ids → Environment variables**
(advanced mode), set:

```
DRY_RUN=1
MT_PASS=<the password from step 13>
TG_TOKEN=<Telegram bot token, optional>
TG_CHAT=<Telegram chat id, optional>
```

then **Pull and redeploy**. `MT_HOST`, `MT_USER`, the ban tiers, the
time zone (`TZ=Europe/Brussels`) and the daily report time
(`REPORT_TIME=06:00`) have working defaults in `docker-compose.yml`;
add them to the stack variables only to change them.

Leave it in observe-only mode for a few days, then look at what it
would have banned:

```sh
grep "would block" /var/log/suricata/alert-bridge.log | awk -F'sid=' '{print $2}' | cut -d' ' -f1-8 | sort | uniq -c | sort -rn | head -30
```

If the list looks sane, set `DRY_RUN=0` in the stack variables and
redeploy. Check:

```sh
grep -E "^following|ban tiers|^state:|^resync" /var/log/suricata/alert-bridge.log | tail -n 4
```

The first line must read `blocking via 172.18.0.1`. On the router,
after a few minutes:

```
/ip firewall address-list print count-only where list=suricata-block
/ip firewall raw print stats where comment~"Suricata"
```

To stop all blocking at once:
`/ip firewall raw disable [find comment~"Suricata"]`.

## 16. Optional: DNS sinkhole

With `DNS_SINKHOLE=1`, a malware, C2 or phishing lookup from the LAN
also makes the router answer `NXDOMAIN` for that name, for the whole
network, for 24 hours. Check first that your RouterOS version accepts
such an entry, from a terminal:

```
/ip dns static add name=sinkhole-test.invalid type=NXDOMAIN match-subdomain=yes comment=suricata-sinkhole
/ip dns static print where comment=suricata-sinkhole
/ip dns static remove [find comment=suricata-sinkhole]
```

Leave it off for a few weeks and look at the DNS messages first: a
false positive would break a legitimate site for everybody until the
entry expires. Names in `DNS_WHITELIST` are never sinkholed.
