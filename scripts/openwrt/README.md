# bowel on OpenWrt

The Linux release is built against glibc; OpenWrt is musl, so the binary does
not run there as it is. This directory is what makes `bowel daemon` a service
on such a router anyway: the binary runs under a glibc loader shipped beside
it, and procd keeps it up.

It is the setup a router needs rather than a supported platform: nothing here
is in the release packages, and the app, the tray and TUN's system-DNS work
(`docs/gateway.md` lists what Linux needs) are untested on OpenWrt.

## Layout

| Path on the router | What it is |
| --- | --- |
| `/opt/bowel/bowel` | the wrapper: the glibc loader, then `bowel.orig` |
| `/opt/bowel/bowel.orig` | the Linux build of bowel, unchanged |
| `/opt/bowel/bin/mihomo` | the core; a static build runs on musl as it is |
| `/opt/bowel/lib/` | the loader and the few libraries bowel needs |
| `/etc/bowel/` | the data directory (`BOWEL_DATA_DIR`) |
| `/etc/init.d/bowel` | this directory's `bowel.init` |
| `/etc/config/bowel` | this directory's `bowel.config` |
| `/usr/bin/bowel` | this directory's `bowel-cli`: the command line, with the service's data directory |

The wrapper is what the init script runs, so the loader is never mentioned
twice:

```sh
#!/bin/sh
exec /opt/bowel/lib/ld-linux-aarch64.so.1 --library-path /opt/bowel/lib \
	/opt/bowel/bowel.orig "$@"
```

`ld-linux-aarch64.so.1` and the libraries beside it come from the glibc of the
matching architecture (`libc.so.6`, `libm.so.6`, `libpthread.so.0`,
`libdl.so.2`, `libresolv.so.2`), taken from a Debian or Ubuntu of the same
`aarch64`, `x86_64` or `armv7` build.

## Install

```sh
# 1. what bowel and TUN need that a stock image may not have
apk add kmod-tun ip-full ca-bundle

# 2. the files from the release
mkdir -p /opt/bowel/bin /opt/bowel/lib
#   bowel.orig, bin/mihomo, lib/*, and the wrapper as /opt/bowel/bowel
chmod +x /opt/bowel/bowel /opt/bowel/bowel.orig /opt/bowel/bin/mihomo

# 3. the service
cp bowel.init /etc/init.d/bowel
chmod +x /etc/init.d/bowel
cp bowel.config /etc/config/bowel
/etc/init.d/bowel enable
/etc/init.d/bowel start

# 3b. the command line, pointed at the service's data directory
#     (without it, `bowel tui` and `bowel status` say "bowel isn't running")
cp bowel-cli /usr/bin/bowel
chmod +x /usr/bin/bowel

# 4. check it
/etc/init.d/bowel health && /etc/init.d/bowel cli status
logread -f -e bowel
```

`ip-full` matters: the busybox `ip` cannot read routing tables with a name
(`ip: database tables is corrupted`), and bowel's auto-route and the router's
own VPN both add policy rules.

## What to know on a router

**The daemon's data directory is the service's, not the shell's.**
`/etc/init.d/bowel` runs bowel with `BOWEL_DATA_DIR=/etc/bowel`; a shell has
no such variable, so `bowel tui` and `bowel status` look in root's own folder
and answer `bowel isn't running: start it with bowel daemon`. `bowel-cli`
installed as `/usr/bin/bowel` sets the variable for them; `export
BOWEL_DATA_DIR=/etc/bowel` does the same.

**Port 53 belongs to dnsmasq.** In gateway mode bowel answers the LAN on
`0.0.0.0:53`, which on OpenWrt is dnsmasq's. From the version with the fix
for it, bowel asks that port first and, if something answers there already,
keeps to `127.0.0.1:1053` instead: TUN's hijack still carries everything the
core is asked, and the gateway view says that another server answers DNS on
port 53, so the LAN's devices go by addresses, not by the routes' names.
Older builds simply fail to bind and log `Start DNS server(UDP) error: listen
udp 0.0.0.0:53: bind: address already in use` — not fatal either, since the
core still answers what arrives through its TUN.

Either way, keep the LAN's DNS on dnsmasq (or on a splitter in front of it)
and let TUN carry the traffic; there is nothing to gain from moving the
router's DHCP and DNS over to bowel.

**Auto-route takes the router's own traffic too.** With TUN on and
`auto-route: true`, the core's policy rules send every connection the router
itself makes into the TUN, including the resolver's outgoing queries. If the
core cannot dial those out, the router loses DNS and looks offline while
devices behind it still work — and busybox `wget` reports it as
`Failed to send request: Operation not permitted`. A rule above the core's own
(`pref 9000` and up) keeps the router direct:

```sh
/sbin/ip rule add pref 100 iif lo lookup main   # in /etc/rc.local to persist
```

**A VPN of its own adds rules too.** NetBird, Tailscale and friends keep
routes in their own table with a mark of their own; a core restarted on top of
them can end up sharing a mark or a table. `ip rule show` and
`ip route show table all` are where that shows.

## The LAN through the TUN

With TUN on, the packet a LAN device sends is routed into the core's TUN
device (`Meta`) instead of out the WAN port. Three things have to be right,
and all three are OpenWrt's, not bowel's.

**The firewall has to know the device, in both directions.** `fw4` only lets
forwarding between its zones, so `iifname br-lan oifname Meta` and the reply
`iifname Meta oifname br-lan` fall to its reject — devices then reach nothing
while the router itself is fine. Give the device a zone and forward between
them, which persists across reloads and reboots:

```sh
uci add firewall zone
uci set firewall.@zone[-1].name='meta'
uci set firewall.@zone[-1].input='REJECT'
uci set firewall.@zone[-1].output='ACCEPT'
uci set firewall.@zone[-1].forward='REJECT'
uci add_list firewall.@zone[-1].device='Meta'
uci add firewall forwarding
uci set firewall.@forwarding[-1].src='lan'
uci set firewall.@forwarding[-1].dest='meta'
uci add firewall forwarding
uci set firewall.@forwarding[-1].src='meta'
uci set firewall.@forwarding[-1].dest='lan'
uci commit firewall
fw4 reload
nft list chain inet fw4 forward_lan    # expect: jump accept_to_meta
nft list chain inet fw4 forward_meta   # expect: jump accept_to_lan
```

Both directions are needed: the first packet needs one rule and every reply
the other, and a missing reply rule looks exactly like a dead proxy.

**The core's stack has to answer TCP.** With `tunStack: mixed` on a 6.18
kernel, the core took UDP from the LAN (the log showed NTP and QUIC flows)
but never answered a single TCP SYN, so every page hung while ping and the
resolver were fine. `bowel settings set tunStack gvisor` fixed it:

```sh
bowel settings set tunStack gvisor
bowel logs -n 20        # now shows [TCP] 192.168.… --> … using …
```

**The MTU has to fit the LAN.** The core's TUN is 9000 by default, which is
right for this machine's own traffic and wrong for devices on a 1500-byte
LAN: its segments come back too big to forward. `bowel settings set tunMtu
1500` (1400 behind PPPoE) unless the LAN itself is jumbo.

With the LAN's DNS still on dnsmasq, devices get real addresses, so the core
can only match `IP-CIDR` and `GEOIP` for them: `GEOSITE` rules, and any rule
that names a domain, can't apply. To give them names too, point the LAN's
resolver at the core's own (it listens on `127.0.0.1:1053` once TUN is on,
because port 53 is dnsmasq's):

```sh
uci set dhcp.@dnsmasq[0].server='127.0.0.1#1053'
uci set dhcp.@dnsmasq[0].noresolv='1'
uci commit dhcp && /etc/init.d/dnsmasq restart
```

That makes the core the LAN's only resolver: if the core is down, no device
resolves anything — keep dnsmasq's own `server` lines somewhere you can put
back.

**Both modes work, and fake-ip is not required.** `redir-host` answers with
real addresses and the core still knows which name each one was, from the
answers it gave itself, so `GEOSITE` rules keep working: `bowel settings set
dnsMode redir-host`. `fake-ip` is what the core falls back to in gateway mode
whenever no mode was chosen, and it is the surer of the two when devices set
a DNS of their own instead of the router's.

**What the LAN's names should cost.** The core's own resolver is the one
talking to the outside, so what it asks should leave through the proxy, not
from the router's address: `bowel settings set respectRules true` (with
`proxyNameservers` filled in, or bowel refuses it) and `nameservers` set to a
DoH the node can reach, e.g. `["https://1.1.1.1/dns-query",
"https://8.8.8.8/dns-query"]`. A splitter in front (mosdns) then keeps
domestic names on its own DoH servers and sends the rest to the core:

```sh
uci set mosdns.config.remote_dns='udp://127.0.0.1:1053'
uci commit mosdns && /etc/init.d/mosdns restart
```

Leave `pref 100` (the router's own traffic direct) in place: with it, the
DNS the core sends goes through the rules, which is the point.

**Gateway mode** (`bowel gateway on`) serves the LAN from the router itself;
on an OpenWrt box the LAN is already someone's — dnsmasq hands out the
addresses and `br-lan` is the gateway — so use bowel's TUN and rules behind
the existing DHCP rather than taking them over.

## A dashboard on 9090

`external-controller` serves the core's API; a dashboard is the core's to
serve as well, out of `<data_dir>/core/ui` at `/ui`. Unpack any of them
there — metacubexd, zashboard, yacd:

```sh
mkdir -p /etc/bowel/core/ui
tar -xzf metacubexd.tgz -C /etc/bowel/core/ui   # index.html at its top
# http://<this router>:9090/ui/
```

The API is the page's own origin, so the dashboard asks for the secret only:
it is `extSecret` in `/etc/bowel/settings.json`, and `bowel settings get` does
not print it. Opening the page from elsewhere is a matter of that secret and
the firewall: `extController: 0.0.0.0:9090` listens on every interface, and
fw4 rejects input on wan unless it is opened. `bowel settings set
extController 127.0.0.1:9090` keeps the API on this machine alone.

## Uninstall

```sh
/etc/init.d/bowel stop
/etc/init.d/bowel disable
rm -f /etc/init.d/bowel /etc/config/bowel
rm -rf /opt/bowel
# keep /etc/bowel if you want the settings, providers and stats back
```
