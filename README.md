# iftop-webui

A real-time interface and client traffic monitor for OpenWRT x86. Written in C17, with HTML, JavaScript, and CSS embedded in the executable. No CDN, authentication, libpcap, uhttpd, or Node.js is required on the target.

**Interface traffic overview**

![Interface traffic overview showing live upload/download rates, five-minute trends, and peak rates](docs/images/interface-traffic-overview.png)

**Client traffic details**

![Client traffic details showing hostnames/IPs, interfaces, upload/download rates, and five-minute trends](docs/images/client-traffic-details.png)

- Separate interface and client tables with fixed column widths, upload/download rates, five-minute sparklines, and rolling peaks. Clients use natural hostname/IP order, independent of traffic rates. Long names are truncated; hover to see the full value.
- One-second sampling with rates calculated from actual monotonic elapsed time. Units adapt between Kbps, Mbps, and Gbps using decimal multiples of 1000.
- Ethernet IPv4/IPv6 addresses merge by MAC; WireGuard addresses merge by peer public key and AllowedIPs.
- Hostnames come from DHCP/hosts and neighbor metadata, with IP addresses as the fallback.
- Interfaces recover automatically after being created, disconnected, or recreated. Capture errors close the socket, and interfaces that are down are not reopened until they are up. PPP/PPPoE interfaces without clients show interface totals only.

## Build a Standalone Binary

The build host needs a Linux C compiler, Make, and Python 3 to embed assets. The target needs only the Linux kernel.

```sh
make static
file iftop-webui-static
```

`iftop-webui-static` is a statically linked x86-64 ELF containing libc and all web assets. It needs no additional shared libraries or asset files on the target. Plain `make` produces the dynamically linked development binary `iftop-webui`; a development binary linked against Ubuntu's glibc cannot be copied directly to a musl-based OpenWRT system.

The build does not use `-march=native` or require CPU instructions specific to the build host. `make static` requires a static libc development package on the build host.

### OpenWRT 25.12 SDK / musl Toolchain

Use an x86/64 SDK matching the target firmware for a smaller musl static binary. Replace the example SDK path and compiler version with the actual installation:

```sh
export STAGING_DIR=/absolute/path/to/openwrt-sdk/staging_dir
export PATH="$STAGING_DIR/toolchain-x86_64_gcc-<version>_musl/bin:$PATH"
make clean
make static CC=x86_64-openwrt-linux-musl-gcc
x86_64-openwrt-linux-musl-strip iftop-webui-static
```

An absolute compiler path also works. Toolchain prefixes and directories depend on the SDK. For 32-bit x86 firmware, use a matching i386/i686 OpenWRT toolchain instead of the x86-64 binary.

## Run

Copy the static executable to OpenWRT. The `web/` directory is not needed on the router.

```sh
scp iftop-webui-static root@192.168.1.1:/tmp/iftop-webui
ssh root@192.168.1.1
chmod +x /tmp/iftop-webui
/tmp/iftop-webui -i pppoe-wan,br-main,br-media,wg0
```

Open `http://192.168.1.1:6620/`. The default listener is `0.0.0.0:6620`; override the address and port as needed:

```sh
/tmp/iftop-webui -i br-main,wg0 -b 192.168.1.1 -p 8080
/tmp/iftop-webui -i br-main -b :: -p 6620
/tmp/iftop-webui -h
```

`-i` is required and accepts actual Linux netdev names such as `pppoe-wan` and `br-lan`, rather than UCI logical interface names such as `wan` and `lan`. Use `ip link` to list them. The list supports up to 32 interfaces, with no duplicates or empty entries. Missing interfaces are retried while the service continues running. Stop with Ctrl+C or SIGTERM.

IPv4 and IPv6 bind addresses are supported. `-b ::` listens on IPv6 only; the default `0.0.0.0` listens on IPv4 only.

### Permissions and Access

Run as root on OpenWRT. Ethernet/TUN capture requires `CAP_NET_RAW`; reading WireGuard peer identities also requires `CAP_NET_ADMIN`. Without capture permission, interface rates remain available and capture errors appear in the dashboard and logs. WireGuard identity queries fall back to IP-based identification if unavailable.

The service has no authentication or TLS and listens on all IPv4 addresses by default. Use it on a trusted LAN and control access to TCP port 6620 through the OpenWRT firewall. The program does not modify firewall rules, disable offload, or install system configuration.

### Optional Startup Service

An example [procd service](openwrt/iftop-webui.init) is included. Adjust its `-i` list before installing it on the router:

```sh
cp /tmp/iftop-webui /usr/bin/iftop-webui
# Copy openwrt/iftop-webui.init from this repository to /etc/init.d/iftop-webui.
chmod +x /etc/init.d/iftop-webui
/etc/init.d/iftop-webui enable
/etc/init.d/iftop-webui start
logread -e iftop-webui
```

## Accounting and Limitations

- **Interfaces:** Upload is netdev TX and download is netdev RX, using RTM_GETLINK 64-bit kernel counters. Capture drops do not affect these totals. On a LAN bridge, TX is traffic sent from the router to the LAN, while RX is traffic sent from the LAN to the router.
- **Clients:** Upload is traffic sent by the client; download is traffic received by it, opposite to the LAN interface's RX/TX direction. Client byte counts use IP datagram lengths and can differ from interface counters that include link overhead. Packet contents are not displayed.
- Clients must belong to non-default directly connected subnets/routes on a monitored interface. Router addresses, multicast, and network/broadcast addresses are excluded. Internet destinations do not become clients. Ethernet identification also requires a client unicast MAC. PPPoE/PPP and loopback do not create client rows.
- A MAC appearing on multiple monitored interfaces occupies one row listing those interfaces. **Avoid monitoring overlapping paths**, such as `br-lan` and its member ports, because packets can be counted more than once. Packets observed across routed interfaces can also be duplicated.
- WireGuard IPv4/IPv6 AllowedIPs merge by peer public key. An entire subnet behind a peer counts toward that peer; tunnel packets alone cannot identify its downstream devices. A tunnel configured only with default routes/AllowedIPs does not classify every Internet endpoint as a client.
- Ordinary TUN interfaces without MAC metadata, unavailable WireGuard configuration, or addresses that cannot be linked through DHCP/neighbors are identified by interface and IP. The monitor does not guess device identities. Different randomized MAC addresses also cannot be reliably merged.
- Hostname sources are `/etc/hosts`, hosts files under `/tmp/hosts/` including odhcpd, `/tmp/dhcp.leases`, and `/var/dhcp.leases`. Supports dnsmasq IPv4 leases and IPv6 DUID-LL/DUID-LLT values from which a MAC can be extracted. Metadata refreshes about every 10 seconds. Only regular metadata files up to 4 MiB are accepted, with at most 32,768 lines per file and 256 hosts files per refresh. FIFOs and device files are skipped. No external DNS lookups are made, and matching hostnames alone do not merge devices. Client-supplied Unicode hostnames are preserved.
- Capture retains the first 128 bytes of each packet header using an AF_PACKET/TPACKET_V2 mmap ring. Promiscuous mode is not enabled, and offload settings are not changed. Traffic switched entirely in hardware, hardware/software flow offload, GRO/GSO, and some bridge paths can make client totals incomplete. **For complete client accounting, disable the relevant offload features on the target and verify the results.** The dashboard reports kernel capture drops; traffic bypassing capture is not included in that drop count. The drop warning's close button clears all interfaces' capture-drop counters, including pending kernel counts, without clearing rates or history. New drops show the warning again; other warnings remain visible.
- All history is in memory and is cleared on restart. Supports up to 2048 clients, 300 samples per client, and 16 displayed addresses per client. The address display limit does not prevent further packets from being accounted by MAC/peer. Clients with no traffic or neighbor-table observations expire after about five minutes.
- Five-minute peaks expire even after long process pauses. The dashboard restores history after brief disconnections. HTTP serves GET requests plus `POST /api/drops/reset` with the `X-Requested-With: iftop-webui` header to clear capture-drop counters and return a fresh full snapshot. It limits connections, request sizes, deadlines, and retained JSON bodies. Headers and bodies are sent separately; static assets are not copied, and concurrent full requests share a compact snapshot for the current sample. Cached and in-flight JSON bodies share a 32 MiB budget; serialization workspace, allocator overhead, capture rings, and monitor state are additional memory. Accepted sockets use a 64 KiB send-buffer setting (Linux accounts up to twice that value).
- Topology queries and metadata reads share a 250 ms refresh deadline; interface counters have a separate 250 ms query deadline. Netlink uses nonblocking send/receive and deadline-based polling, including WireGuard queries. Local addresses are read through RTM_GETADDR instead of getifaddrs. These are application time limits, not a guarantee against a stalled filesystem or kernel driver.

## Validation

```sh
make test       # C accounting/Linux/HTTP tests, browser-data tests, and real HTTP tests.
make sanitize   # AddressSanitizer and UBSan, including real HTTP requests.
```

The browser regression in [tests/test_scroll.js](tests/test_scroll.js) is a function to run with Playwright's `page.evaluate` after loading the dashboard. It checks vertical and horizontal scroll positions and unchanged row identity across two refreshes with 48 clients.

The test host also needs Node.js and Python 3. HTTP tests do not require root. With unprivileged user/network namespaces, iproute2, nsenter, and kernel WireGuard support, run the isolated capture test:

```sh
make test-capture
```

The test creates disposable virtual Ethernet and encrypted WireGuard peers, sends IPv4/IPv6 traffic, and verifies AF_PACKET capture, directions, address merging, interface counters, and recovery after Ethernet/WireGuard interfaces go down and up without modifying the host network. Firmware, switching hardware, flow offload, and line-rate performance still require validation on the target device.

## Source Layout

- [src/monitor.c](src/monitor.c): Packet parsing, client identity, rate windows, and JSON.
- [src/linux.c](src/linux.c): Interfaces, neighbors, routes, DHCP/hosts, and mmap capture.
- [src/wireguard.c](src/wireguard.c): WireGuard peer identification through generic-netlink.
- [src/http.c](src/http.c): Nonblocking HTTP, capture-drop reset, and embedded assets.
- [src/main.c](src/main.c): CLI validation, signals, and the event loop.
- [web/](web/): Native responsive dashboard with light/dark themes and horizontal table scrolling on small screens.
