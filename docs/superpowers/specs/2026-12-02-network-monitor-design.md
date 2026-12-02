# OpenWRT Client Rate Monitor Design

Implement the 15 requested features using a single C17 process and a standalone Linux x86 executable. Monitor multiple netdevs supplied on the command line and serve an unauthenticated HTTP dashboard at `0.0.0.0:6620` by default.

## Implementation

- Use Linux AF_PACKET and PACKET_MMAP to capture packet headers without libpcap. Read interface totals from RTM_GETLINK 64-bit counters.
- libpcap adds a cross-compilation dependency. Conntrack does not cover all bridge traffic and has offload and attribution limitations, so neither is the main data source.
- Use C17, Make, and native HTML/CSS/JS. Embed assets at build time; the target needs no Python, separate web server, or third-party libraries.

## Accounting

- Sample once per second using the actual monotonic elapsed time to calculate bit/s. Keep 300 samples for roughly five minutes of trends and rolling peaks; expire old peaks after long pauses.
- Interface upload is TX and download is RX. Client upload is traffic sent by the client; download is traffic received by it. Interface counters include link overhead; client accounting uses IP packet lengths.
- Merge Ethernet IPv4/IPv6 addresses by unicast MAC. A MAC observed on several monitored interfaces occupies one row listing those interfaces. Only classify addresses covered by non-default directly connected routes, excluding router addresses and multicast. Do not classify Internet endpoints as clients.
- Query WireGuard public keys and AllowedIPs through generic-netlink and merge addresses by peer. For ordinary TUN interfaces, use neighbor/DHCP MAC metadata when available; otherwise identify clients by interface and IP without guessing whether different addresses belong to one device.
- Show only interface totals for PPP. Resolve hostnames through DHCP leases, neighbor metadata, and hosts files; fall back to IP addresses. Do not perform potentially blocking external DNS queries.
- Limit clients to 2048 and interfaces to 32, with bounded memory. Reclaim clients after five minutes without traffic or neighbor-table observations. Recover after interface removal or recreation; counter resets must not create rate spikes.

## Dashboard and Deployment

Use two responsive tables with fixed column widths, axis-free sparklines, and adaptive Kbps/Mbps/Gbps units. Sort clients by hostname/IP in natural ascending order. Poll incremental JSON once per second and fetch window history on initial load or reset. Allow horizontal table scrolling on small screens. Display connection, empty-table, interface-error, and packet-drop states.

All interface text, comments, and documentation are English. Keep functional labels, status/error messages, and accessibility descriptions. Omit slogans, duplicate section labels, explanatory notes, and footer copy. Preserve client-supplied hostnames as data, including Unicode.

HTTP is read-only with bounded connections, request sizes, deadlines, and queued response memory. Escape text and apply a CSP that excludes external assets. Access has no authentication; the operator controls the bind address and firewall. Capture requires root or CAP_NET_RAW; WireGuard identity queries also require CAP_NET_ADMIN. Offload can bypass capture, and overlapping monitored paths can count packets twice. Do not change the router firewall or offload settings automatically.

Provide a static build, OpenWRT musl SDK cross-compilation instructions, and an optional procd service example. The development environment is not OpenWRT; firmware, bridge behavior, offload, and line-rate performance require target-device validation.

## Resource Hardening

Capture poll errors close the socket. Down interfaces stay closed and are retried after an up transition. Regular metadata files are limited to 4 MiB and 32,768 lines; a refresh scans at most 256 hosts files. Topology queries, WireGuard lookups, and metadata reads share a 250 ms deadline; counter dumps have a separate 250 ms deadline. Netlink I/O is nonblocking, and address discovery uses RTM_GETADDR rather than getifaddrs.

HTTP sends headers and bodies separately. Full snapshots are shared for the current sample and expired after one second, with reference counting to preserve bodies still being sent. Completed JSON buffers are compacted before retention. Retained JSON body data is limited to 32 MiB; serialization workspace and other process/kernel allocations are separate. Accepted TCP sockets use a 64 KiB send-buffer setting.
