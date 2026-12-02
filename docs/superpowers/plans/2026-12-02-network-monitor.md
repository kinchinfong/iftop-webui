# Network Monitor Implementation Plan

> **For agentic workers:** Use superpowers:executing-plans to implement this plan task-by-task. Keep the implementation in the user-provided checkout (unborn Git repository with an empty untracked source file); no commits or branch integration are required.

**Goal:** Deliver the 15 requested features as a self-contained Linux/OpenWRT x86 binary.

**Architecture:** C17 single-process poll loop, rtnetlink interface counters, AF_PACKET mmap capture, route/neighbour/DHCP identity metadata, bounded five-minute histories, embedded browser assets and incremental JSON.

**Tech Stack:** Linux APIs, libc, Make; Python 3 for build-time embedding and integration tests, Node for browser logic tests.

**Spec:** [Design](../specs/2026-12-02-network-monitor-design.md)

## Global Constraints

- Default `0.0.0.0:6620`, `-i pppoe-wan,br-main,br-media,wg0`, `-b <ip>`, `-p <port>`.
- No target runtime dependencies beyond Linux; static binary available.
- 300 samples, 32 interfaces, 2048 clients; MAC-based IPv4/IPv6 merging.
- Assets embedded; no CDN, authentication or external DNS lookups.

## Review Focus

- Malformed/truncated IPv4/IPv6/VLAN packets cannot read out of bounds or invent traffic.
- WAN endpoints, multicast and router addresses cannot become clients.
- Counter rollback, interface recreation and dropped capture packets remain visible without rate spikes.
- Slow HTTP clients and oversized requests cannot stall sampling or allocate unbounded memory.
- Incremental history polling, reconnects and an empty client set render correctly on mobile and desktop.

### Task 1: Accounting and identity

**Files:** `src/monitor.h`, `src/monitor.c`, `tests/test_monitor.c`.
**Interfaces:** `monitor_packet`, `monitor_sample`, `monitor_json`, metadata/counter setters; shared `struct monitor`.

- [x] Write and run failing assertions for packet directions, MAC merging, route filtering, VLAN/truncation, elapsed-time rates, counter reset and five-minute peaks.
- [x] Implement bounded state, safe parsers, client identities, history and JSON.
- [x] Run core tests with warnings and ASan/UBSan.

### Task 2: Linux collection and HTTP runtime

**Files:** `src/linux.c`, `src/http.c`, `src/main.c`, shared declarations, `tests/test_runtime.py`, `Makefile`, `tools/embed.py`.
**Interfaces:** Linux runtime owns capture sockets and topology; main polls those and bounded HTTP connection slots; API consumes `monitor_json`.

- [x] Write/run failing CLI and HTTP integration checks.
- [x] Implement validated CLI, automatic interface recovery, topology refresh, capture/drop statistics and nonblocking HTTP.
- [x] Verify real binary responses, request limits, slow clients and graceful shutdown; static link.

### Task 3: Embedded responsive dashboard and deployment

**Files:** `web/index.html`, `web/style.css`, `web/app.js`, `tests/test_web.js`, `README.md`, `openwrt/iftop-webui.init`.
**Interfaces:** UI consumes `/api/stats?since=<seq>`; displays both tables and rolling curves.

- [x] Write/run failing browser logic checks for units/history handling.
- [x] Implement accessible responsive dashboard and offline embedded routes.
- [x] Document build/run/cross compile, direction semantics and capture limitations.
- [x] Run full tests, sanitizer build, static ELF inspection and browser verification where available.

## Progress

- Planning: complete. All 15 requirements mapped above.
- Execution decision: proceed within the authorized project checkout; the repository has no existing implementation or commit to isolate.

- Task 1: complete — 9 core assertions groups and JS history tests pass, including counter resets, expiry, Unicode and late identity merges.
- Task 2: complete — 4 real HTTP/CLI tests pass; ASan/UBSan pass for core and runtime.
- Task 3: complete — static x86-64 binary, embedded assets, responsive browser checks, English README and procd example delivered.
- Validation: final static binary itself passed HTTP tests and isolated real Ethernet + encrypted WireGuard IPv4/IPv6 traffic tests.
- Review: independent read-only reviewer found two identity/history issues; both reproduced RED→GREEN and included in the final green suite. Unicode JSON was also verified RED→GREEN.
- Decision: use RTM_GETLINK instead of sysfs so namespace-local interfaces are sampled correctly; no target runtime library dependency was added.
- Limits: target OpenWRT 25.12 hardware/SDK and line-rate/offload behavior were not available for validation; documented in README.
