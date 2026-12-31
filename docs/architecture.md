# NetScan architecture

## Runtime shape

`netscan-desktop` and `netscan-cli` are thin entry points. They call the same library crates for discovery, scanning, diagnostics, device intelligence, and persistence. SQLite is the local source of truth; the desktop reads and writes it through `netscan-storage`.

## Crate responsibilities

| Crate | Responsibility |
| --- | --- |
| `netscan-core` | Shared network/device models and error types. |
| `netscan-network` | Interface enumeration, local scope validation, reachability probes, neighbor cache, and default gateway adapters. |
| `netscan-discovery` | Bounded local subnet discovery and hostname enrichment. |
| `netscan-device-intel` | OUI lookup/update and evidence-based heuristic classification. |
| `netscan-scanner` | Bounded TCP Connect scanning and port-list parsing. |
| `netscan-diagnostics` | DNS, HTTP/HTTPS, TLS details, and route tracing. |
| `netscan-storage` | SQLite connection setup, migrations, and persistent inventory/history. |
| `netscan-monitor` | Monitoring state helpers and diagnostic health score. |
| `netscan-events` / `netscan-alerts` | Event vocabulary and duplicate-alert suppression primitives. |
| `netscan-export` | Offline JSON, CSV, and HTML export. |
| `netscan-topology` | Topology data models without fabricated physical links. |
| `netscan-scheduler` | Non-overlap and periodic scheduling primitives. |
| `netscan-plugins` | Versioned extension API boundary. |

## Dependency direction

`netscan-core` is the shared leaf. Platform-specific network behavior stays in `netscan-network`. Higher-level services depend on those stable models and adapters. Storage persists shared models and does not depend on either UI. GUI and CLI depend on services, never on each other.

## Platform adapters and limits

Interface enumeration uses `if-addrs`. Neighbor-cache and default-route data currently come from native OS command output (Windows route/ARP tools, Linux `ip`, and macOS `route`/`arp`). ICMP uses the platform `ping` utility. Route tracing uses `tracert` or `traceroute`. These adapters can differ by OS version, locale, firewall policy, and privileges; each target needs native CI/runtime verification before support is claimed.

The desktop uses `eframe`/`egui`; SQLite is bundled through `rusqlite`'s bundled SQLite feature. HTTP/TLS uses `reqwest` with Rustls. The app does not require elevated rights for normal launch and does not disable certificate validation.

## Data flow

1. The user selects an explicit local CIDR or target in the GUI/CLI.
2. Service crates validate scope and limit concurrency before probes run.
3. Discovery returns only positive responders or known neighbors; a timeout alone is inconclusive.
4. The app writes scan snapshots and diagnostics transactionally to the local SQLite database.
5. GUI/CLI views and exports read persisted results; no demo inventory is injected.
