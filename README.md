# NetScan

NetScan is a native Rust desktop application and CLI for authorized local network inventory and diagnostics. The desktop app launches directly as a window; the CLI is optional. This repository is an MVP and does not yet implement every item in the original product specification.

## Run the desktop app

### Windows portable build

From a release artifact, download `netscan-desktop.exe` and double-click it. No terminal is needed. The application stores its SQLite database in `%LOCALAPPDATA%\NetScan\netscan.sqlite`.

To build locally, install the current stable Rust toolchain from [rustup](https://rustup.rs/), open PowerShell in this repository, and run:

```powershell
cargo build --release -p netscan-desktop
.
target\release\netscan-desktop.exe
```

The optional CLI is `target\release\netscan.exe` after building both packages.

### macOS

Use the `netscan-desktop` artifact built on a macOS runner. Open it from Finder or run it from Terminal. The binary is currently unsigned and not notarized, so macOS Gatekeeper may require the user to approve opening it. A signed `.app` installer is not provided yet.

### Linux

Download the `netscan-desktop` artifact built on an Ubuntu runner and mark it executable if needed:

```sh
chmod +x ./netscan-desktop
./netscan-desktop
```

The binary uses the host desktop stack. Linux distributions may need their X11/Wayland, XKB, and OpenGL runtime libraries installed. AppImage/DEB/RPM installers are not provided yet.

### Get cross-platform binaries

The GitHub Actions workflow builds the GUI and CLI on Windows, macOS, and Ubuntu. After a successful workflow, download the `netscan-Windows-*`, `netscan-macOS-*`, or `netscan-Linux-*` artifact from the workflow run. Pushing a `v*` tag also triggers these builds. These CI artifacts are not code-signed installers.

## Build and verify from source

```sh
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
cargo build --release -p netscan-desktop -p netscan-cli
```

On Linux, install the development packages used by the CI workflow before compiling the desktop app: `pkg-config`, X11/Xcursor/Xrandr/Xi/Xinerama, Wayland, XKB common, and Mesa OpenGL development libraries. macOS and Windows builds should use their native Rust targets and toolchains.

## What works

- Native dark desktop UI with dashboard, network interfaces/default gateway, device inventory and editing, topology node list, scoped scanner, diagnostics, monitor history, events, and scan history.
- Automatic interface enumeration and authorized IPv4 local/loopback discovery, with conservative scope limits (up to 1024 addresses).
- TCP Connect scans with explicit target and authorized CIDR validation.
- DNS host and record queries, HTTP/HTTPS checks, certificate information after verified TLS, and native traceroute from the CLI.
- SQLite storage using WAL, foreign keys, and Refinery migrations; JSON, CSV, and HTML export from CLI.
- Local IEEE MA-L OUI lookup and HTTPS CSV update. Data is optional and is not bundled.
- CLI commands: `info`, `interfaces`, `discover`, `devices`, `device-edit`, `history`, `diff`, `profiles`, `scan ports`, `monitor`, `diagnostics`, `oui`, and `export`. Run `netscan --help` for current options.

Discovery and port scans require an explicit private or loopback CIDR and reject scopes larger than 1024 addresses. Discovery uses ICMP, ordinary TCP connect probes, the OS neighbor cache, and reverse DNS. It includes a host only after a positive response or matching neighbor entry; silence is inconclusive.

## Architecture

The project is a Rust 2024 Cargo workspace. [docs/architecture.md](docs/architecture.md) describes crate boundaries, data flow, and platform adapters. The GUI and CLI call shared crates rather than keeping separate network implementations.

## Current limitations and planned work

- Only Windows compilation/runtime has been verified in this development environment. The workflow provides native macOS/Linux builds when run, but those platforms are not claimed verified until the workflow passes.
- No signed/notarized binaries or native installers yet. macOS Gatekeeper and Linux shared library availability can affect first launch.
- Device type inference is heuristic and currently follows a TCP port scan. A single ICMP miss is not treated as proof of offline status.
- Monitor samples are saved every five seconds; ICMP silence is `unknown`. A full smoothed transition engine and persistent background monitoring after closing the window are still planned.
- The topology view lists observed nodes and makes no unsupported physical-link claims. It does not yet provide draggable nodes or confirmed/estimated relationships.
- Built-in scan profiles exist; user-created multi-network profiles, persistent scheduling, richer service-aware scan diff, and event rules are planned.
- Full Russian/English coverage is incomplete. Some interface strings remain English when Russian is selected.
- System tray, operating system notifications, custom DNS-server comparison, and full HTML report history are planned.
- OUI downloads are validated and hashed but are not signed by IEEE. Updates use HTTPS and remain data, never executable code.
- Platform adapter behavior (neighbor cache, route parsing, traceroute) can vary by OS and has not been tested on every target here.

## Safety scope

Use discovery and scanning only on networks and devices you own or are authorized to assess. NetScan rejects public discovery ranges and requires explicit scope for TCP scans. It does not implement stealth scanning, access-control bypass, or vulnerability exploitation.

## Workspace layout

```text
apps/                 Desktop GUI and CLI
crates/               Shared network, discovery, storage, diagnostics, and service crates
migrations/           SQLite schema migrations
resources/             Reserved for bundled application assets
docs/                  Architecture and developer notes
.github/workflows/     Native cross-platform build workflow
```
