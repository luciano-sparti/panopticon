```
 ██████╗  █████╗ ███╗   ██╗ ██████╗ ██████╗ ████████╗██╗ ██████╗ ██████╗ ███╗   ██╗
 ██╔══██╗██╔══██╗████╗  ██║██╔═══██╗██╔══██╗╚══██╔══╝██║██╔════╝██╔═══██╗████╗  ██║
 ██████╔╝███████║██╔██╗ ██║██║   ██║██████╔╝   ██║   ██║██║     ██║   ██║██╔██╗ ██║
 ██╔═══╝ ██╔══██║██║╚██╗██║██║   ██║██╔═══╝    ██║   ██║██║     ██║   ██║██║╚██╗██║
 ██║     ██║  ██║██║ ╚████║╚██████╔╝██║        ██║   ██║╚██████╗╚██████╔╝██║ ╚████║
 ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝        ╚═╝   ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
```

<div align="center">

### A real-time terminal network traffic analyzer and lightweight intrusion detection system (NIDS).

[![CI](https://github.com/Luciano-Sparti/panopticon/actions/workflows/ci.yml/badge.svg)](https://github.com/Luciano-Sparti/panopticon/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/luciano-sparti/panopticon/badge)](https://scorecard.dev/viewer/?uri=github.com/luciano-sparti/panopticon)
[![Ko-fi](https://img.shields.io/badge/Support-Ko--fi-F16061?logo=ko-fi&logoColor=white)](https://ko-fi.com/lucianosp)
[![Python: 3.9+](https://img.shields.io/badge/Python-3.9%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Built with Rich](https://img.shields.io/badge/TUI-Rich-magenta.svg)](https://rich.readthedocs.io/)
[![Powered by Scapy](https://img.shields.io/badge/Capture-Scapy%202.5%2B-red.svg)](https://scapy.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Platforms: Linux | macOS | Windows](https://img.shields.io/badge/Platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)](#-platform-support)

<br/>

> *All traffic observed. Anomalies highlighted. Threats contained.*

> **A note on the name.** Conceived by 18th-century philosopher Jeremy Bentham, the **Panopticon** was an architectural design for an inspection house — an observation tower from which a single watchman could observe every cell simultaneously without being seen.  
> Panopticon adopts the name for terminal network monitoring: a single, central vantage point where all packet flows, protocol anomalies, and stealth probes across your machine are continuously illuminated in real time.

<br/>

[Overview](#-overview) • [Why Panopticon](#-why-panopticon) • [Features](#-features) • [Installation](#-installation) • [Quick Start](#-quick-start) • [Interactive Controls](#-interactive-controls) • [Detection Engine](#-detection-engine) • [Architecture](#-architecture)

</div>

---

> ⚠️ **Authorized-Use Notice**: Only capture and inspect traffic on networks and systems you own or have explicit authorization to monitor. Unauthorized packet interception may violate computer crime and privacy statutes.

---

## 👁️ Overview

**Panopticon** is an interactive, multi-pane terminal network traffic analyzer and lightweight Network Intrusion Detection System (NIDS) built with Python, Scapy, and Rich.

It gives system administrators, security engineers, and developers an immediate, zero-overhead window into raw network traffic directly inside the terminal. Without the weight of desktop GUIs like Wireshark or the fragmented output of raw `tcpdump` streams, Panopticon aggregates live packet streams, top-talker bandwidth telemetry, protocol velocity, and heuristic security alerts into a unified, keyboard-driven dashboard.

---

## 💡 Why Panopticon?

| Capability | Panopticon | Traditional CLI Tools (`tcpdump`, `tshark`) | Desktop GUIs (Wireshark) | Terminal Monitors (`iftop`, `nethogs`) |
| :--- | :--- | :--- | :--- | :--- |
| **Interface** | **Interactive 4-Pane TUI** with live freeze, panel zoom & search | Non-interactive scrolling stdout stream | Heavy desktop GUI application | Simple bandwidth-only terminal table |
| **Threat Detection** | **Built-in NIDS Engine** (SYN-scans, stealth probes, beacons, cleartext) | None (pure packet dumper) | Passive dissection filters only | None |
| **Deep Host Inspection** | **Modal Host Inspector** (Sessions, ports, protocol mix, reverse DNS) | Manual shell pipeline filtering | Multi-window dialog drilldowns | Process or IP summary only |
| **Dual Exporters** | **Streaming PCAP, CSV & JSONL** simultaneously off-thread | Single PCAP or text stream | Manual export dialogs | None |
| **Local Attribution** | **Kernel-Direct Flow-to-PID Mapping** with scoped flow kill | None | None | Bandwidth per PID only |

---

## ✨ Features

### 📡 High-Throughput Packet Ingestion
- **Linux `AF_PACKET` Capture Engine**: Raw Linux socket capture backend bypassing user-space libpcap overhead, with transparent fallback to Scapy.
- **Dynamic BPF Filter Presets**: Cycle instantly through pre-compiled BPF filter profiles (`all`, `web`, `dns`, `non-lan`, `suspicious-ports`) on the fly with the `f` hotkey.
- **Offline PCAP Replay (`--pcap`)**: Analyze recorded `.pcap`/`.pcapng` captures at full speed or paced playback (`--replay-speed`) with zero root privileges.
- **Wire-Level DNS Intelligence**: Pure-byte DNS parser extracting queries, response codes, and `A`/`AAAA` IP→domain mappings straight from the wire.
- **Asynchronous Decoupled Capture**: Dedicated background daemon thread with non-blocking queueing, preventing packet drops during network bursts.
- **Fail-Fast BPF Preflight**: Validates Berkeley Packet Filter (BPF) expressions up-front before starting capture to prevent runtime capture errors.
- **Wire-Fidelity Extraction**: Captures raw byte fidelity (`pkt.original`) directly into streaming PCAP output without re-serialization artifacts.
- **Offline GeoIP & ASN Enrichment**: Instant offline mapping of remote destination IPs to country codes, ASNs, and registered organizations (e.g. `US · AS15169 Google LLC`).
- **TLS SNI Extraction**: Intercepts TLS Client Hello messages to identify domain names on encrypted flows before certificates are exchanged.

### 📊 Real-Time Interactive Dashboard
- **4-Pane Live Layout**: Live packet stream, ranked top talkers, real-time EWMA velocity telemetry, and active security alerts.
- **Single-Pane Zoom Modes**: Focus instantly into any panel (`1` Stream, `2` Talkers, `3` Alerts, `4` Telemetry) with `Tab` or number keys.
- **Live Stream Search & Freeze**: Press `/` to filter the live packet stream by IP, port, protocol, SNI, DNS query, or tag (`Esc` clears), or hit `Space` to freeze the stream for forensic inspection while background capture continues uninterrupted.
- **Velocity Sparklines**: Real-time `pp/s` and `B/s` history sparklines rendered directly in the Telemetry pane.
- **Top-Talker Normalization**: Visual activity block bars normalized against a decaying peak (`PEAK_DECAY`) so transient spikes remain comparable.

### 🛡️ Heuristic Intrusion Detection (NIDS)
- **TCP SYN-Scan Detection**: Flags sources spraying unresponded SYNs across targets over sliding time windows.
- **Stealth Probe Scans**: Identifies FIN-only, NULL (`""`), and Xmas (`FPU`) scans designed to evade basic stateful firewalls.
- **Beaconing & C2 Heartbeats**: Statistical inter-arrival jitter analysis (`fmean`) detecting automated periodic connections.
- **Cleartext Credential Exposure**: Real-time payload inspection surfacing unencrypted protocols and exposed authorization headers (`Authorization:`, `USER`, `PASS`).
- **Horizontal Port Sweeps**: Catches port-knocking and connect-sweep sweeps against local hosts.
- **DNS Tunneling & NXDOMAIN/DGA Bursts**: Flags high-entropy/oversized DNS tunneling labels (`dns_tunnel`) and rapid NXDOMAIN lookup bursts (`dns_nxdomain_burst`).
- **IP & CIDR Threat Intelligence**: Flags connections to malicious IPs, Tor exit nodes, botnets, and custom CIDR feeds (`--threat-feed`), with per-target alert deduplication and IP/CIDR allowlisting (`--allowlist`).

### 🔍 Deep Host Inspector & Identity
- **Modal Drilldown**: Press `Enter` on any talker to open a deep-dive modal showing active sessions, contacted ports, classification, and alert history.
- **Hostname Intelligence**: Learns hostnames directly from TLS `ClientHello` SNI and DHCP Option 12 leases on the wire, supplemented by non-blocking background reverse-DNS.
- **Automatic Self-Tagging**: Host-owned IPs are detected straight from the kernel (`/proc`) and tagged as `self:<hostname>` (or `self:localhost`).
- **Scoped Flow Termination**: Optional process identification (`k` / `--enable-kill`) resolving the local PID owning a connection directly from `/proc` socket inodes with `y/n` confirmation.

### 🗄️ Forensics & Streaming Export
- **Concurrent PCAP Writer**: Writes raw captured frames with automatic DLT link-layer inference (`Ethernet`, `IPv4`, `IPv6`).
- **Flow CSV Log**: Streams per-packet flow records (`ts`, `src`, `dst`, `proto`, `sport`, `dport`, `service`, `size`) in append-only CSV form.
- **Session Summary JSON**: Export a structured forensic session summary (`--export-summary report.json`) containing telemetry, top talkers with Geo/ASN, and alert breakdowns by kind and severity.

---

## 🚀 Installation

### 1. Quick Install (Linux / macOS)

Install the latest release with isolated dependencies and launcher binary in a single command:

```bash
curl -sSL https://raw.githubusercontent.com/luciano-sparti/panopticon/main/install.sh | bash
```

### 2. Via `pipx` (Isolated CLI Application)

[`pipx`](https://pypa.github.io/pipx/) installs Panopticon into an isolated environment and adds the `panopticon` command directly to your `$PATH`:

```bash
pipx install panopticon
# or from GitHub directly:
pipx install git+https://github.com/luciano-sparti/panopticon.git
```

### 3. Via `uv`

```bash
uv tool install panopticon
```

### 4. From Source

```bash
# 1. Clone the repository
git clone https://github.com/luciano-sparti/panopticon.git
cd panopticon

# 2. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate    # On Windows: .venv\Scripts\activate

# 3. Install Panopticon
pip install .

# Optional: Install development & testing tooling
pip install ".[dev]"
```

---

## 🎮 Quick Start

### 1. Run with Elevated Privileges

```bash
# Linux (option A: run through sudo with venv python)
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer

# Linux (option B: grant capture capabilities once, then run normally)
sudo setcap cap_net_raw,cap_net_admin=eip "$(readlink -f "$VIRTUAL_ENV/bin/python")"
python -m panopticon.analyzer
```

```bash
# macOS
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer
```

```powershell
# Windows (in Administrator Terminal)
python -m panopticon.analyzer
```

### 2. Common Usage Patterns

```bash
# Sniff a specific interface (e.g. eth0) with a BPF filter
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer -i eth0 --filter "tcp port 80 or tcp port 443"

# Background reverse-DNS hostname resolution
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer --resolve-hosts

# Custom export locations for PCAP and flow logs
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer --export-pcap /tmp/capture.pcap --export-csv /tmp/flows.csv

# Persist talker tags across restarts
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer --tags-file ~/.panopticon_tags.json

# Offline forensic analysis of a recorded PCAP (no root required)
python -m panopticon.analyzer --pcap capture.pcap --no-ui --export-summary summary.json

# Headless mode for CI / scripts (no TUI)
sudo "$VIRTUAL_ENV/bin/python" -m panopticon.analyzer --no-ui
```

---

## ⌨️ Interactive Controls

The dashboard is non-blocking and fully controllable via hotkeys:

```
┌───────────────────────────────── Panopticon Dashboard ──────────────────────────────────┐
│ [1] Stream (LIVE)                                                                       │
│  Time          Dir  Source           Destination      Proto  Ports       Size  Service  │
│  22:45:01.102   ▲   192.168.1.50     142.250.190.46    TCP   54210→443    512  https    │
│  22:45:01.108   ▼   142.250.190.46   192.168.1.50      TCP   443→54210   1420  https    │
├──────────────────────────┬───────────────────────────┬──────────────────────────────────┤
│ [2] Top Talkers (Bytes)  │ [4] Telemetry             │ [3] Alerts (1 crit / 3 total)    │
│  Host          Packets   │  Metric            Value  │  Time      Sev   Kind   Summary  │
│ ▸ 142.250...     1,240   │  Packets/sec       142.5  │  22:44:59  warn  syn_   unresp.. │
│   192.168...       980   │  Bytes/sec     182.4 KiB  │  22:45:00  crit  plain  PASS ... │
└──────────────────────────┴───────────────────────────┴──────────────────────────────────┘
  q quit | ↑/↓ select | Space freeze | m metric | 1-4 zoom | Enter inspect | p pin | ? help
```

| Key | Action | Description |
| :--- | :--- | :--- |
| `q` / `Ctrl+C` | **Quit** | Drains queues, closes capture sockets, and flushes all exports to disk. |
| `↑` / `↓` (or `j`, `Ctrl+N`/`Ctrl+P`) | **Select Talker** | Moves the cursor highlight across top talkers (`k` is reserved for scoped kill). |
| `/` | **Search Stream** | Opens an inline filter matching IP, port, protocol, service, SNI, DNS query, or tag (`Esc` clears). |
| `Space` | **Freeze / Resume** | Freezes the stream display for inspection (`PAUSED` ⇄ `LIVE`). |
| `f` | **Cycle BPF Preset** | Cycles through capture presets (`all` $\rightarrow$ `web` $\rightarrow$ `dns` $\rightarrow$ `non-lan` $\rightarrow$ `suspicious-ports`). |
| `m` | **Toggle Metric** | Toggles talker sorting between **Bytes** and **Packets**. |
| `1` – `4` | **Zoom Panel** | Zooms into **1** (Stream), **2** (Talkers), **3** (Alerts), or **4** (Telemetry). |
| `0` / `Tab` | **Restore / Cycle** | Restores the default 4-pane layout or cycles through zoom views. |
| `Enter` | **Host Inspector** | Opens the deep-dive modal for the selected talker (`Enter`/`Esc` to close). |
| `p` | **Pin / Unpin** | Pins the selected talker to the top of the list. |
| `t` / `T` | **Tag / Untag** | Opens an inline footer prompt to attach or detach custom IP tags. |
| `!` | **Filter Alerts** | Cycles alert severity filter (`All` $\rightarrow$ `Warn+` $\rightarrow$ `Critical`). |
| `k` / `x` | **Scoped Kill** | Resolves local process owning the selected flow and prompts for `y/n` SIGTERM. |
| `?` | **Help Overlay** | Toggles the full-screen keybinding cheat sheet. |
| `Esc` | **Dismiss** | Closes active overlay, clears selection, or cancels prompts. |

---

## ⚙️ Configuration Reference

Options can be set via CLI flags or declared in a `panopticon.toml` config file:

```toml
# panopticon.toml
interface = "eth0"
filter = "tcp or udp"
refresh = 0.5
queue_size = 10000

# Detection thresholds
syn_threshold = 20
syn_window = 5.0
probe_threshold = 15
probe_window = 5.0
high_port = 49152
alert_cooldown = 30.0
bandwidth_threshold = 100000000

# Feature toggles
resolve_hosts = true
enable_kill = false
export_pcap = "session.pcap"
export_csv = "session.csv"
export_alerts = "session.alerts.jsonl"
```

### CLI Flag Reference

| Flag | Short | Description | Default |
|---|---|---|---|
| `--config` | | Path to TOML config file | `panopticon.toml` |
| `--interface` | `-i` | Network interface to sniff on | Auto-detected |
| `--pcap` | | Replay an offline `.pcap`/`.pcapng` file (no root needed) | None |
| `--replay-speed` | | Replay speed multiplier (`0` = max speed, `1` = real-time) | `0.0` |
| `--filter` | | BPF packet filter expression (e.g. `"tcp port 80"`) | None |
| `--preset` | | Built-in BPF preset (`all`, `web`, `dns`, `non-lan`, `suspicious-ports`) | None |
| `--engine` | | Ingestion backend (`scapy` or Linux `af_packet`) | `scapy` |
| `--refresh` | | State store maintenance interval (seconds) | `0.5` |
| `--queue-size` | | Ingestion queue depth before dropping frames | `10000` |
| `--syn-threshold` | | Unresponded SYNs triggering scan alert | `20` |
| `--syn-window` | | Sliding window (s) for SYN scanning | `5.0` |
| `--high-port` | | Port threshold for high-port alerts | `49152` |
| `--dns-nxdomain-threshold` | | NXDOMAIN responses per window triggering DNS burst alert | `15` |
| `--dns-entropy-threshold` | | Shannon entropy threshold for long DNS tunneling queries | `3.5` |
| `--alert-cooldown` | | Cooldown between identical alerts (s) | `30.0` |
| `--allowlist` | | Comma-separated IP/CIDR allowlist or path to allowlist file | None |
| `--threat-feed` | | Custom IP/CIDR threat intelligence feed (`.json` or `.txt`) | None |
| `--asn-db` | | Custom GeoIP / ASN CIDR database (`.json` or `.csv`) | None |
| `--export-pcap` | | Output path for raw PCAP frames | `session.pcap` |
| `--export-csv` | | Output path for flow CSV log | `session.csv` |
| `--export-alerts` | | Output path for alert JSONL stream | `session.alerts.jsonl` |
| `--export-summary` | | Optional JSON path for structured session summary | None |
| `--resolve-hosts` | | Enable background reverse DNS lookups | Off |
| `--enable-kill` | | Enable scoped process termination key (`k`) | Off |
| `--tags-file` | | JSON file path for persistent tags | None |
| `--no-ui` | | Headless mode (disables TUI for CI/scripts) | Off |
| `--version` | | Print Panopticon version and exit | — |

---

## 🛡️ Detection Engine

Panopticon runs nine heuristic detectors concurrently on every packet:

```mermaid
flowchart TD
    Packet["Captured Packet (PacketEvent)"] --> Engine["Detector Engine (Allowlist + Cooldown)"]
    Engine --> SynScan["SYN-Scan Detector\n(Unresponded SYNs)"]
    Engine --> ScanProbe["Stealth Probe Detector\n(FIN / NULL / Xmas)"]
    Engine --> Plaintext["Plaintext Detector\n(Port & Credential Scan)"]
    Engine --> HighPort["High-Port Detector\n(Ephemeral Port Monitoring)"]
    Engine --> Beacon["Beaconing Detector\n(Interval Jitter Analysis)"]
    Engine --> Bandwidth["Bandwidth Detector\n(Volume Tripwire)"]
    Engine --> PortKnock["Port-Knock Detector\n(Target Sweep Detection)"]
    Engine --> ThreatIntel["Threat Intel Detector\n(IP & CIDR Feeds)"]
    Engine --> DnsAnomaly["DNS Anomaly Detector\n(Tunneling & NXDOMAIN/DGA)"]
    
    SynScan & ScanProbe & Plaintext & HighPort & Beacon & Bandwidth & PortKnock & ThreatIntel & DnsAnomaly --> Cooldown["Engine Cooldown & Deduplication"]
    Cooldown --> Store["StateStore Alert Buffer"]
    Cooldown --> JSONL["session.alerts.jsonl"]
```

---

## 🏗️ Architecture

```mermaid
flowchart LR
    subgraph Capture [" Capture Layer "]
        Sniffer["Scapy AsyncSniffer\n(Daemon Thread)"]
        Parser["Defensive Parser\n(SNI/DHCP/L4 Payload)"]
        Queue["Bounded Queue\n(10,000 frames)"]
    end

    subgraph Processing [" Pipeline Worker "]
        Worker["PipelineWorker Thread"]
        Store["StateStore (RLock)\n(EWMA / LRU / Tags)"]
        Detectors["Detector Engine\n(7 Heuristics)"]
    end

    subgraph Output [" Export & UI "]
        Pcap["PcapExportWriter\n(session.pcap)"]
        Csv["CsvExportWriter\n(session.csv)"]
        Alerts["AlertExportWriter\n(session.alerts.jsonl)"]
        TUI["Rich Live Dashboard\n(Copy-on-Write Snapshots)"]
    end

    Sniffer --> Parser --> Queue
    Queue --> Worker
    Worker --> Store
    Worker --> Detectors
    Worker --> Pcap & Csv & Alerts
    Store -. Snapshots .-> TUI
```

### Technical Highlights

- **Single-Pass Dissection**: Transport payload bytes are pre-extracted once during parsing on [`PacketEvent`](panopticon/core/event.py) to eliminate redundant layer slicing across detectors.
- **Copy-on-Write Snapshots**: All UI render methods consume lightweight shallow copies of immutable frozen dataclasses, completely preventing thread lock contention without paying for `deepcopy`.
- **Injected Monotonic Clock**: Detection sliding windows use packet timestamps while velocity housekeeping uses a monotonic clock ([`Clock`](panopticon/core/clock.py)) to prevent clock drift or NTP adjustments from corrupting rate estimates.
- **Kernel Introspection**: Process attribution walks `/proc/<pid>/fd` directly to match `/proc/net/{tcp,udp}` socket inodes without spawning external subshells (`ss`/`lsof`).

---

## 🧪 Testing & Verification

Panopticon includes a full test suite with unit, integration, and smoke test coverage:

```bash
# Run full unit and integration tests
pytest

# Run type checking
mypy panopticon

# Run linter
ruff check panopticon

# Run full automated tour demo
./demo.sh
```

---

## 🗺️ Platform Support

- **Linux** (x86_64, aarch64): Full native support including direct `/proc` process resolution.
- **macOS** (Apple Silicon, Intel): Full capture, TUI, and export support.
- **Windows**: Full capture (via Npcap), interactive keyboard (`msvcrt`), and export support.

---

## 🤝 Contributing

Contributions, bug reports, and suggestions are welcome!

1. Fork and clone the repository.
2. Create a virtualenv: `python3 -m venv .venv && source .venv/bin/activate`
3. Install development dependencies: `pip install ".[dev]"`
4. Run tests and lint checks: `pytest && ruff check panopticon && mypy panopticon`
5. Open a pull request against `main`.

---

## 🔗 Supply Chain & Release Verification

Every tagged release (`v*`) is built in hardened GitHub Actions runners with SHA-pinned actions, least-privilege tokens, `pip-audit` / Gitleaks gates, and ships with verifiable supply-chain artifacts:

- **SLSA Build Provenance & SPDX SBOM Attestations** (GitHub Artifact Attestations)
- **Keyless Sigstore Cosign Bundles** (`.sigstore.json`) for wheel/sdist packages and `SHA256SUMS`
- **Continuous OpenSSF Scorecard** monitoring

```bash
# Verify GitHub SLSA provenance & SBOM attestation
gh attestation verify panopticon-*.whl --owner luciano-sparti

# Verify keyless Sigstore Cosign bundle
cosign verify-blob \
  --bundle panopticon-*.whl.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/luciano-sparti/panopticon/.github/workflows/release.yml@refs/tags/v" \
  panopticon-*.whl
```

To report a security issue, see [SECURITY.md](SECURITY.md).

---

## ☕ Support

If Panopticon saved you time, caught network anomalies, or made your terminal workflow smoother, you can [support me on Ko-fi](https://ko-fi.com/lucianosp) — it helps keep open-source development active! 🙏

---

## 📜 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for details.  
*Strictly for authorized defensive network monitoring and educational security research.*

