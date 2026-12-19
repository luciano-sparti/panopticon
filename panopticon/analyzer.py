"""Panopticon CLI entry point (live capture + offline PCAP replay).

Starts the live sniffer (or offline ``PcapReplaySniffer``) + pipeline worker +
streaming exporters, maintains the state store, drives the Rich snapshot
dashboard + non-blocking q-to-quit (``--no-ui`` disables it for headless/CI),
and shuts everything down gracefully on SIGINT/SIGTERM, the ``q`` key, or EOF
in headless PCAP replay mode.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import signal
import sys
import threading
import time
from collections import Counter
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:
    try:
        import tomli as tomllib
    except ImportError:  # pragma: no cover
        tomllib = None

from panopticon import __version__
from panopticon.capture import (
    BPF_PRESETS,
    PcapReplaySniffer,
    Sniffer,
    auto_detect_interface,
    preflight,
    resolve_preset_filter,
    validate_bpf_filter,
)
from panopticon.core.clock import Clock
from panopticon.core.enrichment import GeoEnricher
from panopticon.core.names import HostnameResolver
from panopticon.core.store import StateStore
from panopticon.detection import (
    BandwidthDetector,
    BeaconDetector,
    DetectorEngine,
    DnsAnomalyDetector,
    HighPortDetector,
    PlaintextDetector,
    PortKnockDetector,
    ScanProbeDetector,
    SynScanDetector,
    ThreatIntelDetector,
)
from panopticon.export import AlertExportWriter, CsvExportWriter, PcapExportWriter
from panopticon.pipeline import PipelineWorker
from panopticon.ui import KeyboardWatcher, UIControls, build_dashboard
from panopticon.ui.tables import rank_talkers

DEFAULT_REFRESH = 0.5
DEFAULT_QUEUE_SIZE = 10000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="panopticon",
        description="Terminal real-time network traffic analyzer and mini-NIDS.",
    )
    parser.add_argument(
        "--config",
        default="panopticon.toml",
        help="TOML config supplying default option values (default: %(default)s)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"panopticon {__version__}",
    )
    parser.add_argument(
        "-i",
        "--interface",
        default="",
        help="Network interface to sniff (default: auto-detect)",
    )
    parser.add_argument(
        "--pcap",
        default="",
        help="Replay an offline .pcap/.pcapng file instead of live capture (no root needed)",
    )
    parser.add_argument(
        "--replay-speed",
        type=float,
        default=0.0,
        help="PCAP replay speed multiplier: 0=max speed, 1=real-time, 2=2x (default: %(default)s)",
    )
    parser.add_argument(
        "--filter",
        default="",
        help='BPF filter, e.g. "tcp or udp" (default: none)',
    )
    parser.add_argument(
        "--refresh",
        type=float,
        default=DEFAULT_REFRESH,
        help="State-maintenance loop interval in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--export-pcap",
        default="session.pcap",
        help="PCAP path for raw frames (default: %(default)s)",
    )
    parser.add_argument(
        "--export-csv",
        default="session.csv",
        help="CSV path for the flow log (default: %(default)s)",
    )
    parser.add_argument(
        "--export-summary",
        default="",
        help="Optional JSON path to write a structured session summary on exit",
    )
    parser.add_argument(
        "--queue-size",
        type=int,
        default=DEFAULT_QUEUE_SIZE,
        help="Capture queue depth before packets are dropped (default: %(default)s)",
    )
    parser.add_argument(
        "--syn-threshold",
        type=int,
        default=20,
        help="Distinct unresponded SYN targets that trigger a scan alert (default: %(default)s)",
    )
    parser.add_argument(
        "--syn-window",
        type=float,
        default=5.0,
        help="Sliding window (s) for SYN-scan counting (default: %(default)s)",
    )
    parser.add_argument(
        "--high-port",
        type=int,
        default=49152,
        help="Destination ports at/above this value raise high-port alerts (default: %(default)s)",
    )
    parser.add_argument(
        "--probe-threshold",
        type=int,
        default=15,
        help="Distinct FIN/NULL/Xmas probe targets that trigger a "
        "scan alert (default: %(default)s)",
    )
    parser.add_argument(
        "--probe-window",
        type=float,
        default=5.0,
        help="Sliding window (s) for probe-scan counting (default: %(default)s)",
    )
    parser.add_argument(
        "--beacon-min-conns",
        type=int,
        default=6,
        help="Open connections needed before beacon regularity is checked (default: %(default)s)",
    )
    parser.add_argument(
        "--beacon-jitter",
        type=float,
        default=0.25,
        help=(
            "Max allowed gap jitter (fraction of the mean gap) for beaconing (default: %(default)s)"
        ),
    )
    parser.add_argument(
        "--bandwidth-window",
        type=float,
        default=10.0,
        help="Bandwidth-abuse accumulation window in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--bandwidth-threshold",
        type=int,
        default=100_000_000,
        help="Bytes per window that trip the bandwidth-abuse alert (default: %(default)s)",
    )
    parser.add_argument(
        "--portknock-port-count",
        type=int,
        default=25,
        help="Distinct ports on one host that trip a port-knock alert (default: %(default)s)",
    )
    parser.add_argument(
        "--portknock-window",
        type=float,
        default=10.0,
        help="Sliding window (s) for port-knock counting (default: %(default)s)",
    )
    parser.add_argument(
        "--dns-nxdomain-threshold",
        type=int,
        default=15,
        help="NXDOMAIN responses per window that trigger a DNS burst alert (default: %(default)s)",
    )
    parser.add_argument(
        "--dns-entropy-threshold",
        type=float,
        default=3.5,
        help="Shannon entropy threshold for long DNS tunneling queries (default: %(default)s)",
    )
    parser.add_argument(
        "--alert-cooldown",
        type=float,
        default=30.0,
        help="Min seconds between accepted alerts of the same kind/source (default: %(default)s)",
    )
    parser.add_argument(
        "--allowlist",
        default="",
        help="Comma-separated IP/CIDR allowlist or path to newline-delimited allowlist file",
    )
    parser.add_argument(
        "--no-ui",
        action="store_true",
        help="Disable the Rich dashboard and keyboard watcher (headless/CI)",
    )
    parser.add_argument(
        "--enable-kill",
        action="store_true",
        help="Enable the scoped k key to SIGTERM the process owning a flow",
    )
    parser.add_argument(
        "--tags-file",
        default="",
        help="JSON {ip: [tags]} path loaded at start and saved on exit",
    )
    parser.add_argument(
        "--resolve-hosts",
        action="store_true",
        help="Reverse-DNS resolve talker hostnames in the background (cached)",
    )
    parser.add_argument(
        "--export-alerts",
        default="",
        help="JSONL path for detector alerts (default: session.alerts.jsonl)",
    )
    parser.add_argument(
        "--preset",
        choices=list(BPF_PRESETS.keys()),
        default="",
        help="Predefined BPF filter preset (all, web, dns, non-lan, suspicious-ports)",
    )
    parser.add_argument(
        "--engine",
        choices=["scapy", "af_packet"],
        default="scapy",
        help="Packet ingestion engine: scapy or Linux af_packet (default: %(default)s)",
    )
    parser.add_argument(
        "--threat-feed",
        default="",
        help="Optional threat intelligence feed file (.json or .txt IP/CIDR list)",
    )
    parser.add_argument(
        "--asn-db",
        default="",
        help="Optional custom GeoIP / ASN database (.json or .csv)",
    )
    return parser


def _load_config(path: str) -> dict:
    """Load a TOML config file; missing/malformed files yield ``{}``."""
    if tomllib is None:
        return {}
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except OSError:
        return {}
    except tomllib.TOMLDecodeError as exc:
        print(f"panopticon: ignoring malformed config {path}: {exc}", file=sys.stderr)
        return {}


def _apply_config(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Merge TOML config values as defaults; explicit CLI flags always win."""
    if not args.config:
        return
    cfg = _load_config(args.config)
    if not cfg:
        return
    defaults = vars(parser.parse_args([]))
    actions = {a.dest: a for a in parser._actions if a.dest not in (None, "help")}
    applied: list[str] = []
    for dest, cli_value in vars(args).items():
        if dest == "config" or dest == "version":
            continue
        if cli_value != defaults[dest]:
            continue
        action = actions.get(dest)
        if action is None:
            continue
        value = cfg.get(dest, cfg.get(dest.replace("_", "-")))
        if value is None:
            continue
        if dest == "allowlist" and isinstance(value, list):
            value = ",".join(str(x) for x in value)
        value_type = action.type
        if callable(value_type) and not isinstance(value, bool):
            try:
                value = value_type(value)
            except (TypeError, ValueError):
                continue
        setattr(args, dest, value)
        applied.append(dest)
    if applied:
        print(
            f"panopticon: config {args.config} set {', '.join(sorted(applied))}",
            file=sys.stderr,
        )


def _parse_allowlist(spec: str) -> list[str]:
    """Parse allowlist from a file path or comma-separated IP/CIDR string."""
    raw = spec.strip()
    if not raw:
        return []
    if os.path.isfile(raw):
        try:
            with open(raw, encoding="utf-8") as fh:
                return [
                    line.strip() for line in fh if line.strip() and not line.strip().startswith("#")
                ]
        except OSError:
            return []
    return [part.strip() for part in raw.split(",") if part.strip()]


def _load_tags(store: StateStore, path: str) -> None:
    """Load ``{ip: [tags]}`` JSON into the store (best-effort)."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return
    if not isinstance(data, dict):
        return
    for ip, tags in data.items():
        if not isinstance(tags, list):
            continue
        store.load_tags({str(ip): [t for t in tags if isinstance(t, str)]})


def _save_tags(store: StateStore, path: str) -> None:
    """Persist the tag map as ``{ip: [tags]}`` JSON (best-effort)."""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(store.snapshot_tags(), fh, indent=2)
    except OSError as exc:
        print(f"panopticon: could not save tags file {path}: {exc}", file=sys.stderr)


def _write_summary(path: str, source: str, store: StateStore) -> None:
    """Write a structured JSON session summary for CI / forensic automation."""
    telemetry = store.snapshot_telemetry()
    talkers = store.snapshot_talkers()
    alerts = store.snapshot_alerts()
    ranked = rank_talkers(talkers, metric="bytes")[:20]

    payload = {
        "tool": {"name": "panopticon", "version": __version__},
        "source": source,
        "telemetry": telemetry,
        "top_talkers": [
            {
                "ip": ip,
                "pkts": stats.get("pkts", 0),
                "bytes": stats.get("bytes", 0),
                "name": stats.get("name", ""),
                "geo": stats.get("geo", ""),
                "asn": stats.get("asn", ""),
                "org": stats.get("org", ""),
                "tags": stats.get("tags", []),
            }
            for ip, stats in ranked
        ],
        "alerts_by_kind": dict(Counter(a.kind for a in alerts)),
        "alerts_by_severity": dict(Counter(a.severity for a in alerts)),
        "alerts": [
            {
                "time": a.time,
                "severity": a.severity,
                "kind": a.kind,
                "src": a.src,
                "dst": a.dst,
                "summary": a.summary,
            }
            for a in alerts
        ],
    }
    try:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
    except OSError as exc:
        print(f"panopticon: could not write summary file {path}: {exc}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _apply_config(parser, args)

    pcap_path = (args.pcap or "").strip()
    replay_mode = bool(pcap_path)

    if replay_mode:
        if not os.path.isfile(pcap_path):
            print(f"panopticon: PCAP file not found: {pcap_path}", file=sys.stderr)
            return 2
        interface = f"pcap:{os.path.basename(pcap_path)}"
    else:
        interface = args.interface or auto_detect_interface()
        if not interface:
            print(
                "panopticon: no capture interface found (install libpcap/Npcap).",
                file=sys.stderr,
            )
            return 2

        problem = preflight(interface)
        if problem:
            print(f"panopticon: {problem}", file=sys.stderr)
            return 2

        if args.preset and not args.filter:
            args.filter = resolve_preset_filter(args.preset)

        bpf_problem = validate_bpf_filter(interface, args.filter or None)
        if bpf_problem:
            print(f"panopticon: {bpf_problem}", file=sys.stderr)
            return 2

    clock = Clock()
    resolver = HostnameResolver(enabled=args.resolve_hosts)
    enricher = GeoEnricher(
        custom_asn_db=args.asn_db or None,
        threat_feed=args.threat_feed or None,
    )
    store = StateStore(clock=clock, names=resolver, enricher=enricher)
    if args.tags_file:
        _load_tags(store, args.tags_file)
    packet_queue: queue.Queue = queue.Queue(maxsize=args.queue_size)
    alert_path = args.export_alerts or ""
    if not alert_path:
        pcap_dir = os.path.dirname(os.path.abspath(args.export_pcap))
        alert_path = os.path.join(pcap_dir, "session.alerts.jsonl")
    try:
        exporters = [
            PcapExportWriter(args.export_pcap),
            CsvExportWriter(args.export_csv),
        ]
        alert_exporter = AlertExportWriter(alert_path)
    except OSError as exc:
        print(
            f"panopticon: could not open export files "
            f"({args.export_pcap}, {args.export_csv}, {alert_path}): {exc}",
            file=sys.stderr,
        )
        return 2

    allowlist = _parse_allowlist(args.allowlist)
    detector = DetectorEngine(
        store,
        detectors=[
            SynScanDetector(
                threshold=args.syn_threshold,
                window=args.syn_window,
            ),
            PlaintextDetector(),
            HighPortDetector(threshold_port=args.high_port),
            ScanProbeDetector(
                threshold=args.probe_threshold,
                window=args.probe_window,
            ),
            BeaconDetector(
                min_conns=args.beacon_min_conns,
                jitter_ratio=args.beacon_jitter,
            ),
            BandwidthDetector(
                window=args.bandwidth_window,
                threshold=args.bandwidth_threshold,
            ),
            PortKnockDetector(
                threshold=args.portknock_port_count,
                window=args.portknock_window,
            ),
            ThreatIntelDetector(enricher=enricher),
            DnsAnomalyDetector(
                entropy_threshold=args.dns_entropy_threshold,
                nxdomain_threshold=args.dns_nxdomain_threshold,
            ),
        ],
        cooldown=args.alert_cooldown,
        clock=clock,
        allowlist=allowlist,
    )
    worker = PipelineWorker(
        packet_queue,
        store,
        exporters=exporters,
        detector=detector,
        alert_exporter=alert_exporter,
    )

    sniffer: Any
    if replay_mode:
        sniffer = PcapReplaySniffer(
            pcap_path,
            packet_queue,
            store,
            replay_speed=args.replay_speed,
            preset_key=args.preset or "",
        )
    else:
        sniffer_kwargs: dict = {"bpf_filter": args.filter or None}
        if getattr(args, "engine", "scapy") != "scapy":
            sniffer_kwargs["engine"] = args.engine
        sniffer = Sniffer(
            interface,
            packet_queue,
            store,
            **sniffer_kwargs,
        )

    shutdown = threading.Event()
    keyboard_stop = threading.Event()

    def _request_shutdown(signum, frame):
        shutdown.set()

    signal.signal(signal.SIGINT, _request_shutdown)
    signal.signal(signal.SIGTERM, _request_shutdown)

    worker.start()
    sniffer.start()
    controls = UIControls(store, enable_kill=args.enable_kill)
    keyboard = None
    if not args.no_ui:
        keyboard = KeyboardWatcher(
            keyboard_stop,
            on_key=controls.feed,
            is_prompt_active=lambda: controls.prompt is not None,
        ).start()
    if replay_mode:
        print(f"panopticon: replaying PCAP {pcap_path} (speed={args.replay_speed or 'max'})")
    else:
        print(
            f"panopticon: capturing on {interface}"
            + (f" with BPF filter {args.filter!r}" if args.filter else "")
            + (" — resolving hostnames" if args.resolve_hosts else "")
            + " — Ctrl+C or q to stop"
        )

    reported_worker_errors = 0
    drained = 0

    def run_loop():
        nonlocal reported_worker_errors
        while not shutdown.is_set() and not keyboard_stop.is_set():
            if (
                replay_mode
                and args.no_ui
                and getattr(sniffer, "finished", False)
                and packet_queue.empty()
            ):
                break
            shutdown.wait(0.05 if (replay_mode and args.no_ui) else args.refresh)
            mono_now = clock.now()
            if keyboard_stop.is_set():
                break
            if sniffer.capture_failed:
                reason = sniffer.exception
                message = "capture stopped unexpectedly"
                if reason is not None:
                    message += f" ({reason})"
                print(f"panopticon: {message}.", file=sys.stderr)
                break
            if worker.error_count > reported_worker_errors:
                print(
                    f"panopticon: pipeline error: {worker.last_error}",
                    file=sys.stderr,
                )
                reported_worker_errors = worker.error_count
            store.flush_velocity(mono_now)
            # Use epoch wall-clock for live capture (matches pkt.time) and
            # stream event time for PCAP replay so historical traces are not purged.
            prune_now = store.latest_event_time() if replay_mode else time.time()
            if prune_now is not None:
                store.prune(prune_now)
                worker.prune(prune_now)
            store.pump_hostnames()

    try:
        if args.no_ui:
            run_loop()
        else:
            ui_refresh_per_second = 1.0 / max(args.refresh, 1e-3)
            dashboard = build_dashboard(
                store,
                refresh_per_second=ui_refresh_per_second,
                controls=controls,
                capture_info={"interface": interface, "filter": args.filter},
            )
            with dashboard:
                run_loop()
    except KeyboardInterrupt:
        pass
    finally:
        shutdown.set()
        keyboard_stop.set()
        if keyboard is not None:
            keyboard.stop()
        sniffer.stop()
        sniffer.join(timeout=5)
        worker.stop()
        worker.join()
        drained = worker.drain()
        worker.flush()
        for exporter in exporters:
            try:
                exporter.close()
            except Exception as exc:  # noqa: BLE001
                print(
                    f"panopticon: could not close exporter {type(exporter).__name__}: {exc}",
                    file=sys.stderr,
                )
        try:
            alert_exporter.close()
        except Exception as exc:  # noqa: BLE001
            print(f"panopticon: could not close alert log {alert_path}: {exc}", file=sys.stderr)
        if args.tags_file:
            _save_tags(store, args.tags_file)

    store.flush_velocity(clock.now())
    if args.export_summary:
        _write_summary(args.export_summary, pcap_path or interface, store)

    telemetry = store.snapshot_telemetry()
    print(
        f"panopticon: stopped — {telemetry['total_packets']} packets, "
        f"{telemetry['dropped_packets']} dropped, {drained} drained, "
        f"{telemetry['alerts_total']} alerts, "
        f"exports: {args.export_pcap}, {args.export_csv}, {alert_path}"
    )
    for alert in store.snapshot_alerts():
        print(f"  [{alert.severity}] {alert.kind}: {alert.summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
