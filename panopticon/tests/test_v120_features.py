"""Tests for Panopticon v1.2.0 features & bugfixes.

Covers:
- Offline PCAP replay (`PcapReplaySniffer` and `analyzer.main(["--pcap", ...])`)
- Wire-level DNS parser (queries, A/AAAA answers, compression loop guard) & DnsAnomalyDetector
- CIDR threat intel feeds, Longest-Prefix-Match ASN lookup, LRU-bounded geo cache
- ThreatIntelDetector per-target dedup & DetectorEngine IP/CIDR allowlist
- Interactive `/` stream search, sparkline rendering, Host Inspector Geo/Threat display,
  and prompt-safe `q` key handling in KeyboardWatcher
- Structured `--export-summary` JSON output
"""

from __future__ import annotations

import io
import json
import os
import struct
import threading
import time
from pathlib import Path

from rich.console import Console
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from panopticon.analyzer import main
from panopticon.capture.presets import match_preset_event
from panopticon.core.enrichment import GeoEnricher
from panopticon.core.event import PacketEvent
from panopticon.core.parser import _parse_dns, parse
from panopticon.core.store import StateStore
from panopticon.detection import DetectorEngine, DnsAnomalyDetector, ThreatIntelDetector
from panopticon.ui.dashboard import build_dashboard, build_layout
from panopticon.ui.keyboard import KeyboardWatcher
from panopticon.ui.keys import UIControls


def _encode_dns_name(domain: str) -> bytes:
    parts = [p.encode("ascii") for p in domain.strip(".").split(".") if p]
    return b"".join(bytes([len(p)]) + p for p in parts) + b"\x00"


def _build_dns_query(domain: str, qtype: int = 1) -> bytes:
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    return header + _encode_dns_name(domain) + struct.pack(">HH", qtype, 1)


def _build_dns_response(domain: str, ip_v4: str | None = None, rcode: int = 0) -> bytes:
    flags = 0x8180 | (rcode & 0x0F)
    ancount = 1 if ip_v4 else 0
    header = struct.pack(">HHHHHH", 0x1234, flags, 1, ancount, 0, 0)
    qname = _encode_dns_name(domain)
    question = qname + struct.pack(">HH", 1, 1)
    if not ip_v4:
        return header + question
    rdata = bytes(int(octet) for octet in ip_v4.split("."))
    # Answer uses compression pointer 0xC00C back to question name at offset 12
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + rdata
    return header + question + answer


def test_dns_parser_extracts_query_answers_and_guards_loops() -> None:
    resp_bytes = _build_dns_response("api.example.org", ip_v4="93.184.216.34")
    pkt = Ether() / IP(src="8.8.8.8", dst="10.0.0.5") / UDP(sport=53, dport=54321) / Raw(resp_bytes)
    ev = parse(pkt)
    assert ev.dns_query == "api.example.org"
    assert ev.dns_rcode == 0
    assert ev.dns_answers == (("93.184.216.34", "api.example.org"),)
    assert ev.service == "dns"

    # Store records DNS answer IP -> domain mapping
    store = StateStore(self_ips=set())
    store.update(ev)
    store.update(
        PacketEvent(
            timestamp=ev.timestamp + 1.0,
            src="93.184.216.34",
            dst="10.0.0.5",
            proto="tcp",
            sport=443,
            dport=54322,
            size=120,
            service="https",
        )
    )
    assert store.snapshot_talkers()["93.184.216.34"]["name"] == "api.example.org"

    # Compression pointer loop must terminate safely without raising
    loop_payload = struct.pack(">HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    qname, rcode, answers = _parse_dns(loop_payload)
    assert qname == "" and rcode == 0 and answers == ()


def test_dns_anomaly_detector_tunneling_and_nxdomain_burst() -> None:
    store = StateStore(self_ips=set())
    detector = DnsAnomalyDetector(nxdomain_threshold=4, nxdomain_window=10.0)
    engine = DetectorEngine(store, detectors=[detector], cooldown=30.0)

    # High-entropy long subdomain -> dns_tunnel critical alert
    tunnel_domain = "a7f9c2e4b8d1093a6e5f4c8b2d7a9e1c3f6b8a4d2e9c1f7b5a.exfil.evil.test"
    ev_tunnel = PacketEvent(
        timestamp=100.0,
        src="10.0.0.10",
        dst="8.8.8.8",
        proto="udp",
        sport=53000,
        dport=53,
        size=120,
        service="dns",
        dns_query=tunnel_domain,
    )
    alerts = engine.process_event(ev_tunnel)
    assert any(a.kind == "dns_tunnel" and a.severity == "critical" for a in alerts)

    # 4 NXDOMAIN responses for 10.0.0.22 -> dns_nxdomain_burst alert
    burst_alerts = []
    for i in range(4):
        ev_nx = PacketEvent(
            timestamp=200.0 + i,
            src="8.8.8.8",
            dst="10.0.0.22",
            proto="udp",
            sport=53,
            dport=54000 + i,
            size=90,
            service="dns",
            dns_query=f"dga{i}xyz.example.net",
            dns_rcode=3,
        )
        burst_alerts.extend(engine.process_event(ev_nx))
    assert any(a.kind == "dns_nxdomain_burst" and a.src == "10.0.0.22" for a in burst_alerts)


def test_enricher_cidr_threat_lpm_asn_and_lru_cache(tmp_path: Path) -> None:
    asn_file = tmp_path / "custom_asn.json"
    asn_file.write_text(
        json.dumps(
            [
                {
                    "cidr": "3.12.34.0/24",
                    "country_code": "DE",
                    "country_name": "Germany",
                    "asn": "AS65001",
                    "org": "Specific Subsidiary",
                }
            ]
        ),
        encoding="utf-8",
    )
    threat_file = tmp_path / "threats.txt"
    threat_file.write_text("203.0.113.0/24 c2_subnet\n", encoding="utf-8")

    enricher = GeoEnricher(
        custom_asn_db=str(asn_file),
        threat_feed=str(threat_file),
        max_cache_size=2,
    )

    # Custom /24 inside built-in 3.0.0.0/9 AWS range wins via Longest-Prefix Match
    info = enricher.lookup_geo_asn("3.12.34.56")
    assert info is not None
    assert info.asn == "AS65001"
    assert info.country_code == "DE"

    # CIDR threat intel match
    threat = enricher.lookup_threat("203.0.113.42")
    assert threat is not None
    assert threat.is_threat and threat.threat_type == "c2_subnet"

    # LRU cache stays bounded at max_cache_size=2
    enricher.lookup_geo_asn("8.8.8.8")
    enricher.lookup_geo_asn("1.1.1.1")
    enricher.lookup_geo_asn("9.9.9.9")
    assert len(enricher._geo_cache) <= 2


def test_threat_intel_dedups_per_target_and_allowlist_silences_source() -> None:
    enricher = GeoEnricher()
    store = StateStore(self_ips=set(), enricher=enricher)
    engine = DetectorEngine(
        store,
        detectors=[ThreatIntelDetector(enricher=enricher)],
        cooldown=30.0,
        allowlist=["10.0.0.99/32"],
    )

    # Same local host contacting two distinct known C2 IPs must trigger 2 alerts
    a1 = engine.process_event(
        PacketEvent(100.0, "10.0.0.5", "194.26.29.112", "tcp", 50000, 443, 80, "https")
    )
    a2 = engine.process_event(
        PacketEvent(101.0, "10.0.0.5", "45.142.214.24", "tcp", 50001, 443, 80, "https")
    )
    assert len(a1) == 1 and len(a2) == 1

    # Allowlisted scanner/host is silenced
    a3 = engine.process_event(
        PacketEvent(102.0, "10.0.0.99", "194.26.29.112", "tcp", 50002, 443, 80, "https")
    )
    assert a3 == []


def test_pcap_replay_end_to_end_and_summary_export(tmp_path: Path) -> None:
    pcap_in = tmp_path / "sample.pcap"
    tunnel_q = _build_dns_query("9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928.tunnel.bad.test")
    dns_ans = _build_dns_response("cdn.example.com", ip_v4="1.1.1.1")
    packets = [
        Ether() / IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=51000, dport=53) / Raw(tunnel_q),
        Ether() / IP(src="8.8.8.8", dst="10.0.0.5") / UDP(sport=53, dport=51000) / Raw(dns_ans),
        Ether() / IP(src="10.0.0.5", dst="194.26.29.112") / TCP(sport=51001, dport=443, flags="S"),
    ]
    wrpcap(str(pcap_in), packets)

    out_pcap = tmp_path / "out.pcap"
    out_csv = tmp_path / "out.csv"
    out_alerts = tmp_path / "out.alerts.jsonl"
    out_summary = tmp_path / "summary.json"

    rc = main(
        [
            "--pcap",
            str(pcap_in),
            "--no-ui",
            "--config",
            str(tmp_path / "nonexistent.toml"),
            "--export-pcap",
            str(out_pcap),
            "--export-csv",
            str(out_csv),
            "--export-alerts",
            str(out_alerts),
            "--export-summary",
            str(out_summary),
        ]
    )
    assert rc == 0
    assert out_summary.is_file()
    summary = json.loads(out_summary.read_text(encoding="utf-8"))
    assert summary["telemetry"]["total_packets"] == 3
    assert summary["alerts_by_kind"].get("dns_tunnel", 0) >= 1
    assert summary["alerts_by_kind"].get("threat_intel", 0) >= 1


def test_stream_search_sparkline_inspector_and_prompt_safe_quit() -> None:
    store = StateStore(self_ips=set())
    store.update(
        PacketEvent(
            timestamp=1700000000.0,
            src="194.26.29.112",
            dst="10.0.0.5",
            proto="tcp",
            sport=443,
            dport=55000,
            size=512,
            service="https",
            sni="evil.c2.test",
        )
    )
    store.update(
        PacketEvent(
            timestamp=1700000001.0,
            src="8.8.8.8",
            dst="10.0.0.5",
            proto="udp",
            sport=53,
            dport=55001,
            size=96,
            service="dns",
            dns_query="docs.python.org",
        )
    )
    controls = UIControls(store)

    # Interactive `/` search filters stream to DNS packet only
    controls.feed(b"/python\r")
    assert controls.stream_search == "python"
    layout = build_layout(store, controls=controls, sparkline=[(10.0, 1024.0), (20.0, 2048.0)])
    buf = io.StringIO()
    Console(file=buf, force_terminal=False, width=120, height=40).print(layout)
    rendered = buf.getvalue()
    assert "Search: python" in rendered
    assert "8.8.8.8" in rendered

    # Telemetry zoom renders sparkline rows
    controls.feed(b"4")
    buf_tel = io.StringIO()
    Console(file=buf_tel, force_terminal=False, width=120, height=40).print(
        build_layout(store, controls=controls, sparkline=[(10.0, 1024.0), (20.0, 2048.0)])
    )
    tel_rendered = buf_tel.getvalue()
    assert "pp/s history" in tel_rendered
    assert "B/s history" in tel_rendered
    controls.feed(b"0")

    # Esc clears search
    controls.feed(b"\x1b")
    assert controls.stream_search == ""

    # Host inspector surfaces GeoIP/ASN and Threat Intel status
    controls.selected_ip = "194.26.29.112"
    controls.feed(b"\r")
    buf2 = io.StringIO()
    Console(file=buf2, force_terminal=False, width=120).print(
        build_layout(store, controls=controls)
    )
    insp_out = buf2.getvalue()
    assert "Threat Intel" in insp_out
    assert "c2_server" in insp_out

    # Dashboard.render passes sparklines cleanly without crashing
    dash = build_dashboard(store, controls=controls)
    assert dash.render() is not None

    # Typing 'q' while an inline prompt is open must NOT set stop_event!
    controls.inspecting_ip = None
    controls.selected_ip = "8.8.8.8"
    r_fd, w_fd = os.pipe()
    stop_event = threading.Event()
    try:
        with os.fdopen(r_fd, "rb", buffering=0) as r_stream:
            watcher = KeyboardWatcher(
                stop_event,
                stdin=r_stream,
                poll_interval=0.02,
                on_key=controls.feed,
                is_prompt_active=lambda: controls.prompt is not None,
            ).start()
            os.write(w_fd, b"t")
            time.sleep(0.08)
            assert controls.prompt is not None
            os.write(w_fd, b"sql\r")
            time.sleep(0.08)
            assert not stop_event.is_set(), "'q' inside tag prompt must not quit Panopticon"
            assert "sql" in store.tags_for("8.8.8.8")
            # Now outside prompt, 'q' quits cleanly
            os.write(w_fd, b"q")
            assert stop_event.wait(timeout=1.0)
            watcher.stop()
    finally:
        os.close(w_fd)


def test_presets_ipv6_ula_and_suspicious_ports() -> None:
    ula_ev = PacketEvent(1.0, "fd00::1", "fe80::1", "tcp", 443, 50000, 64, "https")
    assert not match_preset_event(ula_ev, "non-lan")

    normal_alt_web = PacketEvent(1.0, "10.0.0.1", "10.0.0.2", "tcp", 54321, 8080, 64, "")
    assert not match_preset_event(normal_alt_web, "suspicious-ports")
    susp_high = PacketEvent(1.0, "10.0.0.1", "10.0.0.2", "tcp", 54321, 31337, 64, "")
    assert match_preset_event(susp_high, "suspicious-ports")
