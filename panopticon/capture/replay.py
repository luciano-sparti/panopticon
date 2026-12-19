"""Offline PCAP / PCAPNG replay sniffer.

Implements the same lifecycle contract as ``Sniffer`` (``start``, ``stop``,
``join``, ``running``, ``capture_failed``, ``exception``) so ``analyzer.main``
can analyze recorded ``.pcap``/``.pcapng`` files through the exact same
pipeline, detectors, exporters, and TUI without root privileges.
"""

from __future__ import annotations

import os
import queue
import threading

from scapy.utils import PcapReader

from .presets import match_preset_event
from .sniffer import handle_packet


class PcapReplaySniffer:
    """Replay packets from a PCAP/PCAPNG file onto the shared pipeline queue."""

    def __init__(
        self,
        pcap_path: str,
        packet_queue: queue.Queue,
        store,
        *,
        replay_speed: float = 0.0,
        preset_key: str = "",
    ) -> None:
        self._pcap_path = pcap_path
        self._packet_queue = packet_queue
        self._store = store
        self._replay_speed = max(float(replay_speed), 0.0)
        self._preset_key = preset_key.strip().lower()
        self._stop_event = threading.Event()
        self._running = False
        self._finished = False
        self._exception: BaseException | None = None
        self._packets_replayed = 0
        self._thread = threading.Thread(
            target=self._run,
            name="panopticon-pcap-replay",
            daemon=True,
        )

    @property
    def interface(self) -> str:
        return f"pcap:{os.path.basename(self._pcap_path)}"

    @property
    def running(self) -> bool:
        return self._running

    @property
    def finished(self) -> bool:
        return self._finished

    @property
    def exception(self) -> BaseException | None:
        return self._exception

    @property
    def capture_failed(self) -> bool:
        return self._exception is not None

    @property
    def packets_replayed(self) -> int:
        return self._packets_replayed

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        self._running = True
        prev_ts: float | None = None
        try:
            with PcapReader(self._pcap_path) as reader:
                for pkt in reader:
                    if self._stop_event.is_set():
                        break
                    pkt_ts = float(getattr(pkt, "time", 0.0) or 0.0)
                    if self._replay_speed > 0.0 and prev_ts is not None and pkt_ts > prev_ts:
                        delay = (pkt_ts - prev_ts) / self._replay_speed
                        if delay > 0 and self._stop_event.wait(min(delay, 5.0)):
                            break
                    prev_ts = pkt_ts

                    if self._preset_key and self._preset_key != "all":
                        from ..core.parser import parse

                        try:
                            ev = parse(pkt)
                        except Exception:  # noqa: BLE001
                            self._store.increment_parse_failure()
                            continue
                        if not match_preset_event(ev, self._preset_key):
                            continue
                        raw = pkt.original or bytes(pkt)
                        try:
                            self._packet_queue.put_nowait((raw, ev))
                        except queue.Full:
                            self._store.increment_queue_drop()
                    else:
                        handle_packet(self._packet_queue, self._store, pkt)
                    self._packets_replayed += 1
        except BaseException as exc:  # noqa: BLE001
            self._exception = exc
        finally:
            self._running = False
            self._finished = True

    def stop(self) -> None:
        self._stop_event.set()

    def join(self, timeout: float | None = None) -> None:
        self._thread.join(timeout)
