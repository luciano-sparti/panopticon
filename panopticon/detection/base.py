"""Detection framework: the detector interface and the engine manager.

``BaseDetector`` is the abstract interface every anomaly detector implements;
``DetectorEngine`` runs each detector synchronously per event, filters
allowlisted sources, dedups / cools down repeated alerts, and pushes
accepted ``AlertEvent`` objects into the shared ``StateStore``.
"""

from __future__ import annotations

import ipaddress
from abc import ABC, abstractmethod
from collections.abc import Hashable, Iterable
from typing import Union

from ..core.clock import Clock
from ..core.event import AlertEvent, PacketEvent
from ..core.store import StateStore

ALERT_COOLDOWN = 30.0
IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class BaseDetector(ABC):
    """Abstract anomaly detector."""

    engine_cooldown: float | None = None

    @abstractmethod
    def process_event(
        self,
        event: PacketEvent,
        now: float,
        raw: bytes | None = None,
    ) -> AlertEvent | None:
        """Inspect one event; return an alert or ``None``."""

    def dedup_key(self, alert: AlertEvent) -> Hashable:
        """Cooldown deduplication key (default: ``(kind, src)``)."""
        return (alert.kind, alert.src)

    def prune(self, now: float) -> int:
        """Drop stale internal state. Returns the number of entries removed."""
        return 0


class DetectorEngine:
    """Runs every registered detector per event and forwards alerts."""

    def __init__(
        self,
        store: StateStore,
        detectors: list[BaseDetector] | None = None,
        cooldown: float = ALERT_COOLDOWN,
        clock: Clock | None = None,
        allowlist: Iterable[str] | None = None,
    ) -> None:
        self._store = store
        self._cooldown = cooldown
        self._clock = clock if clock is not None else Clock()
        self._detectors: list[BaseDetector] = list(detectors or [])
        self._last_alert: dict[Hashable, float] = {}
        self._allowlist: list[IPNetwork] = []
        if allowlist:
            self.set_allowlist(allowlist)

    def set_allowlist(self, entries: Iterable[str]) -> None:
        """Parse IP/CIDR allowlist entries whose source traffic is silenced."""
        nets: list[IPNetwork] = []
        for entry in entries:
            raw = str(entry).strip()
            if not raw or raw.startswith("#"):
                continue
            try:
                nets.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                continue
        self._allowlist = nets

    def is_allowlisted(self, ip: str) -> bool:
        """Return True if ``ip`` belongs to any allowlisted IP/CIDR."""
        if not ip or not self._allowlist:
            return False
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self._allowlist)

    def register(self, detector: BaseDetector) -> None:
        """Add a detector to run on every event."""
        self._detectors.append(detector)

    def detectors(self) -> list[BaseDetector]:
        """Snapshot of the registered detectors."""
        return list(self._detectors)

    def process_event(
        self,
        event: PacketEvent,
        now: float | None = None,
        raw: bytes | None = None,
    ) -> list[AlertEvent]:
        """Run every detector on one event; return all accepted alerts."""
        event_src = getattr(event, "src", "")
        if event_src and self.is_allowlisted(event_src):
            return []
        ts = event.timestamp if now is None else now
        accepted: list[AlertEvent] = []
        for detector in self._detectors:
            alert = detector.process_event(event, ts, raw)
            if alert is None:
                continue
            if self.is_allowlisted(alert.src):
                continue
            if not self._allow(alert, detector, ts):
                continue
            if self._store is not None:
                self._store.add_alert(alert)
            accepted.append(alert)
        return accepted

    def prune(self, now: float | None = None) -> int:
        """Run housekeeping on every detector and the engine dedup map."""
        ts = self._clock.now() if now is None else now
        total = 0
        for detector in self._detectors:
            total += detector.prune(ts)
        stale = [key for key, last in self._last_alert.items() if ts - last > self._cooldown]
        for key in stale:
            del self._last_alert[key]
        return total + len(stale)

    def _allow(self, alert: AlertEvent, detector: BaseDetector, ts: float) -> bool:
        """Apply cooldown dedup using the detector's ``dedup_key``."""
        cooldown = self._cooldown if detector.engine_cooldown is None else detector.engine_cooldown
        if cooldown <= 0:
            return True
        key = detector.dedup_key(alert)
        last = self._last_alert.get(key)
        if last is not None and ts - last < cooldown:
            return False
        self._last_alert[key] = ts
        return True
