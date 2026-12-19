"""DNS anomaly detector (DNS tunneling & NXDOMAIN/DGA bursts).

Inspects wire-parsed DNS metadata on ``PacketEvent`` (``dns_query`` and
``dns_rcode``) to flag:
1. High-entropy / unusually long subdomain labels typical of DNS tunneling
   or covert exfiltration (e.g. iodine, dnscat2, base32/hex payloads).
2. Rapid bursts of NXDOMAIN responses (``rcode == 3``) typical of DGA
   malware callbacks or active DNS brute-force reconnaissance.
"""

from __future__ import annotations

import math
from collections import Counter, deque

from ..core.event import AlertEvent, PacketEvent
from .base import BaseDetector

DNS_RCODE_NXDOMAIN = 3
DEFAULT_LABEL_LENGTH = 48
DEFAULT_QNAME_LENGTH = 120
DEFAULT_ENTROPY_THRESHOLD = 3.5
DEFAULT_NXDOMAIN_THRESHOLD = 15
DEFAULT_NXDOMAIN_WINDOW = 10.0


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class DnsAnomalyDetector(BaseDetector):
    """Detects DNS tunneling (long high-entropy queries) and NXDOMAIN bursts."""

    def __init__(
        self,
        *,
        label_length: int = DEFAULT_LABEL_LENGTH,
        qname_length: int = DEFAULT_QNAME_LENGTH,
        entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
        nxdomain_threshold: int = DEFAULT_NXDOMAIN_THRESHOLD,
        nxdomain_window: float = DEFAULT_NXDOMAIN_WINDOW,
    ) -> None:
        self._label_length = label_length
        self._qname_length = qname_length
        self._entropy_threshold = entropy_threshold
        self._nxdomain_threshold = nxdomain_threshold
        self._nxdomain_window = nxdomain_window
        self._nxdomains: dict[str, deque[float]] = {}

    def process_event(
        self,
        event: PacketEvent,
        now: float,
        raw: bytes | None = None,
    ) -> AlertEvent | None:
        qname = event.dns_query
        if not qname and event.dns_rcode != DNS_RCODE_NXDOMAIN:
            return None

        # 1. DNS Tunneling heuristic (long high-entropy subdomain or query)
        if qname:
            labels = [lbl for lbl in qname.split(".") if lbl]
            longest_label = max(labels, key=len, default="")
            # Compute entropy over the subdomain portion (excluding base 2 labels if >=3 labels)
            sub_part = ".".join(labels[:-2]) if len(labels) >= 3 else longest_label
            ent = shannon_entropy(sub_part or longest_label)
            if (len(longest_label) >= self._label_length or len(qname) >= self._qname_length) and (
                ent >= self._entropy_threshold
            ):
                return AlertEvent(
                    time=now,
                    severity="critical",
                    kind="dns_tunnel",
                    summary=(
                        f"Possible DNS tunneling from {event.src}: "
                        f"len={len(qname)} max_label={len(longest_label)} "
                        f"entropy={ent:.2f} query={qname[:64]}"
                    ),
                    src=event.src,
                    dst=event.dst,
                )

        # 2. NXDOMAIN burst (DGA / subdomain enumeration)
        if event.dns_rcode == DNS_RCODE_NXDOMAIN:
            # In a DNS response (sport=53), the querying client is event.dst
            host = event.dst if event.sport == 53 and event.dst else event.src
            if not host:
                return None
            bucket = self._nxdomains.setdefault(host, deque())
            cutoff = now - self._nxdomain_window
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            bucket.append(now)
            if len(bucket) >= self._nxdomain_threshold:
                return AlertEvent(
                    time=now,
                    severity="warn",
                    kind="dns_nxdomain_burst",
                    summary=(
                        f"DNS NXDOMAIN burst for {host}: {len(bucket)} failed lookups "
                        f"in {self._nxdomain_window:.0f}s (possible DGA or recon)"
                    ),
                    src=host,
                    dst=event.src if host == event.dst else event.dst,
                )
        return None

    def prune(self, now: float) -> int:
        cutoff = now - self._nxdomain_window
        removed = 0
        for host in list(self._nxdomains):
            bucket = self._nxdomains[host]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if not bucket:
                del self._nxdomains[host]
                removed += 1
        return removed
