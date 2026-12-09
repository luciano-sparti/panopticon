"""Atheris fuzz target for Panopticon's defensive Scapy packet parser."""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from scapy.layers.l2 import Ether

    from panopticon.core.parser import parse


def _fuzz_one_input(data: bytes) -> None:
    if not data:
        return
    try:
        pkt = Ether(data)
    except Exception:
        return
    parse(pkt)


def main() -> None:
    atheris.Setup(sys.argv, _fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
