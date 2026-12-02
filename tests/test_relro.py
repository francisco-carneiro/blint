"""RELRO parsing must not invent protection for a binary without GNU_RELRO.

A binary linked with ``-Wl,-z,norelro`` has no ``PT_GNU_RELRO`` segment.
LIEF 1.0 and 0.17.4 report that absence as ``None``.  The ``lief_errors``
branch is defensive compatibility and is covered here only by a synthetic
fixture; no supported release was observed producing it in this environment.
Both representations must map to ``relro: "no"``, not ``"partial"``.
"""

from __future__ import annotations

import lief

from blint.lib.binary_common import parse_relro


class _FakeElf:
    """Minimal stand-in for the LIEF object read by ``parse_relro``."""

    def __init__(self, relro_segment):
        self._relro_segment = relro_segment

    def get(self, tag):
        if tag == lief.ELF.Segment.TYPE.GNU_RELRO:
            return self._relro_segment
        return None


def test_missing_relro_segment_is_no() -> None:
    assert parse_relro(_FakeElf(None)) == "no"


def test_relro_error_value_is_no() -> None:
    assert parse_relro(_FakeElf(lief.lief_errors.not_found)) == "no"
