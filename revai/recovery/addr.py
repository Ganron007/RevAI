"""Safe address parsing helpers shared across RevAI recovery modules.

Handles Python ints, decimal strings (Ghidra SQL), and `0x`/`0X`-prefixed hex
strings (GoReSym / IDA / cff_detect) without raising ValueError.
"""
from __future__ import annotations

from typing import Any


def parse_addr(addr: Any) -> int | None:
    """Parse an int, decimal string, or hex string into an int address."""
    if addr is None or isinstance(addr, bool):
        return None
    if isinstance(addr, int):
        return addr
    if isinstance(addr, str):
        s = addr.strip()
        if not s:
            return None
        try:
            return int(s, 0)
        except ValueError:
            try:
                return int(s, 16)
            except ValueError:
                return None
    try:
        return int(addr)
    except (TypeError, ValueError):
        return None


def addr_key(addr: Any) -> str:
    """Return a canonical decimal string key for an address (or '' on None)."""
    parsed = parse_addr(addr)
    if parsed is not None:
        return str(parsed)
    return "" if addr is None else str(addr).strip()
