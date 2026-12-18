"""Names: symbol files (ACME list, ld65 ``-Ln``, ``name = value``) and the naming hook that
labels addresses a listing references."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Callable

from jennings.image import read_labels

__all__ = ["IDENT", "Labeler", "default_labeler", "read_symbols", "symbol_names"]

IDENT = re.compile(r"(?![AaXxYy]\Z)[A-Za-z_][\w]*\Z")

#: ``name(address, why) -> str | None``, ``why`` the reasons (docs/api.md, *Labels*).
Labeler = Callable[[int, frozenset], "str | None"]

_ENTRY_WHYS = ("init", "play", "sys", "slot", "pc", "stage", "irq", "nmi", "brk", "reset")
_NUMBERED = ("slot", "irq", "nmi", "brk")


def default_labeler(addr, why):
    """``INIT``/``PLAY``/``SYS``/``SLOT_XXXX``/``IRQ_XXXX``... for entries, ``smc_XXXX`` for
    patched operands, ``DXXXX`` for data and ``LXXXX`` for code."""
    for w in _ENTRY_WHYS:
        if w in why:
            return "%s_%04X" % (w.upper(), addr) if w in _NUMBERED else w.upper()
    if "smc" in why:
        return "smc_%04X" % addr
    if "data" in why or "table" in why:
        return "D%04X" % addr
    return "L%04X" % addr


def read_symbols(source):
    """``{address: name}`` of a symbol file (path or text) in ACME list, ld65 ``-Ln`` or
    ``name = $value`` form; the first name of an address wins."""
    text = source
    if isinstance(source, Path) or "\n" not in str(source) and Path(str(source)).exists():
        text = Path(source).read_text(encoding="latin-1")
    return symbol_names(read_labels(text))


def symbol_names(symbols):
    """``{address: name}`` of ``{name: address}``, keeping the first valid identifier."""
    out = {}
    for name, addr in symbols.items():
        if IDENT.match(name):
            out.setdefault(addr & 0xFFFF, name)
    return out
