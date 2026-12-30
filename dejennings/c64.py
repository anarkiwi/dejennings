"""The C64 as vagrant-moses describes it: what an address means under a CPU port value,
hardware register and KERNAL names, the interrupt vectors and the volatile I/O window."""

from __future__ import annotations

from functools import lru_cache

import numpy as np
from deity_informant_analysis.masks import mask
from vagrant_moses import memmap as mm
from vagrant_moses import regnames
from vagrant_moses.kernal import JUMP_TABLE

__all__ = [
    "DEFAULT_PORT",
    "RAM_PORT",
    "VECTORS",
    "hardware_name",
    "io_mask",
    "kernal_name",
    "region",
    "register_name",
    "regions",
    "symbols",
]

DEFAULT_PORT = mm.BANK_DEFAULT
#: The ``$01`` value under which the CPU reads RAM everywhere.
RAM_PORT = 0x34
_RAM, _BASIC, _KERNAL, _CHARGEN, _IO = range(5)

#: ``{lo byte address: (name, kind)}`` of the vectors code installs to take interrupts.
VECTORS = {
    mm.RAM_IRQ_VECTOR_LO: ("RAM_IRQ_VECTOR", "irq"),
    mm.RAM_BRK_VECTOR_LO: ("RAM_BRK_VECTOR", "brk"),
    mm.RAM_NMI_VECTOR_LO: ("RAM_NMI_VECTOR", "nmi"),
    mm.CPU_NMI_VECTOR: ("CPU_NMI_VECTOR", "nmi"),
    mm.CPU_RESET_VECTOR: ("CPU_RESET_VECTOR", "reset"),
    mm.CPU_IRQ_VECTOR: ("CPU_IRQ_VECTOR", "irq"),
}
_PORT_NAMES = {mm.CPU_DDR: "CPU_DDR", mm.CPU_PORT: "CPU_PORT"}


@lru_cache(maxsize=None)
def regions(bits):
    """The region index (of ``vagrant_moses.memmap.REGIONS``) of each page ``addr >> 12``
    under port ``bits`` (the effective low three bits of ``$01``)."""
    basic, kernal, chargen, io = mm.banking(bits & 7)
    out = np.full(16, _RAM, np.uint8)
    if basic:
        out[0xA:0xC] = _BASIC
    if kernal:
        out[0xE:0x10] = _KERNAL
    out[0xD] = _IO if io else _CHARGEN if chargen else _RAM
    out.flags.writeable = False
    return out


def region(addr, bits):
    """The region name (``vagrant_moses.memmap.REGIONS``) ``addr`` reads from under port
    ``bits``."""
    return mm.REGIONS[regions(bits)[(addr & 0xFFFF) >> 12]]


def io_mask():
    """bool [65536]: the I/O window vagrant-moses treats as volatile (never constant data)."""
    return mask(mm.VOLATILE, size=65536)


@lru_cache(maxsize=None)
def symbols():
    """``{address: name}`` of every hardware register, port, vector and KERNAL entry."""
    out = {a: n for n, a in regnames.symbols().items()}
    out.update(_PORT_NAMES)
    for lo, (name, _) in VECTORS.items():
        out[lo] = name
    return out


@lru_cache(maxsize=None)
def _kernal():
    return {a: n for n, a in JUMP_TABLE.items()}


def kernal_name(addr):
    """The KERNAL jump-table name of ``addr`` (``None`` if vagrant-moses names none)."""
    return _kernal().get(addr)


def register_name(reg, addr):
    """``NAME`` (``NAMEk`` for item ``k`` of a group) of the vagrant-moses register ``reg``
    at ``addr``, ``NAME+$k`` for a mirror; ``None`` for no register."""
    if reg is None:
        return None
    name = reg.name if reg.index is None else "%s%d" % (reg.name, reg.index)
    return name if reg.canonical == addr else "%s+$%02X" % (name, addr - reg.canonical)


def hardware_name(addr, bits):
    """The name ``addr`` has under port ``bits``: a chip register (``NAME`` or ``NAME+$k``
    for a mirror), the CPU port or a vector; ``None`` for anything else."""
    if addr in _PORT_NAMES:
        return _PORT_NAMES[addr]
    kind = mm.REGIONS[regions(bits)[addr >> 12]] if bits is not None else "io"
    if kind == "io" and mm.IO_BASE <= addr <= mm.IO_LAST:
        return register_name(regnames.lookup(addr), addr)
    if addr in VECTORS:
        return VECTORS[addr][0]
    if kind == "kernal" or bits is None:
        return kernal_name(addr)
    return None
