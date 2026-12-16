"""The C64 as vagrant-moses describes it: what an address means under a CPU port value,
hardware register and KERNAL names, the interrupt vectors and the volatile I/O window."""

from __future__ import annotations

from functools import lru_cache

import numpy as np
from cloudchaymber.masks import mask
from vagrant_moses import memmap as mm
from vagrant_moses import regnames
from vagrant_moses.cgen import VOLATILE
from vagrant_moses.kernal import JUMP_TABLE

__all__ = [
    "DEFAULT_PORT",
    "REGIONS",
    "VECTORS",
    "hardware_name",
    "io_mask",
    "kernal_name",
    "psid_port",
    "region",
    "regions",
    "symbols",
]

DEFAULT_PORT = mm.BANK_DEFAULT
REGIONS = ("ram", "basic", "kernal", "chargen", "io")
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
    """uint8 [16]: the region index (of :data:`REGIONS`) of each 4 KiB page under port
    ``bits`` (the effective low three bits of ``$01``)."""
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
    """The region name (:data:`REGIONS`) ``addr`` reads from under port ``bits``."""
    return REGIONS[regions(bits)[(addr & 0xFFFF) >> 12]]


def io_mask():
    """bool [65536]: the I/O window vagrant-moses treats as volatile (never constant data)."""
    return mask(VOLATILE)


def psid_port(addr):
    """The ``$01`` value a PSID player sets before calling ``addr`` (PSID v2 spec)."""
    if addr < mm.BASIC_BASE:
        return 0x37
    if addr < mm.IO_BASE:
        return 0x36
    if addr < mm.KERNAL_BASE:
        return 0x34
    return 0x35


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


def hardware_name(addr, bits):
    """The name ``addr`` has under port ``bits``: a chip register (``NAME`` or ``NAME+$k``
    for a mirror), the CPU port or a vector; ``None`` for anything else."""
    if addr in _PORT_NAMES:
        return _PORT_NAMES[addr]
    kind = REGIONS[regions(bits)[addr >> 12]] if bits is not None else "io"
    if kind == "io" and mm.IO_BASE <= addr <= mm.IO_LAST:
        reg = regnames.lookup(addr)
        if reg is None:
            return None
        name = reg.name if reg.index is None else "%s%d" % (reg.name, reg.index)
        return name if reg.canonical == addr else "%s+$%02X" % (name, addr - reg.canonical)
    if addr in VECTORS:
        return VECTORS[addr][0]
    if kind == "kernal" or bits is None:
        return kernal_name(addr)
    return None
