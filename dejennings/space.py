"""Address spaces a listing is keyed by: the C64's, and a 1541's or 1571's as vagrant-moses
names them (``regnames.DRIVES`` registers and job queue, ``roms.DRIVE_ROMS`` placement)."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

import numpy as np
from vagrant_moses import memmap as mm
from vagrant_moses import regnames
from vagrant_moses.kernal import JUMP_TABLE
from vagrant_moses.roms import BASIC_ROUTINES, DRIVE_ROMS, KERNAL_ROUTINES, drive_rom, load_roms

from . import c64

__all__ = ["SPACES", "Space", "space", "verified_roms"]

#: The address spaces :func:`space` knows: the C64 and each drive model.
SPACES = ("c64",) + tuple(sorted(regnames.DRIVES))


def _reg_name(reg, addr):
    name = reg.name if reg.index is None else "%s%d" % (reg.name, reg.index)
    return name if reg.canonical == addr else "%s+$%02X" % (name, addr - reg.canonical)


@dataclass(frozen=True)
class Space:
    """One address space: ``name``, whether a CPU port banks it (``banked``), its ``io``
    window (bool [65536]), ``volatile`` ``[lo, hi)`` ranges, ``rom`` ``[lo, hi)`` ranges
    and the ``vectors`` code installs (``{lo byte: (name, kind)}``)."""

    name: str
    banked: bool
    io: np.ndarray
    volatile: tuple
    rom: tuple
    vectors: dict

    def region(self, addr, bits):
        """``ram``, ``rom``, ``io`` (or the C64's ``basic``/``kernal``/``chargen``) at
        ``addr`` under port ``bits``."""
        if self.banked:
            return c64.region(addr, bits)
        addr &= 0xFFFF
        if self.io[addr]:
            return "io"
        return "rom" if any(lo <= addr < hi for lo, hi in self.rom) else "ram"

    def hardware_name(self, addr, bits):
        """The register, port or vector name of ``addr`` under port ``bits`` (``None`` for
        none)."""
        if self.banked:
            return c64.hardware_name(addr, bits)
        reg = regnames.lookup(addr & 0xFFFF, drive=self.name)
        return None if reg is None else _reg_name(reg, addr & 0xFFFF)

    def rom_name(self, addr):
        """The name of the ROM entry at ``addr``: a KERNAL jump-table entry, then a KERNAL or
        BASIC routine (``None`` if vagrant-moses names none)."""
        return _c64_rom_names().get(addr) if self.banked else None


@lru_cache(maxsize=None)
def _c64_rom_names():
    return {**BASIC_ROUTINES, **KERNAL_ROUTINES, **{a: n for n, a in JUMP_TABLE.items()}}


@lru_cache(maxsize=None)
def space(name="c64"):
    """The :class:`Space` called ``name`` (one of :data:`SPACES`)."""
    if name == "c64":
        return Space(
            "c64", True, c64.io_mask(), tuple(mm.VOLATILE), tuple(mm.ROM_RANGES), c64.VECTORS
        )
    if name not in regnames.DRIVES:
        raise ValueError("no address space %r: one of %s" % (name, ", ".join(SPACES)))
    io = np.zeros(0x10000, bool)
    for dev in regnames.DRIVES[name]:
        if dev.name == "DOS":
            continue
        for m in dev.mirrors:
            io[m.lo : m.hi + 1] = True
    io.flags.writeable = False
    edges = np.flatnonzero(np.diff(np.concatenate(([0], io.astype(np.int8), [0]))))
    volatile = tuple(zip(edges[::2].tolist(), edges[1::2].tolist()))
    rom = DRIVE_ROMS.get("dos" + name)
    roms = ((rom.base, rom.base + rom.size),) if rom is not None else ()
    return Space(name, False, io, volatile, roms, {})


def verified_roms(name="c64", **kwargs):
    """``{base: bytes}`` of space ``name``'s ROMs (the C64's BASIC and KERNAL, a drive's DOS),
    SHA-256 verified by vagrant-moses; ``kwargs`` go to its ``resolve_rom``."""
    if name == "c64":
        return load_roms(("basic", "kernal"), **kwargs)
    spec = DRIVE_ROMS.get("dos" + name)
    if spec is None:
        raise ValueError("no ROM for address space %r" % name)
    return {spec.base: drive_rom(name, **kwargs)}
