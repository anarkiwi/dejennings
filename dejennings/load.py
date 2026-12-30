"""What people have, as an image of the whole address space with its segments and entries:
raw bytes at a load address, a PRG (with its BASIC ``SYS`` line), a VICE snapshot or a memory
dump. Containers of other formats (a PSID/RSID is jennings-handler's) build an :class:`Image` and
its entries themselves."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from deity_informant_analysis.masks import mask
from vagrant_moses.kernal import sys_addr

from .c64 import DEFAULT_PORT
from .model import Extent

__all__ = ["Image", "LoadError", "load", "load_bytes"]

_VSF = b"VICE Snapshot File\x1a"
_VSF_VERSION = b"VICE Version\x1a"
_BASIC_START = 0x0801
_CLOCK64 = (1, 4)


class LoadError(ValueError):
    """A file dejennings cannot place in memory."""


@dataclass
class Image:
    """``mem`` uint8 [65536] with the ``segments`` ``[lo, hi)`` loaded, ``entries``
    ``{address: why}``, ``ports`` ``{entry: $01 value}``, the ``kind`` of file read,
    ``extents`` it declares (a BASIC stub), its ``header`` fields and the address ``space``
    it is in (``c64``, or a drive model: :data:`dejennings.space.SPACES`)."""

    mem: np.ndarray = field(default_factory=lambda: np.zeros(0x10000, np.uint8))
    segments: list = field(default_factory=list)
    entries: dict = field(default_factory=dict)
    ports: dict = field(default_factory=dict)
    kind: str = "raw"
    extents: list = field(default_factory=list)
    header: dict = field(default_factory=dict)
    space: str = "c64"

    def place(self, lo, data):
        """Copy ``data`` to ``lo``, wrapping at ``$FFFF``, and record its segments."""
        data = np.frombuffer(bytes(data), np.uint8)
        if not data.size:
            return self
        if data.size > 0x10000:
            raise LoadError("%d bytes do not fit in 64 KiB" % data.size)
        self.mem[(lo + np.arange(data.size)) & 0xFFFF] = data
        hi = lo + data.size
        self.segments += [(lo, min(hi, 0x10000))] + ([(0, hi - 0x10000)] if hi > 0x10000 else [])
        return self

    def merged(self):
        """The union of ``segments`` as sorted disjoint ``[lo, hi)``."""
        out = []
        for lo, hi in sorted(self.segments):
            if out and lo <= out[-1][1]:
                out[-1][1] = max(out[-1][1], hi)
            else:
                out.append([lo, hi])
        return [tuple(s) for s in out]

    def loaded(self):
        """bool [65536]: the bytes some segment holds."""
        return mask(self.segments, size=65536)

    def entry(self, addr, why, port=None):
        """Add entry ``addr`` (``why`` names it) taken with ``$01`` = ``port``."""
        self.entries.setdefault(addr & 0xFFFF, why)
        self.ports.setdefault(addr & 0xFFFF, DEFAULT_PORT if port is None else port)
        return self


def _basic(img):
    """Entries and the BASIC stub of a program loaded at ``$0801``."""
    mem = img.mem.tobytes()
    try:
        target = sys_addr(mem, _BASIC_START)
    except ValueError:
        return
    end, line, seen = _BASIC_START, _BASIC_START, set()
    while line not in seen and line + 2 <= 0x10000:
        seen.add(line)
        nxt = mem[line] | mem[line + 1] << 8
        end = line + 2
        if not nxt:
            break
        line = nxt
    img.extents.append(Extent(_BASIC_START, end, 16, "BASIC", "bytes"))
    img.entry(target, "sys")


def _prg(img, data):
    if len(data) < 2:
        raise LoadError("a PRG needs a two-byte load address")
    lo = data[0] | data[1] << 8
    img.kind, img.header = "prg", {"load": lo}
    img.place(lo, data[2:])
    if lo == _BASIC_START:
        _basic(img)
    return img


def _maincpu(img, body, version):
    """The registers of a ``MAINCPU`` module: its clock is 8 bytes from version 1.4 (VICE
    3.10's C64), 4 bytes before."""
    at = 8 if version >= _CLOCK64 else 4
    if len(body) < at + 6:
        raise LoadError("MAINCPU module %d.%d is truncated" % version)
    img.header.update(zip(("a", "x", "y", "sp"), body[at : at + 4]))
    img.header["pc"] = body[at + 4] | body[at + 5] << 8
    if len(body) > at + 6:
        img.header["p"] = body[at + 6]


def _vsf(img, data):
    at = len(_VSF) + 2 + 16
    if data[at : at + len(_VSF_VERSION)] == _VSF_VERSION:
        at += len(_VSF_VERSION) + 8
    img.kind = "vsf"
    while at + 22 <= len(data):
        name = data[at : at + 16].split(b"\0")[0].decode("latin-1")
        size = int.from_bytes(data[at + 18 : at + 22], "little")
        body = data[at + 22 : at + size]
        if size < 22:
            raise LoadError("bad snapshot module %r" % name)
        if name == "C64MEM" and len(body) >= 4 + 0x10000:
            img.place(0, body[4 : 4 + 0x10000])
            img.header["port"] = body[0] | ~body[1] & 7
            img.header["port_data"], img.header["port_dir"] = body[0], body[1]
        elif name == "MAINCPU":
            _maincpu(img, body, (data[at + 16], data[at + 17]))
        at += size
    if not img.segments:
        raise LoadError("no C64MEM module in the snapshot")
    if "pc" in img.header:
        img.entry(img.header["pc"], "pc", img.header.get("port", DEFAULT_PORT) & 0xFF)
    return img


def load_bytes(data, base=None, kind=None):
    """An :class:`Image` of ``data``: ``kind`` ``prg``, ``vsf``, ``dump`` or ``raw`` (at
    ``base``), else sniffed from the bytes."""
    data = bytes(data)
    img = Image()
    if kind is None:
        if data.startswith(_VSF):
            kind = "vsf"
        elif base is not None:
            kind = "raw"
        elif data[:4] in (b"PSID", b"RSID"):
            raise LoadError("a PSID/RSID is read by jennings-handler: jennings-handler dis")
        elif len(data) == 0x10000:
            kind = "dump"
        else:
            kind = "prg"
    if kind == "vsf":
        return _vsf(img, data)
    if kind == "prg":
        return _prg(img, data)
    if kind == "dump":
        img.kind = "dump"
        return img.place(0, data)
    img.kind = "raw"
    return img.place(base or 0, data)


def load(path, base=None, kind=None):
    """:func:`load_bytes` of the file at ``path`` (``PATH@ADDR`` gives a raw load address)."""
    path = str(path)
    if base is None and "@" in path and not Path(path).exists():
        path, _, at = path.rpartition("@")
        base = int(at.lstrip("$").removeprefix("0x"), 16)
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        raise LoadError(str(e)) from e
    if kind is None and base is None:
        suffix = Path(path).suffix.lower()
        kind = {".prg": "prg", ".vsf": "vsf"}.get(suffix)
    return load_bytes(data, base, kind)
