"""What people have, as a 64 KiB image with its segments and entries: raw bytes at a load
address, a PRG (with its BASIC ``SYS`` line), a PSID/RSID, a VICE snapshot or a memory dump."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
from cloudchaymber.masks import mask
from vagrant_moses.kernal import sys_addr

from .c64 import DEFAULT_PORT, psid_port
from .model import Extent

__all__ = ["Image", "LoadError", "load", "load_bytes"]

_VSF = b"VICE Snapshot File\x1a"
_VSF_VERSION = b"VICE Version\x1a"
_BASIC_START = 0x0801


class LoadError(ValueError):
    """A file dejennings cannot place in memory."""


@dataclass
class Image:
    """``mem`` uint8 [65536] with the ``segments`` ``[lo, hi)`` loaded, ``entries``
    ``{address: why}``, ``ports`` ``{entry: $01 value}``, the ``kind`` of file read,
    ``extents`` it declares (a BASIC stub) and its ``header`` fields."""

    mem: np.ndarray = field(default_factory=lambda: np.zeros(0x10000, np.uint8))
    segments: list = field(default_factory=list)
    entries: dict = field(default_factory=dict)
    ports: dict = field(default_factory=dict)
    kind: str = "raw"
    extents: list = field(default_factory=list)
    header: dict = field(default_factory=dict)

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
        return mask(self.segments)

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


def _sid(img, data):
    if len(data) < 0x76:
        raise LoadError("short PSID/RSID header")

    def word(k):
        return data[k] << 8 | data[k + 1]

    off, base, init, play = word(6), word(8), word(10), word(12)
    body = data[off:]
    if base == 0:
        if len(body) < 2:
            raise LoadError("PSID data without its load address")
        base, body = body[0] | body[1] << 8, body[2:]
    img.kind = data[:4].decode("latin-1").lower()
    img.header = {
        "load": base,
        "init": init,
        "play": play,
        "songs": word(14),
        "start": word(16),
        "name": data[0x16:0x36].split(b"\0")[0].decode("latin-1"),
        "author": data[0x36:0x56].split(b"\0")[0].decode("latin-1"),
        "released": data[0x56:0x76].split(b"\0")[0].decode("latin-1"),
    }
    img.place(base, body)
    rsid = img.kind == "rsid"
    if base == _BASIC_START and rsid and init == 0:
        _basic(img)
    init = init or base
    img.entry(init, "init", 0x37 if rsid else psid_port(init))
    if play:
        img.entry(play, "play", 0x37 if rsid else psid_port(play))
    _slots(img, base)
    return img


def _slots(img, at, most=16):
    """Entries of the ``JMP abs`` slots at ``at`` (a player's table beside init and play)."""
    loaded = img.loaded()
    for _ in range(most):
        if img.mem[at] != 0x4C or not loaded[at : at + 3].all():
            return
        target = int(img.mem[at + 1]) | int(img.mem[at + 2]) << 8
        if not loaded[target]:
            return
        img.entry(at, "slot", img.ports.get(at, psid_port(at)))
        at += 3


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
        elif name == "MAINCPU" and len(body) >= 10:
            img.header["pc"] = body[8] | body[9] << 8
        at += size
    if not img.segments:
        raise LoadError("no C64MEM module in the snapshot")
    if "pc" in img.header:
        img.entry(img.header["pc"], "pc", img.header.get("port", DEFAULT_PORT) & 0xFF)
    return img


def load_bytes(data, base=None, kind=None):
    """An :class:`Image` of ``data``: ``kind`` ``prg``, ``sid``, ``vsf``, ``dump`` or
    ``raw`` (at ``base``), else sniffed from the bytes."""
    data = bytes(data)
    img = Image()
    if kind is None:
        if data[:4] in (b"PSID", b"RSID"):
            kind = "sid"
        elif data.startswith(_VSF):
            kind = "vsf"
        elif base is not None:
            kind = "raw"
        elif len(data) == 0x10000:
            kind = "dump"
        else:
            kind = "prg"
    if kind == "sid":
        return _sid(img, data)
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
        kind = {".sid": "sid", ".prg": "prg", ".vsf": "vsf"}.get(suffix)
    return load_bytes(data, base, kind)
