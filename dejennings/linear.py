"""Linear sweep: an instruction at every row of a range, as jennings' ``dis`` did."""

from __future__ import annotations

import numpy as np
from deity_informant_analysis.flow.graph import LEN

from .build import build
from .decode import as_image, decode
from .load import Image

__all__ = ["linear", "sweep"]


def sweep(m, lo, hi, starts=None, data=None):
    """The instruction starts of a linear sweep of ``[lo, hi)``: each that ends by ``hi``,
    only at ``starts`` (bool [65536]) when given, never in ``data`` (bool [65536])."""
    out, a = [], lo
    lens = LEN[m]
    while a < hi:
        n = int(lens[a])
        ok = a + n <= hi and (starts is None or starts[a]) and (data is None or not data[a])
        if ok:
            out.append(a)
            a += n
        else:
            a += 1
    return out


def linear(mem, lo=None, hi=None, *, starts=None, data=(), extents=(), names=None, labeler=None):
    """The listing of a sweep of ``[lo, hi)`` (default: an :class:`~dejennings.load.Image`'s
    segments, else the full address space). Ranges in ``data`` and ``extents`` stay data."""
    img = mem if isinstance(mem, Image) else None
    m = img.mem if img is not None else as_image(mem)
    if lo is not None:
        spans = [(lo, 0x10000 if hi is None else hi)]
    elif img is not None and img.segments:
        spans = img.merged()
    else:
        spans = [(0, 0x10000)]
    extents = tuple(extents) + (tuple(img.extents) if img is not None else ())
    skip = np.zeros(0x10000, bool)
    for a, b in data:
        skip[a:b] = True
    for e in extents:
        skip[np.asarray(e.cells(), np.int64)] = True
    mask = None
    if starts is not None:
        mask = np.zeros(0x10000, bool)
        mask[list(starts)] = True
    insns = {}
    for a, b in spans:
        for pc in sweep(m, a, b, mask, skip):
            insns[pc] = decode(m, pc)
    loaded = img.loaded() if img is not None else np.ones(0x10000, bool)
    return build(
        m,
        insns,
        spans=spans,
        loaded=loaded,
        extents=extents,
        entries=dict(img.entries) if img is not None else {},
        names=names,
        labeler=labeler,
    )
