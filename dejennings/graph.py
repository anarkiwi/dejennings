"""What leads where in a listing: inbound edges per address, the instructions reachable from
given roots, and the data spans with the names they start at."""

from __future__ import annotations

import numpy as np
from deity_informant_analysis.flow.graph import LEN
from deity_informant_6502.isa import ILLEGAL_OPCODES, OPCODES

from .model import Extent
from .xref import Xref, resolved, xrefs

__all__ = ["callers", "data_spans", "reachable", "successors", "unnamed", "walk"]

_WORD = frozenset(("abs", "absx", "absy", "ind"))
_REL = np.array([mode == "rel" for _, mode in (OPCODES[op] for op in range(256))])
_REFERS = _REL | [OPCODES[op][1] in _WORD and op not in ILLEGAL_OPCODES for op in range(256)]


def _falls(lst):
    for pc, i in lst.insns.items():
        to = i.end & 0xFFFF
        if i.mn != "JMP" and to in lst.insns and any(t == to for _, t in i.succ):
            if (pc, to) not in lst.unreachable:
                yield Xref(pc, "fall", to)


def _apparent(lst):
    """The full address each data byte would refer to, read as a documented opcode whose
    instruction ends inside the listed span."""
    m = lst.mem
    for lo, hi in data_spans(lst):
        limit = min(end for _, end in lst.spans if end >= hi)
        pcs = np.arange(lo, hi)
        pcs = pcs[_REFERS[m[pcs]] & (pcs + LEN[m[pcs]] <= limit)]
        low, high = (m[(pcs + k) & 0xFFFF].astype(np.int64) for k in (1, 2))
        near = pcs + 2 + low.astype(np.int8)
        to = np.where(_REL[m[pcs]], near, low | high << 8) & 0xFFFF
        yield from (Xref(pc, "apparent", a) for pc, a in zip(pcs.tolist(), to.tolist()))


def callers(lst):
    """``{address: [Xref]}`` of everything that leads or refers to each address, both
    ascending: :func:`~dejennings.xref.xrefs`, resolved transfers (``resolved``), the
    instruction that runs on into it (``fall``) and data bytes that read as an instruction
    naming it (``apparent``)."""
    out = {}
    for x in (*xrefs(lst), *resolved(lst), *_falls(lst), *_apparent(lst)):
        out.setdefault(x.addr, []).append(x)
    return {a: sorted(out[a], key=lambda x: (x.pc, x.kind, x.fact)) for a in sorted(out)}


def successors(lst, *, calls=False):
    """``{pc: [next]}`` of :meth:`~dejennings.model.Listing.edges` without the branch sides
    proven unreachable."""
    out = {}
    for pc, to in lst.edges(calls=calls) - lst.unreachable.keys():
        out.setdefault(pc, []).append(to)
    return out


def walk(succ, roots):
    """The set reached from ``roots``, themselves included, over ``{node: [next]}``."""
    stack, seen = list(roots), set()
    while stack:
        node = stack.pop()
        if node not in seen:
            seen.add(node)
            stack.extend(succ.get(node, ()))
    return seen


def reachable(lst, roots):
    """The instruction starts some path of ``lst``'s code edges, calls included, reaches from
    ``roots``."""
    return walk(successors(lst, calls=True), roots) & lst.insns.keys()


def data_spans(lst, names=()):
    """The ``[lo, hi)`` listed as data between instructions, cut at each address of ``names``."""
    starts, runs = {lo for lo, _ in lst.spans}, []
    for row in lst.rows:
        if row.kind in ("data", "extent"):
            if runs and runs[-1][1] == row.pc and row.pc not in starts:
                runs[-1][1] += row.n
            else:
                runs.append([row.pc, row.pc + row.n])
    return [(e.start, e.end) for lo, hi in runs for e in Extent(lo, hi).split(names)]


def unnamed(lst, names):
    """The :func:`data_spans` of ``names`` that start at none of them."""
    return [(lo, hi) for lo, hi in data_spans(lst, names) if lo not in names]
