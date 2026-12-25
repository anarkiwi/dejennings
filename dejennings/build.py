"""A :class:`~dejennings.model.Listing` from decoded instructions: the primary decode of
overlapping starts, byte classes, labels and the rendered rows."""

from __future__ import annotations

import numpy as np

from .labels import IDENT, default_labeler
from .model import Klass, Listing, Row

__all__ = ["DATA_ROW", "TEXT_ROW", "build", "primaries", "rows"]

DATA_ROW, TEXT_ROW = 8, 32
_PRINTABLE = np.zeros(256, bool)
_PRINTABLE[0x20:0x7F] = True
_CONTROL = frozenset(("JMP", "JSR"))


def _cells(insns):
    """``(pcs, cells, valid)``: int64 [n] starts, int64 [n, 3] their byte addresses wrapped
    at ``$FFFF`` and bool [n, 3] those within each instruction."""
    pcs = np.fromiter(insns, np.int64, len(insns))
    sizes = np.fromiter((i.size for i in insns.values()), np.int64, len(insns))
    cells = (pcs[:, None] + np.arange(3)) & 0xFFFF
    return pcs, cells, np.arange(3) < sizes[:, None]


def primaries(insns, executed):
    """``(primary, overlaps, owner)``: the starts rendered as instructions, executed ones
    first then ascending, each claiming bytes no earlier primary holds; ``{start: (owner,
    k)}`` of the rest (owner -1 where no primary holds the start); owner per byte."""
    pcs, cells, valid = _cells(insns)
    count = np.zeros(0x10000, np.int64)
    np.add.at(count, cells[valid], 1)
    alone = ((count[cells] == 1) | ~valid).all(axis=1)
    owner = np.full(0x10000, -1, np.int64)
    owner[cells[alone][valid[alone]]] = np.repeat(pcs[alone], valid[alone].sum(axis=1))
    primary, rest = pcs[alone].tolist(), []
    for pc in sorted(pcs[~alone].tolist(), key=lambda pc: (pc not in executed, pc)):
        c = (pc + np.arange(insns[pc].size)) & 0xFFFF
        if (owner[c] >= 0).any():
            rest.append(pc)
            continue
        owner[c] = pc
        primary.append(pc)
    overlaps = {}
    for pc in rest:
        o = int(owner[pc])
        overlaps[pc] = (o, (pc - o) & 0xFFFF) if o >= 0 else (-1, 0)
    return sorted(primary), overlaps, owner


def _klass(insns, overlaps, loaded, executed, oracle_executed, written, read, extents):
    k = np.zeros(0x10000, np.uint16)
    k[loaded] |= np.uint16(Klass.LOADED)
    if insns:
        pcs, cells, valid = _cells(insns)
        ops = cells[:, 1:][valid[:, 1:]]
        count = np.zeros(0x10000, np.int64)
        np.add.at(count, cells[valid], 1)
        k[pcs] |= np.uint16(Klass.OPCODE)
        k[ops] |= np.uint16(Klass.OPERAND)
        k[count > 1] |= np.uint16(Klass.OVERLAP)
        forms = np.fromiter((len(i.forms) > 1 for i in insns.values()), bool, len(insns))
        k[pcs[written[pcs] | forms]] |= np.uint16(Klass.SMC_OPCODE)
        k[ops[written[ops]]] |= np.uint16(Klass.SMC_OPERAND)
        if oracle_executed:
            ran = np.zeros(0x10000, bool)
            ran[np.fromiter(executed, np.int64) & 0xFFFF] = True
            k[pcs[~ran[pcs]]] |= np.uint16(Klass.UNRUN)
    for pc in overlaps:
        k[pc] |= np.uint16(Klass.OVERLAP)
    if executed:
        k[np.fromiter(executed, np.int64) & 0xFFFF] |= np.uint16(Klass.EXECUTED)
    code = (k & (Klass.OPCODE | Klass.OPERAND)) != 0
    k[read & ~code] |= np.uint16(Klass.DATA)
    for e in extents:
        cells = np.asarray(e.cells(), np.int64)
        k[cells] |= np.uint16(Klass.TABLE if e.kind in ("code", "rts", "split") else Klass.DATA)
        if e.kind == "vector":
            k[cells] |= np.uint16(Klass.VECTOR)
    return k


def _whys(m, insns, owner, inside, entries, resolved, extents, names):
    why = {}

    def add(a, w):
        why.setdefault(a & 0xFFFF, set()).add(w)

    for a in names:
        add(a, "symbol")
    for a, w in entries.items():
        add(a, w)
    for targets in resolved.values():
        for g in targets:
            add(g, "resolved")
    for i in insns.values():
        if i.target is not None:
            add(i.target, "branch" if i.mode == "rel" else "call" if i.mn == "JSR" else "jump")
        elif i.ref is not None and i.mode not in ("imm",) and i.mn not in _CONTROL:
            r = i.ref
            if inside[r]:
                start = owner[r]
                add(r, "smc" if start >= 0 and start != r else "data")
    for e in extents:
        add(e.start, "table" if e.kind in ("code", "rts", "split") else "data")
        for p in e.pointers(m):
            add(p, "table")
    return {a: frozenset(w) for a, w in why.items() if inside[a]}


def _unique_names(names, whys, inside, labeler, extents, owner, primary_set):
    """``(labels, names)`` with every identifier at one address: the given names of addresses
    outside the spans first, then those inside, then the labels made here, each group
    ascending; a later claim to a name takes ``_XXXX``, its address."""
    used = set()
    ext_names = {e.start: e.name for e in extents if e.name and IDENT.match(e.name)}

    def unique(a, name):
        while name in used and IDENT.match(name):
            name = "%s_%04X" % (name, a)
        used.add(name)
        return name

    given = sorted((a for a in names if names[a]), key=lambda a: (inside[a & 0xFFFF], a))
    names = {a: unique(a, names[a]) for a in given}
    labels = {
        a: names.get(a)
        or unique(a, ext_names.get(a) or labeler(a, whys[a]) or default_labeler(a, whys[a]))
        for a in sorted(whys)
    }
    for a in sorted(labels):
        o = int(owner[a])
        if o >= 0 and o != a and o not in labels and o in primary_set:
            labels[o] = unique(o, labeler(o, frozenset({"code"})) or "L%04X" % o)
    return labels, names


def rows(m, spans, primary, labels, extents):
    """The rows of ``spans``: an instruction at each primary start that ends in its span,
    an extent's rows of its stride, cut at a primary start, else data rows split at labels and
    printable runs."""
    starts = np.zeros(0x10000, bool)
    starts[list(primary)] = True
    sizes = dict(primary)
    ext_at = {}
    for k, e in enumerate(extents):
        for a in range(e.start, e.end, max(1, e.stride if e.kind == "bytes" else 2)):
            ext_at.setdefault(a, k)
    breaks = starts.copy()
    breaks[list(labels)] = True
    breaks[list(ext_at)] = True
    out = []
    for lo, hi in spans:
        a = lo
        while a < hi:
            n = sizes.get(a)
            if n is not None:
                out.append(Row(a, min(n, hi - a), "insn" if a + n <= hi else "cut"))
                a += min(n, hi - a)
                continue
            k = ext_at.get(a)
            if k is not None:
                e = extents[k]
                step = max(1, e.stride if e.kind == "bytes" else 2)
                n = min(step, e.end - a, hi - a)
                n = next((j for j in range(1, n) if starts[a + j]), n)
                out.append(Row(a, n, "extent", k))
                a += n
                continue
            text = bool(_PRINTABLE[m[a]])
            limit = min(hi, a + (TEXT_ROW if text else DATA_ROW))
            b = a + 1
            while b < limit and not breaks[b] and bool(_PRINTABLE[m[b]]) == text:
                b += 1
            out.append(Row(a, b - a, "data"))
            a = b
    return tuple(out)


# pylint: disable-next=too-many-arguments
def build(
    m,
    insns,
    *,
    spans,
    loaded,
    executed=frozenset(),
    oracle=None,
    written=None,
    extents=(),
    entries=None,
    resolved=None,
    names=None,
    labeler=None,
    tables=None,
    marks=None,
    **found,
):
    """The :class:`Listing` of ``insns`` (``{pc: Insn}``) over the memory image ``m``; ``found``
    passes descent's findings through (``facts``, ``unresolved``, ``unreachable``, ...)."""
    insns = dict(sorted(insns.items()))
    entries, resolved, names = dict(entries or {}), dict(resolved or {}), dict(names or {})
    written = np.zeros(0x10000, bool) if written is None else written
    read = oracle.read() if oracle is not None else np.zeros(0x10000, bool)
    ran = bool(oracle is not None and oracle.executed)
    primary, overlaps, owner = primaries(insns, executed)
    klass = _klass(insns, overlaps, loaded, executed, ran, written, read, extents)
    if tables is not None:
        klass[tables] |= np.uint16(Klass.TABLE | Klass.DATA)
    for flag, at in (marks or {}).items():
        if len(at):
            klass[np.asarray(sorted(at), np.int64)] |= np.uint16(flag)
    inside = np.zeros(0x10000, bool)
    for lo, hi in spans:
        inside[lo:hi] = True
    whys = _whys(m, insns, owner, inside, entries, resolved, extents, names)
    labels, names = _unique_names(
        names, whys, inside, labeler or default_labeler, extents, owner, set(primary)
    )
    body = rows(m, spans, {pc: insns[pc].size for pc in primary}, labels, extents)
    return Listing(
        mem=m,
        insns=insns,
        klass=klass,
        labels=labels,
        spans=tuple(spans),
        rows=body,
        extents=tuple(extents),
        overlaps=overlaps,
        entries=entries,
        resolved=resolved,
        names=names,
        fetches=dict(oracle.fetches) if oracle is not None else {},
        oracle=oracle,
        **found,
    )
