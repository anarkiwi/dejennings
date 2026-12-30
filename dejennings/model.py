"""The data dejennings takes and gives: oracle facts, extents, instructions, byte classes and
the listing (fields in docs/api.md)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from enum import IntFlag
from typing import Mapping

import numpy as np

from .inline import returns as routine_returns

__all__ = ["Copy", "Extent", "Insn", "Klass", "Listing", "Oracle", "Row", "flow_edges"]


class Klass(IntFlag):
    """Byte classes, one ``uint16`` per address of :attr:`Listing.klass`."""

    UNKNOWN = 0
    OPCODE = 1
    OPERAND = 2
    DATA = 4
    SMC_OPCODE = 8
    SMC_OPERAND = 16
    UNRUN = 32
    TABLE = 64
    VECTOR = 128
    OVERLAP = 256
    IO = 512
    ROM = 1024
    EXECUTED = 2048
    LOADED = 4096


def _mask(sets):
    out = np.zeros(0x10000, bool)
    for at in sets:
        if at:
            out[np.fromiter(at, np.int64) & 0xFFFF] = True
    return out


@dataclass(frozen=True)
class Oracle:
    """Run facts as plain data, every field optional: ``executed`` starts, ``edges``
    ``(pc, next)``, ``fetches`` ``{address: values fetched}``, ``accesses``
    ``{(pc, store): addresses}``, dynamic ``entries`` and ``entry_kinds`` ``{pc: kind}`` (``irq``,
    ``nmi``) of them; deity_informant_evidence's shapes, never imported."""

    executed: frozenset = frozenset()
    edges: frozenset = frozenset()
    fetches: Mapping = field(default_factory=dict)
    accesses: Mapping = field(default_factory=dict)
    entries: frozenset = frozenset()
    entry_kinds: Mapping = field(default_factory=dict)

    def written(self):
        """bool [65536]: the bytes any access stores."""
        return _mask(at for (_, store), at in self.accesses.items() if store)

    def read(self):
        """bool [65536]: the bytes any access loads."""
        return _mask(at for (_, store), at in self.accesses.items() if not store)

    def to_json(self):
        """The facts as sorted plain JSON values, empty fields left out: what
        :func:`dejennings.cli.oracle_from_json` reads."""
        out = {
            "executed": sorted(map(int, self.executed)),
            "edges": sorted([int(a), int(b)] for a, b in self.edges),
            "fetches": {str(a): sorted(map(int, self.fetches[a])) for a in sorted(self.fetches)},
            "accesses": [
                [int(pc), bool(store), sorted(map(int, self.accesses[pc, store]))]
                for pc, store in sorted(self.accesses)
            ],
            "entries": sorted(map(int, self.entries)),
            "entry_kinds": {str(a): self.entry_kinds[a] for a in sorted(self.entry_kinds)},
        }
        return {name: values for name, values in out.items() if values}

    def dumps(self, per_line=16):
        """:meth:`to_json` as JSON text with ``per_line`` values a line."""
        parts = []
        for name, values in self.to_json().items():
            items, ends = [json.dumps(v) for v in values], "[]"
            if isinstance(values, dict):
                items = ["%s: %s" % kv for kv in zip(items, map(json.dumps, values.values()))]
                ends = "{}"
            rows = (", ".join(items[k : k + per_line]) for k in range(0, len(items), per_line))
            parts.append('"%s": %s\n%s\n%s' % (name, ends[0], ",\n".join(rows), ends[1]))
        return "{\n" + ",\n".join(parts) + "\n}\n"


@dataclass(frozen=True)
class Extent:
    """A memory object ``[start, end)`` as plain data: ``kind`` ``bytes``, ``words``,
    ``code`` (words that are code pointers), ``rts`` (pointers minus one), ``vector`` or
    ``split`` (low bytes here, high bytes at ``high``); rows of ``stride`` bytes."""

    start: int
    end: int
    stride: int = 1
    name: str | None = None
    kind: str = "bytes"
    high: int | None = None

    def cells(self):
        """The addresses the extent holds."""
        out = list(range(self.start, self.end))
        if self.kind == "split" and self.high is not None:
            out += range(self.high, self.high + self.end - self.start)
        return [a & 0xFFFF for a in out]

    def pointers(self, mem):
        """The code addresses the extent's words name (none for ``bytes`` and ``words``)."""
        if self.kind == "split":
            n = self.end - self.start
            lo = np.asarray(mem[self.start : self.start + n], np.int64)
            hi = np.asarray(mem[self.high : self.high + n], np.int64)
            return ((lo | hi << 8) & 0xFFFF).tolist()
        if self.kind not in ("code", "rts", "vector"):
            return []
        at = np.arange(self.start, self.end - 1, 2)
        words = mem[at].astype(np.int64) | mem[at + 1].astype(np.int64) << 8
        return ((words + (self.kind == "rts")) & 0xFFFF).tolist()

    def split(self, names):
        """The extent cut at each address of ``names`` inside it, between words where it holds
        words; the first piece keeps the name."""
        step = 1 if self.kind in ("bytes", "split") else 2
        cuts = {a for a in names if self.start < a < self.end and not (a - self.start) % step}
        bounds = [self.start, *sorted(cuts), self.end]
        return [
            replace(
                self,
                start=lo,
                end=hi,
                name=self.name if lo == self.start else None,
                high=None if self.high is None else self.high + lo - self.start,
            )
            for lo, hi in zip(bounds, bounds[1:])
        ]


@dataclass(frozen=True)
class Copy:
    """The run copied the load-image bytes ``[src, src+n)`` unchanged to ``[dst, dst+n)``."""

    src: int
    dst: int
    n: int

    def __post_init__(self):
        for a in (self.src, self.dst):
            if self.n < 1 or not 0 <= a <= 0x10000 - self.n:
                raise ValueError("$%X+%d is not a range in 64 KiB" % (a, self.n))


@dataclass(frozen=True)
class Insn:
    """One decoded instruction: deity_informant_6502 ``mode``, ``ref`` the address its operand
    names, ``target`` its static transfer, ``succ`` flow.graph's successors, ``forms`` the
    fetched opcodes, ``canonical`` ACME encodes it back, ``via`` transfers resolved here."""

    pc: int
    op: int
    mn: str
    mode: str
    size: int
    operand: int | None
    ref: int | None
    target: int | None
    succ: tuple = ()
    forms: tuple = ()
    illegal: bool = False
    canonical: bool = True
    via: tuple = ()

    @property
    def end(self):
        """The address after the instruction, unwrapped (may pass ``$FFFF``)."""
        return self.pc + self.size

    def shape(self):
        """``(mnemonic, mode, size)``: the instruction with its operand abstracted."""
        return self.mn, self.mode, self.size


def note_text(lst, pc):
    """``lst``'s notes at ``pc`` as single-line comment phrases."""
    return [" ".join(str(n).split()) for n in lst.notes.get(pc, ())]


_JSR = 0x20


def flow_edges(insns, resolved, sides=True):
    """``{(pc, next)}`` of ``insns``' successors (branch sides only with ``sides``) and of the
    ``resolved`` ``{transfer: targets}``."""
    skip = () if sides else (4, 8)
    out = {(pc, t) for pc, i in insns.items() for k, t in i.succ if k not in skip}
    return out | {(t, g) for t, gs in resolved.items() for g in gs}


@dataclass(frozen=True)
class Row:
    """A rendered row of ``n`` bytes at ``pc``: ``insn``, ``cut`` (an instruction its span
    ends inside), ``data`` or ``extent`` (its index)."""

    pc: int
    n: int
    kind: str
    extent: int | None = None


@dataclass(frozen=True)
class Listing:  # pylint: disable=too-many-instance-attributes
    """A disassembly of the memory image ``mem``: instructions, byte classes, labels, rows and
    what descent found (entries, resolutions, unresolved transfers, unreachable sides, external
    transfers, banks, installed vectors); each field in docs/api.md."""

    mem: np.ndarray
    insns: Mapping
    klass: np.ndarray
    labels: Mapping
    spans: tuple
    rows: tuple
    extents: tuple = ()
    overlaps: Mapping = field(default_factory=dict)
    entries: Mapping = field(default_factory=dict)
    resolved: Mapping = field(default_factory=dict)
    facts: frozenset = frozenset()
    unresolved: tuple = ()
    unreachable: Mapping = field(default_factory=dict)
    external: Mapping = field(default_factory=dict)
    bank: np.ndarray | None = None
    bank_unknown: tuple = ()
    vectors: Mapping = field(default_factory=dict)
    names: Mapping = field(default_factory=dict)
    fetches: Mapping = field(default_factory=dict)
    space: str = "c64"
    rom: Mapping = field(default_factory=dict)
    oracle: Oracle | None = None
    notes: Mapping = field(default_factory=dict)
    origins: Mapping = field(default_factory=dict)
    unplaced: tuple = ()

    def starts(self):
        """bool [65536]: every decoded instruction start."""
        out = np.zeros(0x10000, bool)
        out[list(self.insns)] = True
        return out

    def primary(self):
        """``{pc: Insn}`` of the rendered instructions (overlapping starts left out)."""
        return {pc: i for pc, i in self.insns.items() if pc not in self.overlaps}

    def code_bytes(self):
        """bool [65536]: the bytes of every decoded instruction, sized by each fetched form."""
        # pylint: disable-next=import-outside-toplevel
        from deity_informant_analysis.flow.graph import instruction_bytes

        return instruction_bytes(self.mem, self.starts(), dict(self.fetches))

    def edges(self, *, calls=False, returns=False):
        """``{(pc, next)}``: static successors and resolved computed transfers; with ``calls``
        each ``JSR`` to its target, with ``returns`` each ``RTS`` to its callers' return sites."""
        out = flow_edges(self.insns, self.resolved)
        jsrs = {
            pc: i.target for pc, i in self.insns.items() if i.op == _JSR and i.target is not None
        }
        if calls:
            out |= set(jsrs.items())
        if returns:
            sites = {}
            for pc, t in jsrs.items():
                sites.setdefault(t, set()).update(q for _, q in self.insns[pc].succ)
            rets = routine_returns(self.mem, self.insns, self._routine_succ(), sites)
            out |= {(r, s) for r, ss in rets.items() for s in ss}
        return out

    def exits(self, entry):
        """The sorted ``RTS`` pcs reached from ``entry`` without entering a callee."""
        return sorted(routine_returns(self.mem, self.insns, self._routine_succ(), {entry: {entry}}))

    def _routine_succ(self):
        succ = {pc: [t for _, t in i.succ] for pc, i in self.insns.items()}
        for t, gs in self.resolved.items():
            succ.setdefault(t, []).extend(gs)
        return succ

    def load_address(self, addr):
        """Where the byte listed at ``addr`` was loaded: ``addr`` outside a copied span."""
        for lo, hi in self.spans:
            if lo <= addr < hi:
                return addr - lo + self.origins.get(lo, lo)
        return addr

    def line_of(self, pc):
        """The 1-based row of the instruction at ``pc`` (``None`` if it is not a row)."""
        return self._lines().get(pc)

    def _lines(self):
        cache = self.__dict__.get("_line_cache")
        if cache is None:
            cache = {r.pc: k + 1 for k, r in enumerate(self.rows) if r.kind == "insn"}
            object.__setattr__(self, "_line_cache", cache)
        return cache

    def lines(self):
        """int64 [n, 2] of ``(row, pc)`` per instruction row."""
        return np.array(sorted((k, a) for a, k in self._lines().items()), np.int64).reshape(-1, 2)

    def counts(self):
        """``{class name: bytes}`` over the rendered spans."""
        inside = np.zeros(0x10000, bool)
        for lo, hi in self.spans:
            inside[lo:hi] = True
        k = self.klass[inside]
        out = {"bytes": int(inside.sum())}
        for c in Klass:
            if c:
                out[c.name.lower()] = int(((k & c) != 0).sum())
        out["unknown"] = int((k & (Klass.OPCODE | Klass.OPERAND | Klass.DATA) == 0).sum())
        return out
