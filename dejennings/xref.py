"""Cross references: which instruction reads, writes, calls or jumps to which address, with
the chip register an I/O access touches, from the decode and from the oracle's accesses."""

from __future__ import annotations

from dataclasses import dataclass

from deity_informant_6502.isa import is_read, is_rmw, is_store

from .space import space

__all__ = ["Xref", "io_touched", "resolved", "xrefs"]


@dataclass(frozen=True)
class Xref:
    """Instruction ``pc`` refers to ``addr`` as ``kind`` (``call``, ``jump``, ``branch``,
    ``read``, ``write``, ``rmw``, ``pointer``, ``ref``; ``resolved``, ``fall`` and ``apparent``
    from :func:`~dejennings.graph.callers`); ``io`` the register name of an I/O access;
    ``fact`` whether the oracle gives it."""

    pc: int
    kind: str
    addr: int
    io: str | None = None
    fact: bool = False


def _kind(i):
    if i.mode == "rel":
        return "branch"
    if i.mn == "JSR":
        return "call"
    if i.mn == "JMP":
        return "jump" if i.mode == "abs" else "pointer"
    if i.mode in ("indx", "indy"):
        return "pointer"
    for kind, f in (("rmw", is_rmw), ("write", is_store), ("read", is_read)):
        if f(i.op):
            return kind
    return "ref"


def _io(lst, pc, addr):
    sp = space(lst.space)
    if not sp.io[addr]:
        return None
    b = None if lst.bank is None or lst.bank[pc] < 0 else int(lst.bank[pc])
    if sp.banked and b is not None and sp.region(addr, b) != "io":
        return None
    return sp.hardware_name(addr, b) or "IO_%04X" % addr


def xrefs(lst, oracle=None):
    """Every :class:`Xref` of ``lst``'s instructions, then the oracle's accesses
    (``{(pc, store): addresses}``) the decode does not name; ordered by address, then pc."""
    out = set()
    oracle = lst.oracle if oracle is None else oracle
    for pc, i in lst.insns.items():
        if i.ref is None or i.mode == "imm":
            continue
        kind = _kind(i)
        out.add(Xref(pc, kind, i.ref, _io(lst, pc, i.ref) if kind not in ("branch",) else None))
    if oracle is not None:
        for (pc, store), addrs in oracle.accesses.items():
            i = lst.insns.get(pc)
            kind = "write" if store else "read"
            if i is not None and is_rmw(i.op):
                kind = "rmw"
            for a in addrs:
                out.add(Xref(pc, kind, a & 0xFFFF, _io(lst, pc, a & 0xFFFF), True))
    return sorted(out, key=lambda x: (x.addr, x.pc, x.kind, x.fact))


def resolved(lst):
    """The resolved computed transfers of ``lst``, ``fact`` those the run took."""
    observed = lst.oracle.edges if lst.oracle else ()
    return [
        Xref(pc, "resolved", to, fact=(pc, to) in observed)
        for pc, targets in lst.resolved.items()
        for to in targets
    ]


def io_touched(refs):
    """``{register: {kind}}`` of the I/O registers ``refs`` access."""
    out = {}
    for x in refs:
        if x.io is not None:
            out.setdefault(x.io, set()).add(x.kind)
    return out
