"""Static values stored to the cells dejennings tracks (the CPU port and the interrupt
vectors), by cloudchaymber's value-set step over the straight-line code before each store."""

from __future__ import annotations

from cloudchaymber.isa import is_rmw, is_store
from cloudchaymber.vsa import TOP8, bits, is_single, step, word

__all__ = ["DEPTH", "Memory", "chain", "replay", "stored_values"]

DEPTH = 16
_FLAGS = (8, 9, 10, 11, 13, 14)


class Memory:
    """Memory as a replay sees it: the image byte where ``const``, else any value; stores to
    single addresses are kept in ``stored``."""

    __slots__ = ("const", "m", "stored")

    def __init__(self, const, m):
        self.const, self.m, self.stored = const, m, {}

    def byte(self, a):
        a &= 0xFFFF
        got = self.stored.get(a)
        if got is not None:
            return got
        return 1 << int(self.m[a]) if self.const[a] else TOP8

    def word(self, lo, hi):
        return word(self.byte(lo), self.byte(hi))

    def load(self, addrs):
        return self.byte(addrs.bit_length() - 1) if is_single(addrs) else TOP8

    def store(self, addrs, vals):
        if is_single(addrs):
            self.stored[addrs.bit_length() - 1] = vals
        elif addrs.bit_count() <= 0x100:
            for a in bits(addrs).tolist():
                self.stored[a] = self.byte(a) | vals


def chain(pc, preds, depth=DEPTH):
    """The straight-line instructions ending at ``pc``: back along single predecessors
    (``{pc: [pred]}``), at most ``depth``, first to last."""
    out, seen = [pc], {pc}
    while len(out) < depth:
        ps = preds.get(out[-1], ())
        if len(ps) != 1 or ps[0] in seen:
            break
        out.append(ps[0])
        seen.add(ps[0])
    return out[::-1]


def replay(m, const, path):
    """The :class:`Memory` after running ``path`` (consecutive instruction starts) from an
    unknown state."""
    regs = _unknown()
    mem = Memory(const, m)
    for k, pc in enumerate(path):
        out = step(int(m[pc]), pc, regs, mem)
        if k + 1 == len(path):
            break
        nxt = [r for _, targets, r in out if targets >> path[k + 1] & 1]
        if nxt:
            regs = list(nxt[0])
        else:
            regs = _unknown()
            mem.stored.clear()
    return mem


def _unknown():
    regs = [1] * 16
    regs[0] = regs[1] = regs[2] = TOP8
    regs[3] = 1 << 0xFF
    for f in _FLAGS:
        regs[f] = 3
    return regs


def stored_values(m, const, insns, preds, cells):
    """``{pc: {cell: value set}}`` of each instruction of ``insns`` that stores to one of
    ``cells``: the sets each such store, and those before it on its chain, leave there."""
    out = {}
    for pc, i in insns.items():
        if i.ref not in cells or i.mode not in ("abs", "zp"):
            continue
        if not (is_store(i.op) or is_rmw(i.op)):
            continue
        mem = replay(m, const, chain(pc, preds))
        out[pc] = {a: v for a, v in mem.stored.items() if a in cells}
    return out
