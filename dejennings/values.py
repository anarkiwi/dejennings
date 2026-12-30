"""Static values stored to the cells dejennings tracks (the CPU port and the interrupt
vectors), by the analysis provider's replay of the straight-line code before each store."""

from __future__ import annotations

from deity_informant_analysis.vsa.resolve import replay
from deity_informant_6502.isa import is_rmw, is_store

__all__ = ["DEPTH", "chain", "stored_values"]

DEPTH = 16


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


def stored_values(m, const, insns, preds, cells):
    """``{pc: {cell: value set}}`` of each instruction of ``insns`` that stores to one of
    ``cells``: the sets each such store, and those before it on its chain, leave there."""
    out = {}
    for pc, i in insns.items():
        if i.ref not in cells or i.mode not in ("abs", "zp"):
            continue
        if not (is_store(i.op) or is_rmw(i.op)):
            continue
        _, view = replay(m, const, chain(pc, preds), keep_code=True)
        out[pc] = {a: v for a, v in view.ov.items() if a in cells}
    return out
