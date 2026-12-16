"""ACME source of a listing that jennings' assembler turns back into the same bytes, and the
round trip that proves it."""

from __future__ import annotations

import re

import numpy as np
from jennings.acme import Acme

from .decode import operand_text
from .labels import IDENT
from .render import Namer, _ascii, _plain, branch_wraps, comments

__all__ = ["RoundTripError", "roundtrip", "source"]

_ZP = frozenset(("zp", "zpx", "zpy", "indx", "indy"))
_ABS = frozenset(("abs", "absx", "absy"))
_EXPR = re.compile(r"([A-Za-z_]\w*)\+\$([0-9A-F]+)\Z")
_INDENT = " " * 8


class RoundTripError(AssertionError):
    """Assembled source differs from the listing's bytes."""


def _bytes(mem, pc, n):
    return "!byte " + ",".join("$%02X" % mem[(pc + k) & 0xFFFF] for k in range(n))


def _insn(i, name):
    """The ACME text of ``i``, or ``None`` where only ``!byte`` reproduces it."""
    if not i.canonical or branch_wraps(i):
        return None
    if i.mode in ("impl", "acc"):
        return i.mn.lower()
    named = name(i.ref) if i.ref is not None and i.mode != "imm" else None
    opd = operand_text(i, lambda a: named)
    size = ""
    if named is not None and i.ref < 0x100:
        size = "+1" if i.mode in _ZP else "+2" if i.mode in _ABS or i.mode == "ind" else ""
    return "%s%s %s" % (i.mn.lower(), size, opd)


def _value(namer_used, name):
    """The value a used name stands for, its offset taken off a ``NAME+$k`` expression."""
    m = _EXPR.match(name)
    if m:
        return m[1], namer_used[name] - int(m[2], 16)
    return name, namer_used[name]


def source(lst, *, cpu="6510", notes=True):
    """ACME source reproducing the bytes of every span of ``lst``."""
    namer = Namer(lst)
    body, placed, owner = [], set(), {}
    starts = {lo for lo, _ in lst.spans}
    for row in lst.rows:
        if row.pc in starts:
            body += ["", "* = $%04X" % row.pc]
        if row.kind == "insn":
            for k in range(1, row.n):
                owner[row.pc + k] = row.pc
        label = lst.labels.get(row.pc)
        if label:
            body.append(label)
            placed.add(label)
        if row.kind == "insn":
            i = lst.insns[row.pc]
            got = _insn(i, namer(i))
            extra = comments(lst, i) if notes else []
            if got is None:
                got, extra = _bytes(lst.mem, row.pc, row.n), [_plain(i)] + extra
            body.append(_INDENT + got + ("  ; " + "; ".join(extra) if extra else ""))
            continue
        data = [int(lst.mem[(row.pc + k) & 0xFFFF]) for k in range(row.n)]
        asc = _ascii(data) if notes else ""
        if row.kind == "cut" and notes:
            asc = _plain(lst.insns[row.pc])
        body.append(_INDENT + _bytes(lst.mem, row.pc, row.n) + ("  ; " + asc if asc else ""))
    defs = {}
    for a, name in lst.labels.items():
        if name not in placed:
            defs[name] = _equate(lst, a, owner)
    for name in namer.used:
        base, value = _value(namer.used, name)
        if base not in placed and base not in defs and IDENT.match(base):
            defs[base] = "$%0*X" % (2 if value < 0x100 else 4, value & 0xFFFF)
    head = ["!cpu %s" % cpu] + ["%s = %s" % (n, v) for n, v in sorted(defs.items())]
    return "\n".join(head + body) + "\n"


def _equate(lst, a, owner):
    """``owner + k`` for a label inside a labelled instruction row, else its address."""
    o = owner.get(a)
    if o is not None and o in lst.labels:
        return "%s + %d" % (lst.labels[o], a - o)
    return "$%04X" % a


def assemble(text, cpu="6510"):
    """uint8 [65536] of jennings' ACME run over ``text``."""
    a = Acme([("dejennings", text)], cpu=cpu).run()
    return np.frombuffer(bytes(a.mem), np.uint8)


def roundtrip(lst, text=None):
    """Assemble ``text`` (default :func:`source` of ``lst``) and raise
    :class:`RoundTripError` at the first byte of a span that differs; returns the text."""
    text = source(lst) if text is None else text
    got = assemble(text)
    for lo, hi in lst.spans:
        diff = np.flatnonzero(got[lo:hi] != lst.mem[lo:hi])
        if diff.size:
            a = lo + int(diff[0])
            raise RoundTripError(
                "$%04X assembles to $%02X, the image holds $%02X" % (a, got[a], lst.mem[a])
            )
    return text
