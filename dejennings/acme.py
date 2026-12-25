"""ACME source of a listing that jennings' assembler turns back into the same bytes, and the
round trip that proves it."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np
from cloudchaymber.masks import mask
from jennings.acme import Acme

from .decode import operand_text
from .labels import IDENT
from .load import Image
from .model import note_text
from .render import Namer, _ascii, _plain, branch_wraps, comments

__all__ = ["RoundTripError", "differences", "roundtrip", "source"]

_ZP = frozenset(("zp", "zpx", "zpy", "indx", "indy"))
_ABS = frozenset(("abs", "absx", "absy"))
_INDENT = " " * 8


@dataclass(frozen=True)
class _Syntax:
    byte: str = ".byte"
    suffix: str = ":"
    comment: str = ";"
    constant: str = ""
    logical: str = ""
    end: str = ""
    prefix: str = "dj_"


_ACME = _Syntax("!byte", "", logical="!pseudopc $%04X {", end="}", prefix="")
DIALECTS = {
    "acme": _ACME,
    "64tass": _Syntax(logical=".logical $%04X", end=".here"),
    "ca65": _Syntax(),
    "kickass": _Syntax(comment="//", constant=".const ", logical=".pseudopc $%04X {", end="}"),
}


class RoundTripError(AssertionError):
    """Assembled source differs from the listing's bytes."""


def _bytes(mem, pc, n, syntax):
    return syntax.byte + " " + ",".join("$%02X" % mem[(pc + k) & 0xFFFF] for k in range(n))


def _insn(i, name, syntax):
    """Return None where mnemonic assembly could change the encoding."""
    if syntax is not _ACME and (i.illegal or i.mode in _ABS and i.ref < 256):
        return None
    if not i.canonical or branch_wraps(i):
        return None
    if i.mode in ("impl", "acc"):
        return i.mn.lower()
    named = name(i.ref) if i.ref is not None and i.mode != "imm" else None
    if syntax is not _ACME:
        if i.mode in _ZP:
            named = None
        elif named:
            named = syntax.prefix + named
    opd = operand_text(i, lambda a: named)
    if syntax is DIALECTS["64tass"]:
        opd = opd.replace(",X", ",x").replace(",Y", ",y")
    size = ""
    if syntax is _ACME and named is not None and i.ref < 0x100:
        size = "+1" if i.mode in _ZP else "+2" if i.mode in _ABS or i.mode == "ind" else ""
    return "%s%s %s" % (i.mn.lower(), size, opd)


def _row(lst, row, namer, syntax, notes):
    extra = note_text(lst, row.pc) if notes else []
    code = None
    if row.kind == "insn":
        i = lst.insns[row.pc]
        code = _insn(i, namer(i), syntax)
        if notes:
            extra = comments(lst, i) + extra
        if code is None:
            extra.insert(0, _plain(i))
    elif notes:
        asc = (
            _plain(lst.insns[row.pc])
            if row.kind == "cut"
            else _ascii(lst.mem[row.pc : row.pc + row.n].tolist())
        )
        if asc:
            extra.insert(0, asc)
    line = code or _bytes(lst.mem, row.pc, row.n, syntax)
    return _INDENT + line + ("  " + syntax.comment + " " + "; ".join(extra) if extra else "")


def _blocks(lst, rows, dialect, syntax):
    """Lay out ca65's contiguous CODE segment in physical load order."""
    end = None
    spans = [(lst.origins.get(lo, lo), lo, hi - lo) for lo, hi in lst.spans]
    if syntax is not _ACME:
        spans.sort()
    for org, pc, size in spans:
        if syntax is not _ACME and end is not None and org < end:
            raise ValueError("dialect requires non-overlapping load ranges")
        yield ""
        if dialect == "ca65":
            if end is not None and org > end:
                yield ".res %d, $00" % (org - end)
            yield ".org $%04X" % pc
        else:
            yield "* = $%04X" % org
            if org != pc:
                yield syntax.logical % pc
        yield from rows[pc]
        if org != pc and syntax.end:
            yield syntax.end
        end = org + size


def source(lst, *, cpu="6510", notes=True, dialect="acme"):
    """Source for ACME, 64tass, ca65 or Kick Assembler, with copied code at its run address."""
    if dialect not in DIALECTS:
        raise ValueError(f"unknown source dialect {dialect!r}")
    syntax = DIALECTS[dialect]
    namer = Namer(lst)
    blocks = {lo: [] for lo, _ in lst.spans}
    body, placed, owner = [], set(), {}
    for row in lst.rows:
        if row.pc in blocks:
            body = blocks[row.pc]
        if row.kind == "insn":
            for k in range(1, row.n):
                owner[row.pc + k] = row.pc
        label = lst.labels.get(row.pc)
        if label:
            body.append(syntax.prefix + label + syntax.suffix)
            placed.add(label)
        body.append(_row(lst, row, namer, syntax, notes))
    defs = {}
    for a, name in lst.labels.items():
        if name not in placed:
            defs[name] = _equate(lst, a, owner) if syntax is _ACME else "$%04X" % a
    for base, value in namer.used.items():
        if base not in placed and base not in defs and IDENT.match(base):
            defs[base] = "$%0*X" % (2 if value < 0x100 else 4, value & 0xFFFF)
    head = ["!cpu %s" % cpu] if syntax is _ACME else []
    head.extend(f"{syntax.constant}{syntax.prefix}{n} = {v}" for n, v in sorted(defs.items()))
    return "\n".join([*head, *_blocks(lst, blocks, dialect, syntax)]) + "\n"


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


def differences(got, want, spans=None):
    """``[(address, got, want)]`` of the bytes in ``spans`` (default: all either loads) at which
    two images differ, ``None`` for a byte its image does not load."""
    a, b = got.loaded(), want.loaded()
    at = np.flatnonzero(
        ((a != b) | a & (got.mem != want.mem)) & (True if spans is None else mask(spans))
    )
    return [
        (k, *(int(i.mem[k]) if held[k] else None for i, held in ((got, a), (want, b))))
        for k in at.tolist()
    ]


def roundtrip(lst, text=None, image=None):
    """Assemble ``text`` (default :func:`source` of ``lst``) and raise
    :class:`RoundTripError` at the first byte of a span that differs, a copied span's bytes
    compared at its load address, or, given the :class:`~dejennings.load.Image` listed, at the
    first byte it loads that the listing leaves out or changes; returns the text."""
    text = source(lst) if text is None else text
    got = assemble(text)
    for lo, hi in lst.spans:
        org = lst.origins.get(lo, lo)
        diff = np.flatnonzero(got[org : org + hi - lo] != lst.mem[lo:hi])
        if diff.size:
            k = int(diff[0])
            at = "" if org == lo else " (loaded at $%04X)" % (org + k)
            raise RoundTripError(
                "$%04X%s assembles to $%02X, the image holds $%02X"
                % (lo + k, at, got[org + k], lst.mem[lo + k])
            )
    if image is not None:
        listed = [(lst.load_address(lo), lst.load_address(lo) + hi - lo) for lo, hi in lst.spans]
        lost = differences(Image(got, listed), image, image.segments)
        if lost:
            raise RoundTripError(
                "%d loaded bytes are not listed as the image holds them, the first at $%04X"
                % (len(lost), lost[0][0])
            )
    return text
