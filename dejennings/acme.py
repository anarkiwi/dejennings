"""ACME source of a listing that jennings' assembler turns back into the same bytes, and the
round trip that proves it."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib import import_module
from typing import Mapping

import numpy as np
from deity_informant_6502.isa import ILLEGAL_OPCODES, OPCODES
from deity_informant_analysis.masks import mask
from jennings.acme import Acme
from jennings.kickass import Kick

from .decode import CANONICAL, operand_text
from .labels import IDENT
from .load import Image
from .model import note_text
from .render import Namer, _ascii, _plain, branch_wraps, comments

__all__ = ["RoundTripError", "differences", "roundtrip", "source"]

_ZP = frozenset(("zp", "zpx", "zpy", "indx", "indy"))
_ABS = frozenset(("abs", "absx", "absy"))
_LONG = {"abs": "zp", "absx": "zpx", "absy": "zpy"}
_SHORT = frozenset(_LONG.values())
_FORMS = frozenset(OPCODES[op] for op in range(256))
_INDENT = " " * 8


def _native(names, absent=()):
    """``{opcode: mnemonic}`` of the undocumented opcodes an assembler encodes back, ``names``
    those it calls otherwise than deity_informant_6502."""
    named = {op: OPCODES[op][0] for op in ILLEGAL_OPCODES if op not in absent}
    return {op: names.get(op, names.get(mn, mn.lower())) for op, mn in named.items()}


_JAMS = {op for op in ILLEGAL_OPCODES if OPCODES[op][0] == "JAM"}
_NOPS = {op for op in ILLEGAL_OPCODES if OPCODES[op][0] == "NOP"} - {0x04, 0x0C, 0x14, 0x1C, 0x80}
_ACME_NATIVE = {op: OPCODES[op][0].lower() for op in CANONICAL}
_TASS_NATIVE = _native({"LXA": "lax"}, _JAMS | _NOPS | {0x2B, 0xEB})
_CA65_NATIVE = _native({"LXA": "lax", "SBX": "axs"}, _JAMS | _NOPS | {0x2B, 0xEB})
_KICK_NATIVE = _native(
    {"LXA": "lax", "SBX": "axs", "ANE": "xaa", "SHA": "ahx", 0x2B: "anc2", 0xEB: "sbc2"},
    _JAMS | _NOPS,
)


@dataclass(frozen=True)
class _Syntax:  # pylint: disable=too-many-instance-attributes
    """How an assembler writes what sources use: ``wide`` and ``narrow`` force the size of an
    operand, ``scope`` and ``virtual`` open and close a named scope and a stretch without
    bytes, ``cycle`` is one arm of a fill's value by position."""

    cpu: str
    native: dict
    wide: str
    narrow: str
    byte: str = ".byte"
    suffix: str = ":"
    comment: str = ";"
    constant: str = ""
    origin: str = "* = $%04X"
    logical: str = ""
    end: str = ""
    prefix: str = "dj_"
    fill: str = ".fill %d, %s"
    cycle: str = ""
    repeat: tuple = ()
    scope: tuple = ()
    member: str = "_"
    virtual: tuple = ()
    text: str = ""
    encoding: Mapping = field(default_factory=dict)


_ACME = _Syntax(
    "!cpu 6510",
    _ACME_NATIVE,
    "%s+2 %s",
    "%s+1 %s",
    byte="!byte",
    suffix="",
    logical="!pseudopc $%04X {",
    end="}",
    prefix="",
    fill="!fill %d, %s",
)
DIALECTS = {
    "acme": _ACME,
    "64tass": _Syntax(
        '.cpu "6502i"',
        _TASS_NATIVE,
        "%s @w %s",
        "%s @b %s",
        logical=".logical $%04X",
        end=".here",
        repeat=(".rept %d", ".endrept"),
        scope=("%s .block", ".bend"),
        member=".",
        virtual=(".virtual $%04X", ".endv"),
    ),
    "ca65": _Syntax(
        '.setcpu "6502X"',
        _CA65_NATIVE,
        "%s a:%s",
        "%s z:%s",
        origin=".org $%04X",
        fill=".res %d, %s",
        repeat=(".repeat %d", ".endrepeat"),
    ),
    "kickass": _Syntax(
        ".cpu _6502",
        _KICK_NATIVE,
        "%s.abs %s",
        "%s.zp %s",
        comment="//",
        constant=".label ",
        origin="        *=$%04X",
        logical=".pseudopc $%04X {",
        end="}",
        cycle="mod(i,%d)==%d ? $%02X : (%s)",
        repeat=(".for (var i=0; i<%d; i++) {", "}"),
        scope=("%s: {", "}"),
        member=".",
        virtual=("        *=$%04X virtual",),
        text='.text "%s"',
        encoding={"none": '.encoding "ascii"', "screen": '.encoding "screencode_upper"'},
    ),
}


class RoundTripError(AssertionError):
    """Assembled source differs from the listing's bytes."""


def _bytes(mem, pc, n, syntax):
    return syntax.byte + " " + ",".join("$%02X" % mem[(pc + k) & 0xFFFF] for k in range(n))


def _insn(i, name, syntax, body=()):
    """The instruction as text with ``name(address)`` for its operand, a zero page label of
    ``body`` forced to its size; ``None`` where the assembler would encode it otherwise."""
    mn = syntax.native.get(i.op) if i.illegal or syntax is _ACME else i.mn.lower()
    if mn is None or branch_wraps(i):
        return None
    if i.mode in ("impl", "acc"):
        return mn
    named = name(i.ref)
    opd = "#" + named if named and i.mode == "imm" else operand_text(i, lambda a: named)
    if syntax is not _ACME:
        opd = opd.replace(",X", ",x").replace(",Y", ",y")
    if i.mode in _ZP and named and (syntax is _ACME or i.mode in _SHORT and i.ref in body):
        return syntax.narrow % (mn, opd)
    word = i.mode in _ABS or i.mode == "ind"
    if (
        word
        and i.ref < 0x100
        and (named if syntax is _ACME else (i.mn, _LONG.get(i.mode)) in _FORMS)
    ):
        return syntax.wide % (mn, opd)
    return "%s %s" % (mn, opd)


def _row(lst, row, name, syntax, notes, body):
    extra = note_text(lst, row.pc) if notes else []
    code = None
    if row.kind == "insn":
        i = lst.insns[row.pc]
        code = _insn(i, name(i), syntax, body)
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
            yield syntax.origin % pc
        else:
            yield syntax.origin % org
            if org != pc:
                yield syntax.logical % pc
        yield from rows[pc]
        if org != pc and syntax.end:
            yield syntax.end
        end = org + size


def source(  # pylint: disable=too-many-arguments,too-many-locals
    lst, *, cpu="6510", notes=True, dialect="acme", prefix=None, project=None, known=None
):
    """Source for ACME, 64tass, ca65 or Kick Assembler, with copied code at its run address and
    ``prefix`` (default the dialect's) ahead of names; with a ``project``
    :func:`~dejennings.document.document` writes it."""
    if dialect not in DIALECTS:
        raise ValueError(f"unknown source dialect {dialect!r}")
    if project is not None:
        return import_module(".document", __package__).document(
            lst, project, dialect=dialect, known=known
        )
    syntax = DIALECTS[dialect]
    prefix, namer = syntax.prefix if prefix is None else prefix, Namer(lst)

    def prefixed(insn):
        name = namer(insn)
        return lambda a: prefix + got if (got := name(a)) else None

    blocks = {lo: [] for lo, _ in lst.spans}
    body, placed, owner, starts = [], set(), {}, {row.pc for row in lst.rows}
    for row in lst.rows:
        if row.pc in blocks:
            body = blocks[row.pc]
        if row.kind == "insn":
            for k in range(1, row.n):
                owner[row.pc + k] = row.pc
        label = lst.labels.get(row.pc)
        if label:
            body.append(prefix + label + syntax.suffix)
            placed.add(label)
        body.append(_row(lst, row, prefixed, syntax, notes, starts))
    defs = {}
    for a, name in lst.labels.items():
        if name not in placed:
            defs[name] = _equate(lst, a, owner) if syntax is _ACME else "$%04X" % a
    for base, value in namer.used.items():
        if base not in placed and base not in defs and IDENT.match(base):
            defs[base] = "$%0*X" % (2 if value < 0x100 else 4, value & 0xFFFF)
    head = ["!cpu %s" % cpu if syntax is _ACME else syntax.cpu]
    head.extend(f"{syntax.constant}{prefix}{n} = {v}" for n, v in sorted(defs.items()))
    return "\n".join([*head, *_blocks(lst, blocks, dialect, syntax)]) + "\n"


def _equate(lst, a, owner):
    """``owner + k`` for a label inside a labelled instruction row, else its address."""
    o = owner.get(a)
    if o is not None and o in lst.labels:
        return "%s + %d" % (lst.labels[o], a - o)
    return "$%04X" % a


def assemble(text, cpu="6510", dialect="acme"):
    """uint8 [65536] of jennings' assembler for ``dialect`` run over ``text``."""
    if dialect == "acme":
        return np.frombuffer(bytes(Acme([("dejennings", text)], cpu=cpu).run().mem), np.uint8)
    if dialect == "kickass":
        start, data = Kick(text, "dejennings").run().image()
        mem = np.zeros(0x10000, np.uint8)
        mem[start : start + len(data)] = np.frombuffer(data, np.uint8)
        return mem
    raise ValueError("jennings does not assemble dejennings' %s source" % dialect)


def differences(got, want, spans=None):
    """``[(address, got, want)]`` of the bytes in ``spans`` (default: all either loads) at which
    two images differ, ``None`` for a byte its image does not load."""
    a, b = got.loaded(), want.loaded()
    at = np.flatnonzero(
        ((a != b) | a & (got.mem != want.mem))
        & (True if spans is None else mask(spans, size=65536))
    )
    return [
        (k, *(int(i.mem[k]) if held[k] else None for i, held in ((got, a), (want, b))))
        for k in at.tolist()
    ]


def roundtrip(lst, text=None, image=None, dialect="acme"):
    """Assemble ``text`` (default :func:`source` of ``lst``), ``"acme"`` or ``"kickass"``, and raise
    :class:`RoundTripError` at the first byte of a span that differs, a copied span's bytes
    compared at its load address, or, given the :class:`~dejennings.load.Image` listed, at the
    first byte it loads that the listing leaves out or changes; returns the text."""
    text = source(lst, dialect=dialect) if text is None else text
    got = assemble(text, dialect=dialect)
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
