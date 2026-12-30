"""One instruction at a time: :class:`~dejennings.model.Insn` from an image, and the
py65-compatible instruction text jennings' ``Disassembler`` gave."""

from __future__ import annotations

import numpy as np
from deity_informant_analysis.flow.graph import LEN, STOPS, successors
from deity_informant_6502.isa import ILLEGAL_OPCODES, MODE_TOKEN, OPCODES, s8
from jennings.acme import canonical

from .model import Insn

__all__ = [
    "CANONICAL",
    "STOPS",
    "as_image",
    "decode",
    "insn_text",
    "operand_text",
]

CANONICAL = frozenset(
    canonical("6510", [(OPCODES[op][0], MODE_TOKEN[OPCODES[op][1]]) for op in range(256)])
)
_WORD = frozenset(("abs", "absx", "absy", "ind"))
_BYTE = frozenset(("zp", "zpx", "zpy", "indx", "indy"))
_FORMAT = {
    "abs": "%s",
    "absx": "%s,X",
    "absy": "%s,Y",
    "ind": "(%s)",
    "zp": "%s",
    "zpx": "%s,X",
    "zpy": "%s,Y",
    "indx": "(%s,X)",
    "indy": "(%s),Y",
    "rel": "%s",
}
_JMP, _JSR = 0x4C, 0x20


def as_image(mem):
    """``mem`` (bytes, a sequence or an array of up to 65536 bytes) as a fresh uint8 [65536]."""
    out = np.zeros(0x10000, np.uint8)
    src = np.frombuffer(bytes(mem[:0x10000]), np.uint8) if not isinstance(mem, np.ndarray) else mem
    out[: min(src.size, 0x10000)] = src[:0x10000]
    return out


def decode(m, pc, forms=()):
    """The :class:`Insn` at ``pc`` of the uint8 [65536] image ``m``, wrapping at ``$FFFF``."""
    op = int(m[pc])
    mn, md = OPCODES[op]
    size = int(LEN[op])
    lo = int(m[(pc + 1) & 0xFFFF])
    word = lo | int(m[(pc + 2) & 0xFFFF]) << 8
    operand = None if size == 1 else lo if size == 2 else word
    ref = target = None
    if md == "rel":
        ref = target = (pc + 2 + s8(lo)) & 0xFFFF
    elif md in _WORD or md in _BYTE:
        ref = operand
        if op in (_JMP, _JSR):
            target = word
    succ, _, _ = successors(m, pc)
    return Insn(
        pc,
        op,
        mn,
        md,
        size,
        operand,
        ref,
        target,
        tuple(succ),
        tuple(forms),
        op in ILLEGAL_OPCODES,
        op in CANONICAL,
    )


def operand_text(insn, name, upper=True):
    """The operand of ``insn`` as text, ``name(address)`` a label or ``None`` for hex."""
    md = insn.mode
    if md == "impl":
        return ""
    if md == "acc":
        return "A"
    if md == "imm":
        return ("#$%02X" if upper else "#$%02x") % insn.operand
    width = 2 if md in _BYTE else 4
    text = name(insn.ref) if name else None
    if text is None:
        text = "$" + ("%0*X" if upper else "%0*x") % (width, insn.ref)
    return _FORMAT[md] % text


def insn_text(mem, pc, labels=None, upper=False):
    """``(length, text)`` of the instruction at ``pc``, as py65's ``instruction_at`` with
    ``labels`` ``{address: name}`` replacing operands; lower-case hex unless ``upper``."""
    m = mem if isinstance(mem, np.ndarray) and mem.size == 0x10000 else as_image(mem)
    i = decode(m, pc & 0xFFFF)
    opd = operand_text(i, (labels or {}).get, upper)
    return i.size, i.mn + (" " + opd if opd else "")
