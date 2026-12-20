"""A listing as text: one row per instruction or data row, upper-case hex, labels, hardware
names and what descent found as comments."""

from __future__ import annotations

from cloudchaymber.isa import s8

from .space import space
from .decode import operand_text
from .model import Klass, note_text

__all__ = ["Namer", "comments", "row_bytes", "text"]

_NAMED_MODES = frozenset(("abs", "absx", "absy", "ind", "zp", "zpx", "zpy", "indx", "indy"))


class Namer:
    """Operand names of a listing: its labels, then its ``names`` (symbols), then the
    hardware and KERNAL names under the bank at the instruction; ``used`` collects them."""

    def __init__(self, listing, hardware=True):
        self.lst, self.hardware, self.used = listing, hardware, {}

    def __call__(self, insn):
        """``name(address)`` for ``insn``'s operand."""

        def name(a):
            got = self.lst.labels.get(a) or self.lst.names.get(a)
            if got is None and self.hardware and insn.mode in _NAMED_MODES:
                bank = self.lst.bank
                b = None if bank is None or bank[insn.pc] < 0 else int(bank[insn.pc])
                got = space(self.lst.space).hardware_name(a, b)
            if got is not None:
                self.used[got] = a
            return got

        return name


def row_bytes(mem, pc, n):
    """The ``n`` bytes at ``pc`` as upper-case hex pairs."""
    return " ".join("%02X" % mem[(pc + k) & 0xFFFF] for k in range(n))


def _ascii(data):
    if data and all(0x20 <= b < 0x7F for b in data):
        return '"%s"' % bytes(data).decode("latin-1")
    return ""


def comments(lst, insn):
    """What descent knows of ``insn``, as comment phrases."""
    out = []
    if insn.pc in lst.external:
        t, why = lst.external[insn.pc]
        name = space(lst.space).rom_name(t) if why == "rom" else None
        out.append("%s $%04X%s" % (why, t, " " + name if name else ""))
    if insn.pc in lst.resolved:
        out.append("-> " + ",".join("$%04X" % t for t in lst.resolved[insn.pc]))
    vias = sorted(t for t, gs in lst.resolved.items() if insn.pc in gs)
    if vias and not lst.klass[insn.pc] & Klass.EXECUTED:
        out.append("resolved from " + ",".join("$%04X" % t for t in vias))
    if insn.pc in lst.unresolved:
        out.append("unresolved")
    for (b, t), why in sorted(lst.unreachable.items()):
        if b == insn.pc:
            out.append("unreachable $%04X: %s" % (t, why))
    if len(insn.forms) > 1 or insn.forms and insn.forms[0] != insn.op:
        out.append("forms " + ",".join("$%02X" % f for f in insn.forms))
    if insn.pc in lst.bank_unknown:
        out.append("bank unknown")
    for k, (owner, off) in lst.overlaps.items():
        if owner == insn.pc:
            other = lst.insns[k]
            out.append("+%d: %s" % (off, _plain(other)))
    return out


def _plain(insn):
    opd = operand_text(insn, None)
    return insn.mn + (" " + opd if opd else "")


def _data_text(lst, row):
    data = [int(lst.mem[(row.pc + k) & 0xFFFF]) for k in range(row.n)]
    if row.kind == "extent" and lst.extents[row.extent].kind != "bytes" and row.n == 2:
        return ".word $%04X" % (data[0] | data[1] << 8), ""
    return ".byte " + ",".join("$%02X" % b for b in data), _ascii(data)


def text(lst, *, bytes_column=True, comments_column=True):
    """The listing as ``ADDR  BYTES  LABEL: TEXT  ; comments`` rows (jennings' format)."""
    return "".join(line + "\n" for _, line in lines(lst, bytes_column, comments_column))


def lines(lst, bytes_column=True, comments_column=True):
    """Yield each row with its formatted text."""
    namer = Namer(lst)
    for row in lst.rows:
        label = lst.labels.get(row.pc, "")
        hexb = row_bytes(lst.mem, row.pc, row.n) if bytes_column else ""
        notes = []
        if row.kind == "insn":
            i = lst.insns[row.pc]
            opd = operand_text(i, namer(i))
            body = i.mn + (" " + opd if opd else "")
            if comments_column:
                notes = comments(lst, i)
        elif row.kind == "cut":
            body = _data_text(lst, row)[0]
            i = lst.insns[row.pc]
            notes = ["%s continues at $%04X" % (_plain(i), (row.pc + row.n) & 0xFFFF)]
        else:
            body, asc = _data_text(lst, row)
            notes = [asc] if asc and comments_column else []
            if row.kind == "extent" and comments_column and row.pc == lst.extents[row.extent].start:
                notes.insert(0, lst.extents[row.extent].name or lst.extents[row.extent].kind)
        if row.pc in lst.origins and comments_column:
            notes.insert(0, "loaded at $%04X" % lst.origins[row.pc])
        if comments_column:
            notes += note_text(lst, row.pc)
        line = "%04X  %-8s  %-7s%s" % (row.pc, hexb, label + ":" if label else "", body)
        if not bytes_column:
            line = line[:6] + line[16:]
        yield row, line.rstrip() + ("  ; " + "; ".join(notes) if notes else "")


def branch_wraps(insn):
    """Whether a branch's target lies across ``$FFFF`` from the instruction after it."""
    return insn.mode == "rel" and not 0 <= insn.pc + 2 + s8(insn.operand) <= 0xFFFF
