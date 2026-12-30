"""What analysis adds to a listing's annotations: its patched instructions, what branches test in
words, runs of compares as switches, the registers functions use, constants by name and what
stores set in chip registers (docs/annotations.md, *Derived facts*)."""

from __future__ import annotations

from bisect import bisect_right
from typing import NamedTuple

from deity_informant_6502.isa import mnemonic
from deity_informant_analysis.flow.conditions import Definitions, variable
from deity_informant_analysis.flow.interfaces import interfaces
from deity_informant_analysis.vsa import smc
from vagrant_moses import memmap as mm
from vagrant_moses import regnames
from vagrant_moses.kernal import CALL_REGISTERS

from .c64 import VECTORS
from .document import Known, numbered, ram_runs
from .project import PATCHES

__all__ = ["Findings", "Prose", "analyse", "explain"]

_IO = range(mm.IO_BASE, mm.IO_LAST + 1)
_INTERRUPTS = tuple(a for a, (_, kind) in VECTORS.items() if kind in ("irq", "nmi"))
_ZERO = ("const", 0)
_INFIX = {"+": "+", "-": "−", "&": "&", "|": "|", "^": "^", "<<": "<<", ">>": ">>"}
_RELATION = {"==": "was", "!=": "was not", "<": "was below", ">=": "was"}
_BITS = {0x80: 7, 0x40: 6}
_RETURNED = {
    "C": ("carry set", "carry clear"),
    "Z": ("zero", "non-zero"),
    "N": ("negative", "non-negative"),
    "V": ("overflow set", "overflow clear"),
}
_CARRIED = {"ADC": ("carried", "did not carry"), "SBC": ("did not borrow", "borrowed")}
_ALTERNATIVES = 3
_CASES = 3


class Findings(NamedTuple):
    """The analyses of a listing: ``patches`` ``{table: {pc: patch}}``, the project's with what
    was found, and ``code``, the ``Definitions`` of its instructions."""

    patches: dict
    code: Definitions


def analyse(lst, project, entries=(), *, progress=False):
    """The :class:`Findings` of the listing ``lst`` annotated by ``project``, a program started
    at ``entries``; an instruction they do not lead to is run from any state."""
    code, starts = lst.primary(), lst.starts()
    starts[list(lst.overlaps)] = False
    ram = [range(*run) for run in ram_runs(project, code)] + [_IO]
    chips = ((_IO.start, _IO.stop),)
    found = smc.analyze(
        lst.mem,
        entries,
        code=starts,
        unmapped={pc: chips for pc in code if not any(pc in run for run in ram)},
        stores={},
        widen=True,
        vectors=_INTERRUPTS,
        progress=progress,
    )
    found = smc.patches(found, lst.mem, code)
    given = {
        pc: {reg.upper(): ("load", "abs", a, None) for reg, a in regs.items()}
        for pc, regs in project.register_inputs().items()
    }
    patched = [p.pc + p.offset for p in found]
    code = Definitions(lst.mem, code, patched=patched, jumps=_jumps(project), given=given)
    return Findings(_catalogue(lst, project, found), code)


def _jumps(project):
    """``{patched transfer: targets}`` the project gives."""
    given = project.patches("smc_dispatch").items()
    return {pc: [t["addr"] for t in body["targets"]] for pc, body in given if body["targets"]}


def _catalogue(lst, project, found):
    """The project's patched instructions with the ``found`` patches of opcodes, branches and
    transfers; the opcodes it lists win."""
    out = {table: project.patches(table) for table in PATCHES}
    for p in found:
        insn = lst.insns[p.pc]
        if p.kind not in ("var", "ctrl"):
            continue
        table = "opcode" if p.kind == "var" else "branch" if insn.mode == "rel" else "dispatch"
        entry = out["smc_" + table].setdefault(p.pc, {})
        entry["patch_sources"] = sorted({*entry.get("patch_sources", ()), *p.stores})
        if p.kind == "var" and not entry.get("candidate_opcodes"):
            entry["candidate_opcodes"] = sorted({mnemonic(v) for v in p.values} - {insn.mn})
            entry["inconclusive"] = not entry["candidate_opcodes"]
    return out


def explain(lst, project, names=None, found=None):
    """The :class:`~dejennings.document.Known` of ``lst``: what ``found`` (default
    :func:`analyse`) says of it in the words of ``project``, whose own text wins. ``names``
    replaces the project's."""
    names = project.names() if names is None else names
    patches, code = found or analyse(lst, project)
    insns, enums = lst.primary(), project.value_names()
    blocks = {a: e["name"] for a, e in project.entries.items() if a in insns and "name" in e}
    prose = Prose(names, blocks, enums, lst.spans)
    tests = {pc: code.branch(pc) for pc in code.starts if code.role(pc).ctrl[0] == "br"}
    beside = {pc: prose.test(of[0]) for pc, of in tests.items() if len(of) == 1}
    beside |= {pc: body["condition"] for pc, body in project.table("branch").items()}
    beside |= _writes(insns, code, prose, ram_runs(project, insns))
    targets = Prose(numbered(lst, names, blocks), {}, enums)
    switches = code.switches().items()
    return Known(
        names=names,
        immediates=_immediates(code, enums)
        | {pc: body["name"] for pc, body in project.table("imm").items()},
        above={pc: targets.switch(of) for pc, of in switches if len(of.cases) >= _CASES},
        beside={pc: [text] for pc, text in beside.items() if text},
        facts=_registers(lst, project, insns),
        patches=patches,
    )


def _immediates(code, enums):
    """``{pc: name}`` of the immediates that are one named value of the variables they meet."""
    met = {}
    for c in code.constants():
        if c.variable in enums and c.mask == 0xFF:
            met.setdefault(c.pc, set()).add(enums[c.variable].get(c.value))
    return {pc: name for pc, (name, *more) in met.items() if name and not more}


def _writes(insns, code, prose, ram):
    """``{pc: text}`` of the stores that always write one byte to a chip register."""
    out = {}
    for pc, insn in insns.items():
        slot = code.role(pc).stored
        if slot and insn.mode == "abs" and insn.ref in _IO:
            value = code.value(pc, slot)
            if value[0] == "const" and not any(lo <= pc < hi for lo, hi in ram):
                if said := regnames.describe(insn.ref, value[1]):
                    out[pc] = "; %s := %s" % (prose.place(insn.ref), said)
    return out


def _registers(lst, project, insns):
    """The registers each function takes, returns and clobbers, where that is certain."""
    heads = project.table("function").keys() & insns.keys()
    found = interfaces(lst.mem, insns, heads, jumps=_jumps(project), known=CALL_REGISTERS)
    return {
        a: {
            "inputs": ", ".join(sorted(found[a].inputs)),
            "outputs": ", ".join(sorted(found[a].outputs)),
            "registers_clobbered": ", ".join(sorted(found[a].clobbers)) or "none (preserves A/X/Y)",
        }
        for a in heads
        if found[a].certain
    }


def _parts(expr):
    return [x for x in expr[1:] if isinstance(x, tuple)]


def _counter(expr):
    """The register an expression that depends on its own last value steps."""
    return expr[1] if expr[0] == "reg" else next(filter(None, map(_counter, _parts(expr))), None)


def _complex(expr):
    """Whether ``expr`` has more alternatives than words would help with."""
    if expr[0] == "any" and (_counter(expr) or len(expr) - 1 > _ALTERNATIVES):
        return not _counter(expr)
    return any(map(_complex, _parts(expr)))


class Prose:
    """Words for branch conditions: ``names`` ``{address: name}``, ``blocks`` those that
    name what follows them in ``spans`` too, ``enums`` ``{variable: {value: name}}``."""

    def __init__(self, names, blocks, enums, spans=((0, 0x10000),)):
        self.names, self.blocks, self.enums, self.spans = names, blocks, enums, spans
        self.starts = sorted(blocks)

    def place(self, a):
        """The name of ``a``, else its offset in the block before it, else its address."""
        k = any(lo <= a < hi for lo, hi in self.spans) and bisect_right(self.starts, a)
        if a in self.names or not k:
            return self.names.get(a, "$%04X" % a)
        return "%s_$%X" % (self.blocks[self.starts[k - 1]], a - self.starts[k - 1])

    def switch(self, of):
        """A ``Switch`` as a table of its cases."""
        enum = self.enums.get(of.variable, {})
        rows = [("case " + enum.get(value, "$%02X" % value), to) for value, _, to in of.cases]
        rows.append(("default", of.default))
        head = "─── switch (%s) — %d cases ───" % (self.place(of.variable), len(of.cases))
        return [head, *("    %-27s → %s" % (arm, self.place(to)) for arm, to in rows)]

    def test(self, test):
        """What a ``Condition`` asks, None where words would not help."""
        if (always := test.folded().holds()) is not None:
            return "%s taken" % ("always" if always else "never")
        _, left, relation, right = test.folded()
        if _complex(left) or _complex(right):
            return None
        if right == _ZERO and relation in ("==", "!="):
            return self._zero(left, relation == "!=") + "?"
        value = self.enums.get(variable(left), {}).get(right[1]) if right[0] == "const" else None
        above = " or above" * (relation == ">=")
        words = self.text(left), _RELATION[relation], value or self.text(right)
        return "%s %s %s" % words + above + "?"

    def _zero(self, left, held):
        """A test for zero (``held``: non-zero), a bit or a flag."""
        kind, *args = left
        if kind == "call" and args[1] in _RETURNED:
            return "%s returned %s" % (self._callee(left), _RETURNED[args[1]][not held])
        if kind == "carry" and args[0][0] in _CARRIED:
            return "%s %s" % (self._sum(*args[0]), _CARRIED[args[0][0]][not held])
        if kind == "&" and args[1][0] == "const" and args[1][1] in _BITS:
            of, bit = args[0], _BITS[args[1][1]]
            while of[0] == "<<" and of[2] == ("const", 1) and bit:
                of, bit = of[1], bit - 1
            return "%s had bit %d %s" % (self.text(of), bit, "set" if held else "clear")
        if zero := self.enums.get(variable(left), {}).get(0):
            return "%s was%s %s" % (self.text(left), " not" * held, zero)
        return "%s was %s" % (self.text(left), "non-zero" if held else "zero")

    def _callee(self, expr):
        return "callee" if expr[1] is None else self.place(expr[1])

    def _sum(self, kind, left, right, carry):
        """An addition or subtraction with its carry."""
        sign, neutral = ("+", 0) if kind == "ADC" else ("−", 1)
        words = "%s %s %s" % (self.text(left), sign, self.text(right))
        if carry[0] != "const":
            return words + " with carry"
        return words if carry[1] == neutral else "%s %s 1" % (words, sign)

    def text(self, expr):
        """An expression of the analysis provider's as an operand."""
        kind, *args = expr
        if kind == "const":
            return "$%02X" % args[0]
        if kind == "load":
            mode, a, site = args
            if a is None:
                return "memory through " + self.place(site + 1)
            forms = {"abs": "%s", "zp": "%s", "indy": "(%s),Y", "indx": "(%s,X)"}
            return forms.get(mode, "%s," + mode[-1].upper()) % self.place(a)
        if kind in ("in", "reg", "set"):
            return "carry" if args[0] == "C" else args[0]
        if kind == "call":
            return "%s->%s" % (self._callee(expr), args[1])
        if kind == "pull":
            return "pulled byte"
        if kind == "any":
            return _counter(expr) or "(%s)" % " or ".join(map(self.text, args))
        if kind in _CARRIED:
            return "(%s)" % self._sum(*expr)
        if kind in _INFIX:
            left, right = map(self.text, args)
            if args[1][0] == "const" and kind not in "&|^":
                right = str(args[1][1])
            return "(%s %s %s)" % (left, _INFIX[kind], right)
        return "%s(%s)" % (kind.lower(), ", ".join(map(self.text, args)))
