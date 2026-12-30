"""Prove an indirect jump through the stores and memory views on its incoming chain."""

from copy import copy

from deity_informant_6502.isa import ILLEGAL_OPCODES, INDEX_REG
from deity_informant_analysis.vsa import TOP8, bits, is_single, step
from deity_informant_analysis.vsa.resolve import View, unknown


class _Mapped(View):
    def __init__(self, st, tables):
        const = st.loaded & ~tables.written if st.sp.banked else tables.const.copy()
        super().__init__(const, st.m, {})
        self.const[0x100:0x200] = False
        self.invalid = False
        self.st = st
        self.bank = 0
        self.touched = False

    def byte(self, a):
        if not self.st.sp.banked:
            return super().byte(a)
        if a < 2:
            return TOP8
        if a < 0xA000 or 0xC000 <= a < 0xD000:
            return super().byte(a)
        self.touched = True
        value = 0
        for b in bits(self.bank or 255).tolist():
            source = self.st.sp.region(a, b)
            if source == "ram":
                value |= super().byte(a)
            elif source == "io" or self.st.rom_bytes[a] < 0:
                return TOP8
            else:
                value |= 1 << int(self.st.rom_bytes[a])
        return value

    def store(self, addrs, vals):
        if not is_single(addrs):
            self.invalid = True
            return
        super().store(addrs, vals)

    def load(self, addrs):
        if is_single(addrs):
            return super().load(addrs)
        self.touched |= addrs >> 0xA000 != 0
        return TOP8


def incoming(st, tables, target):
    """Unique predecessors up to an entry, call or loop, in execution order."""
    path = [target]
    seen = {target}
    while path[-1] not in tables.entries:
        before = tables.preds.get(path[-1], ())
        if len(before) != 1:
            break
        prev = before[0][0]
        if prev in seen or st.insns[prev].op == 0x20:
            break
        seen.add(prev)
        path.append(prev)
    return path[::-1]


def _replay(path, mem, regs, split):
    st = mem.st
    for k, pc in enumerate(path):
        op = int(st.m[pc])
        mem.bank = st.known.get(pc) or st.bank[pc]
        if op in ILLEGAL_OPCODES or mem.byte(pc) != 1 << op:
            return set(), mem.touched
        index = INDEX_REG.get(st.insns[pc].mode)
        if split and index and regs[index] != TOP8 and not is_single(regs[index]):
            found = set()
            mapped = mem.touched
            for value in bits(regs[index]).tolist():
                state, view = list(regs), copy(mem)
                state[index] = 1 << value
                view.own = False
                targets, used = _replay(path[k:], view, state, False)
                found.update(targets)
                mapped |= used
            return found, mapped
        successors = step(op, pc, regs, mem)
        if mem.invalid:
            return set(), True
        if k + 1 == len(path):
            destinations = successors[0][1]
            return (
                {destinations.bit_length() - 1} if is_single(destinations) else set()
            ), mem.touched
        possible = [r for _, to, r in successors if to >> path[k + 1] & 1]
        if len(possible) != 1:
            return set(), mem.touched
        regs = possible[0]
    return set(), mem.touched


def pointer(st, tables, target):
    """Singleton targets per selector and whether the path uses a banked window."""
    return _replay(incoming(st, tables, target), _Mapped(st, tables), unknown(), True)
