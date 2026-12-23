"""Call-site-specific continuations for 6502 return-frame edits."""

from copy import copy
from dataclasses import replace

from cloudchaymber.flow.graph import LEN, return_edges
from cloudchaymber.flow.semantics import role
from cloudchaymber.isa import ILLEGAL_OPCODES
from cloudchaymber.vsa import is_single, step
from cloudchaymber.vsa.resolve import unknown

from .values import Memory


class _Unknown(Exception):
    """Insufficient evidence for a call-specific successor."""


def _one(mask):
    if not mask or not is_single(mask):
        raise _Unknown
    return mask.bit_length() - 1


class _Frame(Memory):
    """Private zero-page scratch, a logical stack and per-call read-only payloads."""

    def __init__(self, st, call, visible):
        super().__init__(st.constants, st.m)
        self.st, self.visible = st, visible
        self.frames = [(0xFF, call.pc + 3, call.pc + 3)]
        self.stack = False
        self.scans = set()
        ret = call.pc + 2
        self.stored = {0x1FE: 1 << (ret & 255), 0x1FF: 1 << (ret >> 8)}

    def fork(self):
        branch = copy(self)
        branch.stored = self.stored.copy()
        branch.frames = self.frames.copy()
        branch.scans = self.scans.copy()
        return branch

    def immutable(self, a):
        return (
            self.const[a]
            and not self.st.written[a]
            and self.visible(a)
            and not set(self.st.fetches.get(a, ())) - {int(self.m[a])}
        )

    def byte(self, a):
        if a in self.stored:
            return self.stored[a]
        if a < 0x200 or not self.immutable(a):
            raise _Unknown
        return 1 << int(self.m[a])

    def load(self, addrs):
        a = _one(addrs)
        if 0x100 <= a < 0x200 and not self.stack:
            raise _Unknown
        if a not in self.stored:
            for k in reversed(range(len(self.frames))):
                sp, first, limit = self.frames[k]
                if first <= a <= limit:
                    self.frames[k] = (sp, first, max(limit, a + 1))
                    break
            else:
                raise _Unknown
        return self.byte(a)

    def store(self, addrs, vals):
        a = _one(addrs)
        if not (2 <= a < 256 or self.stack and 0x100 <= a < 0x200):
            raise _Unknown
        self.stored[a] = vals


def _stack(mem, op, pc, sp):
    mem.stack = op in (0x68, 0x48, 0x20, 0x60)
    if op == 0x20:
        if sp < 2 or pc > 0xFFFC:
            raise _Unknown
        mem.frames.append((sp, pc + 3, pc + 3))
    elif op == 0x60:
        if sp != mem.frames[-1][0] - 2:
            raise _Unknown
    elif (op == 0x68 and sp >= mem.frames[-1][0]) or (op == 0x48 and not sp):
        raise _Unknown


def _path(mem, pc, regs, pending, sites, transfers, states):
    """Follow straight-line code and defer alternate edges to the DFS stack."""
    while True:
        op = int(mem.m[pc])
        end = pc + int(LEN[op])
        if (
            pc < 0x200
            or end > 65536
            or op in ILLEGAL_OPCODES
            or any(not mem.st.inside[p] or not mem.immutable(p) for p in range(pc, end))
        ):
            raise _Unknown
        info = role(op)
        if info.ctrl[0] not in ("next", "br", "jmp", "jmpind", "jsr", "rts"):
            raise _Unknown
        if ("SP" in info.reads or "SP" in info.writes) and op not in (0x68, 0x48, 0x20, 0x60):
            raise _Unknown
        if "D" in info.reads and not is_single(regs[11]):
            raise _Unknown
        sp = _one(regs[3])
        _stack(mem, op, pc, sp)
        if len(mem.frames) > 1 and op in (0x4C, 0x6C) and sp == mem.frames[-1][0]:
            raise _Unknown
        if op == 0x4C and sp == 0xFF:
            return
        if op == 0x6C and (sp != 0xFF or mem.m[pc + 2] or mem.m[pc + 1] == 255):
            raise _Unknown
        if info.ctrl[0] in ("br", "jmp", "rts"):
            key = pc, tuple(regs), frozenset(mem.stored.items()), tuple(mem.frames)
            if key in states:
                if states[key]:
                    return
                raise _Unknown
            states[key] = False
            pending.append((None, key, None))
        edges = step(op, pc, regs, mem)
        if not edges:
            raise _Unknown
        for _, targets, values in edges[1:]:
            pending.append((mem.fork(), _one(targets), values))
        _, targets, regs = edges[0]
        site = _one(targets)
        if op == 0x60:
            mem.frames.pop()
            if not mem.frames:
                sites.add(site)
                return
        if op == 0x6C:
            transfers.add((pc, site))
            return
        if site <= pc and info.ctrl[0] == "br":
            scan = pc, tuple(mem.frames)
            if scan in mem.scans:
                raise _Unknown
            if len(edges) > 1:
                mem.scans.add(scan)
        pc = site


def _trace(mem, call):
    """Commit continuations only after every feasible path terminates safely."""
    regs = unknown()
    regs[3] = 1 << 0xFD
    pending = [(mem, call.target, regs)]
    sites, transfers, states = set(), set(), {}
    while pending:
        frame, pc, regs = pending.pop()
        if frame is None:
            states[pc] = True
        else:
            _path(frame, pc, regs, pending, sites, transfers, states)
    for pc, target in transfers:
        mem.st.transfers.setdefault(pc, set()).add(target)
    return replace(call, succ=tuple((call.succ[0][0], site) for site in sorted(sites)))


def continuation(st, call, visible):
    """Follow a callee that edits or consumes the return frame, retaining fallthrough on doubt."""
    op = int(st.m[call.target])
    if call.forms not in ((), (call.op,)) or (
        op not in (0x20, 0x68, 0xD8, 0x18, 0xA0, 0xA2) and role(op).ctrl[0] != "br"
    ):
        return call
    site = slice(call.pc, call.pc + 3)
    if call.pc > 0xFFFC or not st.constants[site].all() or st.written[site].any():
        return call
    try:
        return _trace(_Frame(st, call, visible), call)
    except _Unknown:
        return call


def returns(mem, insns, succ, calls):
    """Supply explicit continuations to graph.return_edges for nonstandard nested calls."""
    changed = {
        p: [t for _, t in i.succ]
        for p, i in insns.items()
        if i.op == 0x20 and [t for _, t in i.succ] != [(p + 3) & 0xFFFF]
    }
    if changed:
        mem = mem.copy()
        mem[list(changed)] = 0xEA
        succ = {**succ, **changed}
    return return_edges(mem, succ, calls)
