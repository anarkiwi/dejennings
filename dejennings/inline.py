"""Call-site-specific continuations for straight-line 6502 return-frame edits."""

from dataclasses import replace

from cloudchaymber.alu import adc
from cloudchaymber.flow.graph import LEN, return_edges


def continuation(st, call, visible):
    """Interpret the two JSR bytes until RTS or a transfer with both bytes consumed.

    Only use immutable, visible instructions. Require known carry and decimal mode
    for arithmetic. Any unmodelled effect leaves the ordinary continuation intact.
    """
    pc = call.target
    if st.m[pc] not in (0x68, 0xD8, 0x18) or call.forms and call.forms != (call.op,):
        return call
    ret = (call.pc + 2) & 0xFFFF
    stack = [ret >> 8, ret & 255]
    a = carry = decimal = None
    while pc < 0x10000:
        op = int(st.m[pc])
        end = pc + int(LEN[op])
        if end > 0x10000 or any(
            not st.inside[p]
            or st.written[p]
            or not visible(p)
            or set(st.fetches.get(p, ())) - {int(st.m[p])}
            for p in range(pc, end)
        ):
            break
        if op == 0x68 and stack:
            a = stack.pop()
        elif op == 0x48 and a is not None and len(stack) < 2:
            stack.append(a)
        elif op == 0x18:
            carry = 0
        elif op == 0xD8:
            decimal = False
        elif op == 0x69 and None not in (a, carry, decimal):
            a, carry = adc(a, int(st.m[pc + 1]), carry, decimal)
        elif op == 0x85 and st.m[pc + 1] >= 2:
            pass
        elif op == 0x60 and len(stack) == 2:
            site = ((stack[0] << 8 | stack[1]) + 1) & 0xFFFF
            return replace(call, succ=((call.succ[0][0], site),))
        elif op == 0x4C and not stack:
            return replace(call, succ=())
        else:
            break
        pc = end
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
