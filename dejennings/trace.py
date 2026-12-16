"""Calls run on jennings' 6510 with each instruction printed in dejennings' text, the
listing-side replacement for jennings' ``run --trace``."""

from __future__ import annotations

import sys

import numpy as np
from jennings.devices.mpu6502 import MPU
from jennings.memory import NativeMemory
from tqdm import tqdm

from .decode import insn_text

__all__ = ["call", "regs_text", "run_calls"]


def regs_text(mpu):
    """``A=.. X=.. Y=.. SP=.. P=..`` of ``mpu``."""
    return "A=%02X X=%02X Y=%02X SP=%02X P=%02X" % (mpu.a, mpu.x, mpu.y, mpu.sp, mpu.p)


def call(mpu, pc, regs, budget, names=None, out=None):
    """Call ``pc`` with ``(A, X, Y)`` until its RTS or ``budget`` cycles: ``(cycles,
    returned)``; with ``out`` a list, each instruction's trace line is appended."""
    mpu.x, mpu.y = regs[1], regs[2]
    c0, sp0 = mpu.processorCycles, mpu.sp
    if out is None:
        mpu.run_to_rts(pc, regs[0], budget)
        return mpu.processorCycles - c0, mpu.sp >= sp0
    for b in (0x00, 0x01):
        mpu.memory[0x100 | mpu.sp] = b
        mpu.sp -= 1
    mpu.a, mpu.pc, end = regs[0], pc, c0 + budget + 1
    win = np.zeros(0x10000, np.uint8)
    while mpu.sp < sp0 and mpu.processorCycles < end:
        at = mpu.pc
        for k in range(3):
            win[(at + k) & 0xFFFF] = mpu.memory[(at + k) & 0xFFFF]
        body = insn_text(win, at, names, upper=True)[1]
        mpu.step()
        out.append("  %04X  %-16s %s" % (at, body, regs_text(mpu)))
    return mpu.processorCycles - c0, mpu.sp >= sp0


def run_calls(mem, calls, plays=(), budget=1_000_000, names=None, quiet=False):
    """Trace lines of ``calls`` then ``plays`` (each ``(name, pc, (A, X, Y))``) on a fresh
    6510 over a copy of ``mem``; ``quiet`` keeps only each call's summary."""
    mpu = MPU(memory=NativeMemory(bytes(mem)))
    lines = []
    for name, pc, regs in list(calls) + list(tqdm(plays, file=sys.stderr, disable=None)):
        steps = None if quiet else []
        cycles, ok = call(mpu, pc, regs, budget, names, steps)
        lines += steps or []
        lines.append(
            "%s $%04X  %d cycles%s  %s"
            % (name, pc, cycles, "" if ok else " (budget)", regs_text(mpu))
        )
    return lines
