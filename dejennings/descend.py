"""Recursive descent from entries and oracle facts, on the analysis provider's per-instruction flow,
computed-transfer resolution and unreachable branch sides, following the CPU port's banking."""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from deity_informant_6502.isa import ILLEGAL_OPCODES, is_rmw, is_store
from deity_informant_analysis.flow.graph import LEN
from deity_informant_analysis.frontier import unreachable
from deity_informant_analysis.vsa import FALLTHRU, TAKEN, bits
from deity_informant_analysis.vsa.resolve import Tables
from tqdm import tqdm

from . import c64
from .build import build
from .copies import run_view
from .decode import as_image, decode
from .indirect import pointer
from .inline import continuation, returns
from .load import Image
from .model import Klass, Oracle, flow_edges
from .space import space as space_of
from .values import stored_values

__all__ = ["descend", "rom_listing", "rom_starts"]

_JSR, _JMP_IND, _RTS, _RTI, _BRK = 0x20, 0x6C, 0x60, 0x40, 0x00
_GARBAGE = ILLEGAL_OPCODES | {_BRK}
_PORT_CELLS = frozenset((0x00, 0x01))
_ALL_BITS = 0xFF


@dataclass
class _State:  # pylint: disable=too-many-instance-attributes
    m: np.ndarray
    inside: np.ndarray
    constants: np.ndarray
    executed: frozenset
    fetches: dict
    written: np.ndarray
    follow_rom: bool
    sp: object
    pruned: set = field(default_factory=set)
    known: dict = field(default_factory=dict)
    insns: dict = field(default_factory=dict)
    bank: dict = field(default_factory=dict)
    external: dict = field(default_factory=dict)
    unknown: set = field(default_factory=set)
    rom: frozenset = frozenset()
    transfers: dict = field(default_factory=dict)
    rom_bytes: np.ndarray | None = None
    loaded: np.ndarray | None = None


def _forms(st, pc):
    got = st.fetches.get(pc)
    return tuple(sorted(set(got))) if got else ()


def _decode(st, pc):
    """The instruction at ``pc``, its successors the union over every fetched opcode form."""
    forms = _forms(st, pc)
    i = decode(st.m, pc, forms)
    if len(forms) > 1 or forms and forms[0] != i.op:
        succ, save = set(i.succ), int(st.m[pc])
        for op in forms:
            st.m[pc] = op
            succ |= set(decode(st.m, pc).succ)
        st.m[pc] = save
        i = type(i)(**{**i.__dict__, "succ": tuple(sorted(succ))})
    return i


def _patched(i, written):
    """Whether ``i`` is a transfer some of whose operand bytes are ``written``."""
    if i.target is None or i.mode == "ind":
        return False
    cells = [(i.pc + k) & 0xFFFF for k in range(1, i.size)]
    return bool(written[cells].any())


def _where(sp, addr, mask):
    """``ram``, ``rom``, ``io`` or ``mixed``: what ``addr`` reads in space ``sp`` under the
    port bit set ``mask`` (a bitmask over the eight low-bit values)."""
    if not sp.banked:
        return sp.region(addr, 0)
    if addr < 0xA000 or 0xC000 <= addr < 0xD000 or not mask:
        return "ram"
    kinds = {sp.region(addr, b) for b in bits(mask).tolist()}
    kinds = {"rom" if k in ("basic", "kernal", "chargen") else k for k in kinds}
    return kinds.pop() if len(kinds) == 1 else "mixed"


def _walk(st, roots, progress=None):
    """Decode from ``roots`` (``[(pc, port bit set)]``), recording each start's bank."""
    todo = list(roots)
    while todo:
        pc, mask = todo.pop()
        pc &= 0xFFFF
        if pc in st.insns:
            old = st.bank.get(pc, 0)
            if mask & ~old:
                st.bank[pc] = old | mask
                todo.extend((t, old | mask) for _, t in st.insns[pc].succ)
            continue
        mask = st.known.get(pc, mask) or mask
        if pc in st.rom:
            st.external.setdefault(pc, "rom")
            continue
        if pc not in st.executed:
            cells = (pc + np.arange(int(LEN[st.m[pc]]))) & 0xFFFF
            where = _where(st.sp, pc, mask)
            if where in ("rom", "io") and not (where == "rom" and st.follow_rom):
                st.external.setdefault(pc, where)
                continue
            if where == "mixed":
                st.unknown.add(pc)
            if not st.inside[cells].all():
                st.external.setdefault(pc, "unloaded")
                continue
        i = _decode(st, pc)
        if i.op == _JSR and not _patched(i, st.written):
            i = continuation(st, i, lambda p, bank=mask: _where(st.sp, p, bank) == "ram")
        st.insns[pc] = i
        st.bank[pc] = st.bank.get(pc, 0) | mask
        if progress is not None:
            progress.update(1)
        if _patched(i, st.written):
            succ = [(k, t) for k, t in i.succ if t != i.target or k == FALLTHRU]
        else:
            succ = list(i.succ)
            if i.op == _JSR:
                succ.append((0, i.target))
        for k, t in succ:
            if (pc, t) in st.pruned and k in (TAKEN, FALLTHRU):
                continue
            todo.append((t, mask))


def _static_written(insns, sp=None, bank=None, indexed=False):
    """bool [65536]: the bytes the decoded stores write at their operand's address, and with
    ``indexed`` the 256 bytes from an indexed store's base. With ``bank`` (``{pc: port bit
    set}`` in space ``sp``) a store that reaches I/O under every port value writes no byte."""
    out = np.zeros(0x10000, bool)
    for i in insns.values():
        if i.ref is None or not (is_store(i.op) or is_rmw(i.op)):
            continue
        if i.mode in ("abs", "zp"):
            if bank is None or _where(sp, i.ref, bank.get(i.pc, 0)) != "io":
                out[i.ref] = True
        elif not indexed:
            continue
        elif i.mode in ("absx", "absy"):
            out[(i.ref + np.arange(0x100)) & 0xFFFF] = True
        elif i.mode in ("zpx", "zpy"):
            out[(i.ref + np.arange(0x100)) & 0xFF] = True
    return out


def _patched_set(st, written):
    """The starts of the transfers whose operand bytes are ``written``."""
    return {pc for pc, i in st.insns.items() if _patched(i, written)}


def _succ_map(insns):
    return {pc: list(i.succ) for pc, i in insns.items()}


def _preds(insns, resolved):
    preds = {}
    for pc, i in insns.items():
        for _, t in i.succ:
            preds.setdefault(t, []).append(pc)
        if i.op == _JSR and i.target is not None:
            preds.setdefault(i.target, []).append(pc)
    for t, targets in resolved.items():
        for g in targets:
            preds.setdefault(g, []).append(t)
    return preds


def _computed(insns, st):
    """The decoded transfers whose targets are not static: ``JMP (ind)``, ``RTS``, ``RTI``
    and transfers through patched operands."""
    return [
        pc
        for pc, i in insns.items()
        if i.op in (_JMP_IND, _RTS, _RTI)
        or i.op in (0x4C, _JSR)
        and _patched(i, st.written)
        or i.mode == "rel"
        and _patched(i, st.written)
    ]


def _is_return(m, pc, t):
    return m[pc] in (_RTS, _RTI) and (m[t - 3 & 0xFFFF] == _JSR or m[pc] == _RTI)


# pylint: disable-next=too-many-locals
def _resolve(st, oracle, roots, image, resolve, resolvers, extents_cells):
    """``(resolved, facts, unresolved)`` of the computed transfers: each one's table targets
    (the analysis provider's table resolution, backward from the entries) with the oracle's edges,
    ``facts`` the oracle's edges no table gives, then the ``resolvers``; each new target
    decoded."""
    resolved, facts, unresolved, done = {}, set(), set(), set()
    edges = {}
    for p, q in oracle.edges if oracle is not None else ():
        edges.setdefault(p, set()).add(q)
    executed = np.zeros(0x10000, bool)
    if st.executed:
        executed[np.fromiter(st.executed, np.int64)] = True
    read_only = np.zeros(0x10000, bool)
    if oracle is not None:
        read_only = oracle.read() & ~oracle.written()
    owned_oracle = np.zeros(0x10000, bool)
    for pc in st.executed:
        owned_oracle[(pc + np.arange(int(LEN[st.m[pc]]))) & 0xFFFF] = True
    firsts = set()
    while True:
        todo = [
            t
            for t in _computed(st.insns, st)
            if t not in done or st.transfers.get(t, set()) - resolved.get(t, set())
        ]
        if not todo:
            break
        owned = np.zeros(0x10000, bool)
        for pc, i in st.insns.items():
            owned[(pc + np.arange(i.size)) & 0xFFFF] = True
        tables = None
        if resolve:
            tables = Tables(
                st.m,
                _succ_map(st.insns),
                owned,
                image,
                set(roots),
                firsts,
                executed=executed,
                code=owned_oracle,
                written=st.written,
            )
        for t in todo:
            done.add(t)
            ran = {q for q in edges.get(t, ()) if not _is_return(st.m, t, q)}
            table, plan = set(), None
            if tables is not None:
                direct, mapped = pointer(st, tables, t) if st.m[t] == _JMP_IND else (None, False)
                plan = [] if mapped else tables.plan(t)
                if direct and (mapped or not plan):
                    table = direct
                elif not mapped and (plan or st.m[t] not in (_RTS, _RTI)):
                    got, cells = tables.targets(plan)
                    extents_cells[np.asarray(cells, np.int64)] = True
                    cand = {
                        g
                        for g in got
                        if g in ran or _plausible(st, g, tables, extents_cells | read_only)
                    }
                    table = {g for g in cand if g in ran or not _mid_insn(st, g, cand)}
            facts |= {(t, q) for q in ran - table}
            found = ran | table | st.transfers.get(t, set())
            if not found and (plan or st.m[t] not in (_RTS, _RTI)):
                unresolved.add(t)
            if found:
                unresolved.discard(t)
                resolved.setdefault(t, set()).update(found)
                _walk(st, [(g, st.bank.get(t, _ALL_BITS)) for g in sorted(found)])
    for r in resolvers:
        for t, got in (r(st.m, dict(st.insns), sorted(unresolved)) or {}).items():
            got = {g & 0xFFFF for g in got}
            if got:
                resolved.setdefault(t, set()).update(got)
                unresolved.discard(t)
                _walk(st, [(g, st.bank.get(t, _ALL_BITS)) for g in sorted(got)])
    return {t: tuple(sorted(g)) for t, g in resolved.items()}, facts, unresolved


def _mid_insn(st, g, starts):
    """Whether ``g`` is inside, not at the start of, an instruction decoded at a start of
    ``st.insns`` or ``starts``."""
    for k in (1, 2):
        h = (g - k) & 0xFFFF
        i = st.insns.get(h)
        size = i.size if i is not None else int(LEN[st.m[h]]) if h in starts else 0
        if size > k:
            return True
    return False


def _plausible(st, g, tables, data):
    """Whether a statically resolved target may start code: a documented opcode other than
    ``BRK``, not written, not a referenced object or table byte nor a byte the run only
    reads (``data``), inside the image."""
    cells = (g + np.arange(int(LEN[st.m[g]]))) & 0xFFFF
    return not (
        int(st.m[g]) in _GARBAGE
        or st.written[g]
        or tables.objects[g]
        and g not in st.insns
        or data[cells].any()
        or not st.inside[cells].all()
    )


def _banks(st, entries_ports, resolved, values):
    """``{pc: port bit set}`` by forward flow from the entries: a store to ``$01`` sets the
    bits its value set gives (any for an unknown value or a store to ``$00``)."""
    insns = st.insns
    calls = {}
    for pc, i in insns.items():
        if i.op == _JSR and i.target is not None:
            calls.setdefault(i.target, set()).update(t for _, t in i.succ)
    succ = {pc: [t for k, t in i.succ if not (i.op == _JSR and k == 0)] for pc, i in insns.items()}
    for pc, i in insns.items():
        if i.op == _JSR and i.target is not None:
            succ[pc] = [i.target]
    for t, targets in resolved.items():
        succ.setdefault(t, []).extend(targets)
    for rts, sites in returns(st.m, insns, succ, calls).items():
        succ.setdefault(rts, []).extend(sites)
    bank = {pc: 0 for pc in insns}
    todo = []
    for pc, port in entries_ports.items():
        if pc in bank:
            bank[pc] |= 1 << (port & 7)
            todo.append(pc)
    while todo:
        pc = todo.pop()
        out = bank[pc]
        if pc in values:
            got = values[pc]
            out = _ALL_BITS
            if 0 not in got and 1 in got:
                out = 0
                for v in bits(got[1]).tolist():
                    out |= 1 << (v & 7)
        for t in succ.get(pc, ()):
            if t in bank and out & ~bank[t]:
                bank[t] |= out
                todo.append(t)
    return bank


def _vectors(sp, m, insns, preds, const, bank):
    """``({vector: targets}, {target: (why, port bit set)})`` of the interrupt vectors the
    decoded code installs with known values."""
    if not sp.vectors:
        return {}, {}
    cells = set()
    for lo in sp.vectors:
        cells |= {lo, lo + 1}
    got = stored_values(m, const, insns, preds, cells)
    vectors, entries = {}, {}
    for pc, stored in got.items():
        for lo, (_, why) in sp.vectors.items():
            v_lo, v_hi = stored.get(lo), stored.get(lo + 1)
            if v_lo is None or v_hi is None:
                continue
            los, his = bits(v_lo).tolist(), bits(v_hi).tolist()
            if len(los) * len(his) > 16:
                continue
            for a in los:
                for b in his:
                    t = a | b << 8
                    vectors.setdefault(lo, set()).add(t)
                    old = entries.get(t, (why, 0))
                    entries[t] = (why, old[1] | bank.get(pc, _ALL_BITS))
    return {v: tuple(sorted(t)) for v, t in vectors.items()}, entries


def _prune(st, roots, resolved, oracle):
    """``{(branch, target): why}`` of the branch sides the analysis proves unreachable,
    over the decoded code taken as the code that runs."""
    starts = set(st.insns)
    edges = flow_edges(st.insns, resolved, sides=False)
    if oracle is not None:
        edges |= {(p, q) for p, q in oracle.edges if p in starts and q in starts}
    stored = np.flatnonzero(st.written | _static_written(st.insns, indexed=True)).tolist()
    return unreachable(
        st.m.tobytes(),
        starts,
        edges,
        sorted(roots),
        stored=stored,
        volatile=st.sp.volatile,
        fetches=dict(st.fetches),
    )


def _marks(st, bank, vectors, loaded):
    """``{Klass: addresses}``: what the decoded operands reach under their bank (I/O, ROM),
    and the vector cells (installed, and the CPU's when loaded)."""
    io, rom = set(), set()
    for pc, i in st.insns.items():
        if i.ref is None or i.mode in ("imm", "rel") or i.mn in ("JMP", "JSR"):
            continue
        b = int(bank[pc])
        kind = _where(st.sp, i.ref, 1 << b if b >= 0 else _ALL_BITS)
        if kind == "io":
            io.add(i.ref)
        elif kind == "rom":
            rom.add(i.ref)
    for t, why in st.external.items():
        (io if why == "io" else rom if why == "rom" else set()).add(t)
    cells = {v + k for v in vectors for k in (0, 1)}
    cells |= {a for a in range(0xFFFA, 0x10000) if loaded[a]}
    return {Klass.IO: io, Klass.ROM: rom, Klass.VECTOR: cells}


def _port(mask, default):
    """The ``$01`` value whose low bits are the one value of ``mask``, else ``default``."""
    vals = bits(mask).tolist() if mask and mask != _ALL_BITS else []
    return vals[0] | 0x30 if len(vals) == 1 else default


def _inside(img_loaded, inside, extents):
    out = img_loaded.copy()
    if inside is not None:
        out[:] = False
        for lo, hi in inside:
            out[lo:hi] = True
    for e in extents:
        out[np.asarray(e.cells(), np.int64)] = False
    return out


def _spans(img, insns, extents):
    if img is not None and img.segments:
        spans = img.merged()
    else:
        code = np.zeros(0x10002, np.int8)
        for pc, i in insns.items():
            code[pc + 1 : min(pc + i.size, 0x10000) + 1] = 1
        for e in extents:
            code[e.start + 1 : e.end + 1] = 1
        step = np.diff(code)
        rise, fall = np.flatnonzero(step == 1), np.flatnonzero(step == -1)
        spans = [(int(a), int(b)) for a, b in zip(rise, fall)]
    covered = np.zeros(0x10000, bool)
    for lo, hi in spans:
        covered[lo:hi] = True
    extra = sorted(pc for pc in insns if not covered[pc])
    for pc in extra:
        if not covered[pc]:
            hi = min(pc + insns[pc].size, 0x10000)
            spans.append((pc, hi))
            covered[pc:hi] = True
    return sorted(spans)


def _rom_bytes(roms):
    """int16 [65536]: the ``roms`` ``{base: bytes}`` placed, -1 where none is."""
    out = np.full(0x10000, -1, np.int16)
    for base, data in (roms or {}).items():
        data = np.frombuffer(bytes(data), np.uint8)
        out[base : base + data.size] = data[: 0x10000 - base]
    return out


def rom_starts(sp, m, loaded, oracle, roms=None):
    """``{start: name}`` of the oracle's executed starts that ran from ROM in space ``sp``: in
    a ROM range, not written by the run, and not explained by the image (unloaded there, or
    its byte is not an opcode fetched there). ``roms`` ``{base: bytes}``, when given, must
    hold a fetched opcode at the start."""
    rom = np.zeros(0x10000, bool)
    for lo, hi in sp.rom:
        rom[lo:hi] = True
    written, given = oracle.written(), _rom_bytes(roms)
    out = {}
    for pc in sorted(a & 0xFFFF for a in oracle.executed):
        if not rom[pc] or written[pc]:
            continue
        forms = set(oracle.fetches.get(pc, ()))
        if loaded[pc] and (not forms or int(m[pc]) in forms):
            continue
        if roms is not None and forms and int(given[pc]) not in forms:
            continue
        out[pc] = sp.rom_name(pc)
    return out


def rom_listing(lst, roms, **kw):
    """The :class:`~dejennings.model.Listing` of the ROM code ``lst`` ran (``lst.rom``),
    decoded from ``roms`` ``{base: bytes}``: ``lst.oracle``'s facts at those starts, nothing
    decoded statically past them; ``kw`` go to :func:`descend`."""
    img, oracle = Image(space=lst.space), lst.oracle
    given = _rom_bytes(roms)
    starts = {pc for pc in lst.rom if given[pc] >= 0}
    img.mem[given >= 0] = given[given >= 0].astype(np.uint8)
    sub = Oracle(
        executed=frozenset(starts),
        edges=frozenset((p, q) for p, q in oracle.edges if p in starts),
        fetches={a: v for a, v in oracle.fetches.items() if a in starts},
        accesses={k: v for k, v in oracle.accesses.items() if k[0] in starts},
    )
    kw = {"resolve": False, "prune": False, **kw}
    return descend(img, oracle=sub, follow_rom=True, inside=(), split_rom=False, **kw)


# pylint: disable-next=too-many-arguments,too-many-locals,too-many-statements
def descend(
    mem,
    entries=(),
    *,
    oracle=None,
    extents=(),
    inside=None,
    resolve=True,
    resolvers=(),
    prune=True,
    ports=None,
    follow_rom=False,
    names=None,
    labeler=None,
    progress=False,
    space=None,
    roms=None,
    copies=(),
    split_rom=True,
    vectors=True,
):
    """The recursive-descent :class:`~dejennings.model.Listing` of ``mem`` (a memory image or
    an :class:`~dejennings.load.Image`) from ``entries`` and the ``oracle``'s facts; every
    argument is optional (docs/api.md, *descend*)."""
    img = mem if isinstance(mem, Image) else None
    m = (img.mem if img is not None else as_image(mem)).copy()
    sp = space_of(space or (img.space if img is not None else "c64"))
    view = run_view(m, img.merged() if img is not None and img.segments else None, copies)
    oracle = oracle if oracle is not None else Oracle()
    extents = tuple(extents) + (tuple(img.extents) if img is not None else ())
    roots = {}
    if img is not None:
        roots.update(img.entries)
    if isinstance(entries, dict):
        roots.update({a & 0xFFFF: w for a, w in entries.items()})
    else:
        roots.update({a & 0xFFFF: "entry" for a in entries})
    for a in oracle.entries:
        kind = oracle.entry_kinds.get(a)
        if a & 0xFFFF not in roots or kind and roots[a & 0xFFFF] == "stage":
            roots[a & 0xFFFF] = kind or "dynamic"
    for e in extents:
        for p in e.pointers(m):
            roots.setdefault(p, "table")
    port_of = dict(img.ports) if img is not None else {}
    port_of.update(ports or {})
    loaded = (img.loaded() if img is not None else np.ones(0x10000, bool)) | view.runs
    if sp.banked:
        under_io = (a for a in roots if loaded[a] and sp.region(a, c64.DEFAULT_PORT) == "io")
        port_of = {**dict.fromkeys(under_io, c64.RAM_PORT), **port_of}
    image = loaded & ~sp.io
    executed = frozenset(a & 0xFFFF for a in oracle.executed)
    written = oracle.written()
    in_rom = rom_starts(sp, m, loaded, oracle, roms) if split_rom else {}
    executed -= set(in_rom)
    progress_bar = tqdm(desc="descend", unit="insn", disable=not progress, leave=False)
    pruned, known, tried = {}, {}, not prune
    for _ in range(6):
        st = _State(
            m,
            _inside(loaded, inside, extents),
            image,
            executed,
            dict(oracle.fetches),
            written.copy(),
            follow_rom,
            sp,
            set(pruned),
            known,
            rom=frozenset(in_rom),
            rom_bytes=_rom_bytes(roms),
            loaded=loaded,
        )
        seeds = [(a, 1 << (port_of.get(a, c64.DEFAULT_PORT) & 7)) for a in sorted(roots)]
        seeds += [(a, _ALL_BITS) for a in sorted(executed)]
        _walk(st, seeds, progress_bar)
        st.written |= _static_written(st.insns, sp, known)
        edited = any(
            i.op == _JSR and [t for _, t in i.succ] != [(i.pc + 3) & 0xFFFF]
            for i in st.insns.values()
        )
        if edited:
            st.constants = image & ~_static_written(st.insns, indexed=True)
        if _patched_set(st, st.written) or (edited and not np.array_equal(st.constants, image)):
            st.insns.clear()
            st.transfers.clear()
            st.bank.clear()
            st.external.clear()
            _walk(st, seeds, progress_bar)
        tables = np.zeros(0x10000, bool)
        resolved, facts, unresolved = _resolve(
            st, oracle, set(roots), image, resolve, resolvers, tables
        )
        preds = _preds(st.insns, resolved)
        const = image & ~st.written
        values = stored_values(m, const, st.insns, preds, _PORT_CELLS) if sp.banked else {}
        bank = _banks(st, {a: port_of.get(a, c64.DEFAULT_PORT) for a in roots}, resolved, values)
        installed, more = _vectors(sp, m, st.insns, preds, const, bank)
        new = {t: w for t, (w, _) in more.items() if t not in roots} if vectors else {}
        for t in new:
            port_of[t] = _port(more[t][1], port_of.get(t, c64.DEFAULT_PORT))
        roots.update(new)
        changed = bool(new) or bool(values) and bank != known
        now = written | _static_written(st.insns, sp, bank)
        changed |= _patched_set(st, st.written) != _patched_set(st, now)
        if not tried:
            tried = True
            pruned = _prune(st, roots, resolved, oracle)
            changed |= bool(pruned)
        if not changed:
            break
        known = bank
    progress_bar.close()
    bank_arr = np.full(0x10000, -2, np.int16)
    for pc, mask in bank.items():
        vals = bits(mask).tolist() if mask and mask != _ALL_BITS else []
        bank_arr[pc] = vals[0] if len(vals) == 1 else -1
    external = {}
    for pc, i in st.insns.items():
        for t in [t for _, t in i.succ] + ([i.target] if i.op == _JSR else []):
            if t in st.external:
                external[pc] = (t, st.external[t])
    return build(
        m,
        st.insns,
        spans=view.spans(_spans(img, st.insns, extents)),
        loaded=loaded,
        executed=executed,
        oracle=oracle,
        written=st.written,
        extents=extents,
        entries=roots,
        resolved=resolved,
        names=names,
        labeler=labeler,
        facts=frozenset(facts),
        unresolved=tuple(sorted(unresolved)),
        unreachable=dict(pruned),
        external=external,
        bank=bank_arr,
        bank_unknown=tuple(sorted(st.unknown)),
        vectors=installed,
        tables=tables,
        marks=_marks(st, bank_arr, installed, loaded),
        space=sp.name,
        rom=in_rom,
        origins=view.origins,
        unplaced=view.unplaced,
    )
