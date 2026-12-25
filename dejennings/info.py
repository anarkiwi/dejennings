"""A listing's summary: segments, entries, code and data bytes, I/O touched, self-modified
sites, interrupt vectors installed, unresolved transfers and unreachable branch sides; and its
profile: how much of it is code, zeros and documented data."""

from __future__ import annotations

import numpy as np

from .graph import data_spans
from .model import Klass, note_text
from .xref import io_touched, xrefs

__all__ = ["profile", "profile_text", "summary", "summary_text"]


def summary(lst, img=None, oracle=None):
    """The summary of ``lst`` (and the :class:`~dejennings.load.Image` it came from) as a dict
    of plain values."""
    k = lst.klass
    smc = np.flatnonzero(k & (Klass.SMC_OPCODE | Klass.SMC_OPERAND)).tolist()
    return {
        "kind": img.kind if img is not None else None,
        "space": lst.space,
        "header": dict(img.header) if img is not None else {},
        "segments": [list(s) for s in (img.merged() if img is not None else lst.spans)],
        "entries": {"$%04X" % a: w for a, w in sorted(lst.entries.items())},
        "instructions": len(lst.insns),
        "overlaps": len(lst.overlaps),
        "bytes": lst.counts(),
        "io": {r: sorted(v) for r, v in sorted(io_touched(xrefs(lst, oracle)).items())},
        "smc": ["$%04X" % a for a in smc],
        "vectors": {"$%04X" % v: ["$%04X" % t for t in ts] for v, ts in lst.vectors.items()},
        "external": {"$%04X" % pc: ["$%04X" % t, w] for pc, (t, w) in lst.external.items()},
        "resolved": {"$%04X" % t: ["$%04X" % g for g in gs] for t, gs in lst.resolved.items()},
        "unresolved": ["$%04X" % a for a in lst.unresolved],
        "unreachable": {"$%04X->$%04X" % s: w for s, w in sorted(lst.unreachable.items())},
        "bank_unknown": ["$%04X" % a for a in lst.bank_unknown],
        "rom": {"$%04X" % a: n for a, n in sorted(lst.rom.items())},
        "notes": {"$%04X" % a: note_text(lst, a) for a in sorted(lst.notes)},
    }


def summary_text(s):
    """:func:`summary` as aligned text lines."""
    out = []
    if s["kind"]:
        h = s["header"]
        out.append("file      %s %s" % (s["kind"], h.get("name", "")))
    if s["space"] != "c64":
        out.append("space     %s" % s["space"])
    for lo, hi in s["segments"]:
        out.append("segment   $%04X-$%04X  %d bytes" % (lo, hi - 1, hi - lo))
    for a, w in s["entries"].items():
        note = "; ".join(s.get("notes", {}).get(a, ()))
        out.append("entry     %s  %s" % (a, w) + ("  ; " + note if note else ""))
    b = s["bytes"]
    out.append(
        "bytes     %d: code %d, operand %d, data %d, unknown %d"
        % (b["bytes"], b["opcode"], b["operand"], b["data"], b["unknown"])
    )
    out.append("insns     %d (%d overlapping)" % (s["instructions"], s["overlaps"]))
    for r, kinds in s["io"].items():
        out.append("io        %-16s %s" % (r, ",".join(kinds)))
    for v, ts in s["vectors"].items():
        out.append("vector    %s -> %s" % (v, ",".join(ts)))
    if s["smc"]:
        out.append("smc       %d bytes: %s" % (len(s["smc"]), " ".join(s["smc"][:16])))
    for pc, (t, w) in s["external"].items():
        out.append("external  %s -> %s (%s)" % (pc, t, w))
    for t, gs in s["resolved"].items():
        out.append("resolved  %s -> %s" % (t, ",".join(gs)))
    for a in s["unresolved"]:
        out.append("unresolved %s" % a)
    for side, why in s["unreachable"].items():
        out.append("unreachable  %s  %s" % (side, why))
    for a in s["bank_unknown"]:
        out.append("bank?     %s" % a)
    for a, n in s["rom"].items():
        out.append("rom       %s %s" % (a, n or ""))
    return "\n".join(out) + "\n"


def profile(lst, project, lo=0, hi=0x10000, *, noted=("notes",)):
    """How the bytes that ``lst`` lists in ``[lo, hi)`` divide: ``instructions``, ``zero`` data,
    and the other data bytes ``noted`` or ``bare`` by whether their span, cut at the entries of
    ``project``, starts at one with a field of ``noted``. ``spans`` are the bare
    ``(lo, hi, bytes, name)``, most bytes first."""
    total = sum(max(0, min(end, hi) - max(start, lo)) for start, end in lst.spans)
    data = filled = 0
    bare = []
    for start, end in data_spans(lst, project.entries):
        first, last = max(start, lo), min(end, hi)
        if first >= last:
            continue
        held = int(np.count_nonzero(lst.mem[first:last]))
        data, filled = data + last - first, filled + held
        entry = project.entries.get(start, {})
        if held and not entry.keys() & set(noted):
            bare.append((first, last, held, entry.get("name", "")))
    without = sum(held for _, _, held, _ in bare)
    return {
        "instructions": total - data,
        "zero": data - filled,
        "noted": filled - without,
        "bare": without,
        "spans": sorted(bare, key=lambda span: -span[2]),
    }


def profile_text(p, limit=20):
    """:func:`profile` as aligned text lines, with the first ``limit`` bare spans."""
    sorts = {
        "instructions": "instructions",
        "zero": "zero data",
        "noted": "data with notes",
        "bare": "data without notes",
    }
    total = sum(p[sort] for sort in sorts) or 1
    out = ["%6d B %5.1f%%  %s" % (p[k], 100 * p[k] / total, text) for k, text in sorts.items()]
    out += ["  $%04X-$%04X %5d B  %s" % (a, b - 1, n, name) for a, b, n, name in p["spans"][:limit]]
    return "\n".join(line.rstrip() for line in out) + "\n"
