"""Documented source: a listing written out with a project's annotations, functions as scopes,
data as text, fills and rows, records, equates and a memory map (docs/annotations.md)."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field, replace
from itertools import count, groupby
from typing import Mapping

import numpy as np

from .acme import DIALECTS, _INDENT, _blocks, _insn
from .graph import callers
from .labels import IDENT
from .project import PATCHES, PROSE, address
from .render import _plain

__all__ = ["Known", "document", "numbered", "ram_runs"]

_RULE = "─" * 70
_ROW = 16
_FILL = 16
_ROWS = 6
_FIELDS = [(key, key.replace("_", " ")) for key in PROSE[1:-1]]
_PAD = max(len(label) for _, label in _FIELDS) + 1
_GLYPHS = {
    "code": ("█", "code"),
    "data": ("▒", "data segment"),
    "hw": ("░", "HW overlay"),
    "sys": ("·", "system / KERNAL"),
}
_STORES = frozenset(("STA", "STX", "STY"))
_ENDS = frozenset(("RTS", "RTI", "JMP", "BRK"))


@dataclass(frozen=True)
class Known:
    """What an analysis adds to a project, every field optional: ``names`` ``{address: name}``
    in place of the project's, ``immediates`` ``{pc: name}``, lines ``above`` and texts
    ``beside`` an instruction ``{pc: [text]}``, ``facts`` ``{address: {field: text}}`` for
    fields an entry leaves out and ``patches`` ``{table: {pc: patch}}`` in place of the
    project's."""

    names: Mapping | None = None
    immediates: Mapping = field(default_factory=dict)
    above: Mapping = field(default_factory=dict)
    beside: Mapping = field(default_factory=dict)
    facts: Mapping = field(default_factory=dict)
    patches: Mapping | None = None


def _refers(x):
    return x.kind not in ("fall", "apparent")


def numbered(lst, names, blocks, refs=None):
    """``names`` with every unnamed instruction something refers to called ``NAME_1``,
    ``NAME_2``... after the nearest of ``blocks`` ``{address: name}`` before it, or
    ``L_XXXX``."""
    refs = callers(lst) if refs is None else refs
    starts, out, taken, counts = sorted(blocks), dict(names), set(names.values()), {}
    for a in sorted(lst.primary().keys() & refs.keys() - names.keys()):
        if any(map(_refers, refs[a])):
            k = bisect_right(starts, a)
            numbers = counts.setdefault(k, count(1))
            fresh = ("%s_%d" % (blocks[starts[k - 1]], n) for n in numbers)
            out[a] = next(n for n in fresh if n not in taken) if k else "L_%04X" % a
    return out


def ram_runs(project, code):
    """``[(start, end)]`` of the straight runs of the instructions ``code`` from the entries of
    ``bank = "ram"``."""
    out = []
    for start in (a for a, body in project.entries.items() if body.get("bank") == "ram"):
        end, mn = start, None
        while end in code and mn not in _ENDS:
            end, mn = code[end].end, code[end].mn
        out.append((start, end))
    return out


def _listed(items, cap, more):
    items = list(items)
    return ", ".join(items[:cap] + [more % (len(items) - cap)] * (len(items) > cap))


def _size(n):
    return "%5d B" % n if n < 1024 else ("%5d K" if n % 1024 == 0 else "%5.1f K") % (n / 1024)


def _map(bands, end):
    """Bands ``(start, end, text, kind)`` as rows of address, texture, size and text."""
    rows, at = [], bands[0][0]
    for lo, hi, text, kind in [*bands, (end, end, "", "")]:
        if lo > at:
            rows.append((at, lo - at, "— unused —", " "))
        if hi > lo:
            rows.append((lo, hi - lo, text, _GLYPHS[kind][0]))
        at = max(at, hi)
    out = ["   addr   bar       size     band", "   -----  %s  -------  %s" % ("-" * 8, "-" * 48)]
    out += ["   $%04X  %s  %s  %s" % (a, glyph * 8, _size(n), text) for a, n, text, glyph in rows]
    return [*out, "", "   Legend:  " + "  ".join("%s %s" % g for g in _GLYPHS.values())]


def _bits(fields):
    """A byte's bit fields, ``bit`` or ``bits = "hi..lo"`` each, as a grid."""
    spans = {}
    for f in fields:
        hi, _, lo = str(f.get("bits", f.get("bit"))).partition("..")
        spans[int(hi)] = int(lo or hi), f["name"]
    held = {b for hi, (lo, _) in spans.items() for b in range(lo, hi + 1)}
    spans |= {b: (b, "") for b in range(8) if b not in held}
    width = max(4, 2 + max(len(name) for _, name in spans.values()))
    head, edge, row = " ", " ", " "
    for hi, (lo, name) in sorted(spans.items(), reverse=True):
        n = (width + 1) * (hi - lo + 1) - 2
        head += " " + " ".join(map(str, range(hi, lo - 1, -1))).center(n)
        edge += "+" + "-" * n
        row += "|" + name.center(n)
    notes = ["   %(name)s = %(meaning)s" % f for f in fields if f.get("meaning")]
    return [head, edge + "+", row + "|", edge + "+", *notes]


def _record(record, instances=()):
    """A record as a grid of its bytes, runs of unnamed rows elided, then its bit fields."""
    name, size = record["name"], record["size"]
    at = {f["offset"]: f["name"] for f in record["fields"]}
    cols, inner = min(size, 8), min(13, max(7, 1 + max(map(len, at.values()), default=0)))
    edge = " " * 7 + "+" + ("-" * inner + "+") * cols
    out = ["%s  (size = $%02X bytes = %d B)" % (name, size, size)]
    if instances:
        out.append("  instances: " + ", ".join("%s @ $%04X" % (n, a) for n, a in instances))
    out += ["", " " * 8 + "".join(("+%d" % k).ljust(inner + 1) for k in range(cols))]
    starts = range(0, size, cols)
    for named, group in groupby(starts, lambda lo: any(lo <= k < lo + cols for k in at)):
        rows = list(group)
        if not named and len(rows) > 1:
            last = min(size, rows[-1] + cols) - 1
            out.append(" " * 9 + "...   (no named fields, +$%02X..+$%02X)" % (rows[0], last))
            continue
        for lo in rows:
            cells = (at.get(lo + k, "")[:inner].center(inner) for k in range(cols))
            out += [edge, " $%02X   |" % lo + "".join(cell + "|" for cell in cells)]
    out.append(edge)
    for f in record["fields"]:
        if "bit_layout" in f:
            out += ["", "  %s.%s  (bit layout, byte +$%02X)" % (name, f["name"], f["offset"])]
            out += _bits(f["bit_layout"])
    return out


def _values(body):
    """``(qualifier, rows)`` of an entry's table of values."""
    kind, values = body.get("values_kind", "exhaustive"), body["values"]
    width = max(map(len, values))
    rows = sorted(values.items(), key=lambda kv: address(kv[0]))
    rows = ["  %-*s = %s" % (width, "$" + key[1:].upper(), text) for key, text in rows]
    return "" if kind == "exhaustive" else " (%s)" % kind, rows


def _paragraphs(text):
    """The lines of ``text``, blank ones at its ends dropped and runs of them made one."""
    lines = text.strip("\n").split("\n")
    return [b for a, b in zip([None, *lines], lines) if b.strip() or a is None or a.strip()]


class _Document:  # pylint: disable=too-many-instance-attributes
    """The state one documented source is rendered from."""

    def __init__(self, lst, project, dialect, known):
        self.lst, self.project, self.known = lst, project, known
        self.dialect, self.syntax = dialect, DIALECTS[dialect]
        self.code, self.refs = lst.primary(), callers(lst)
        self.entries = project.entries
        self.given = project.names() if known.names is None else known.names
        starts = {a: e["name"] for a, e in self.entries.items() if a in self.code and "name" in e}
        self.names = numbered(lst, self.given, starts, self.refs)
        self.starts = sorted(starts)
        self.titled, self.encoding = frozenset(starts), None
        self.inline, self.said = project.inline(), project.table("beside")
        self.sorted_names = sorted(self.names)
        self.annotated = sorted(a for a in self.entries if a in self.names and self._inside(a))
        areas = project.raw.get("area", ())
        self.areas = sorted((*self._span(row), row.get("io", False)) for row in areas)
        self.cuts = sorted([*self.annotated, *(lo for lo, _, _ in self.areas)])
        self.placed = {a: name for s in project.segments for name, a in s["instances"]}
        self.local, self.qualified = self._scopes()
        self.stored = {i.ref for i in self.code.values() if i.mn in _STORES and i.mode == "abs"}
        self.banked = ram_runs(project, self.code)
        self.patches = known.patches
        if self.patches is None:
            self.patches = {table: project.patches(table) for table in PATCHES}

    @staticmethod
    def _span(row):
        return address(row["start"]), address(row["end_excl"]) or 0x10000

    def _inside(self, a):
        return any(lo <= a < hi for lo, hi in self.lst.spans)

    def _block(self, a):
        """The annotated instruction whose scope holds ``a``."""
        k = bisect_right(self.starts, a)
        return self.starts[k - 1] if k else None

    def _is_placed(self, a):
        """Whether the name of ``a`` is that of a record laid over the code."""
        return a in self.placed and self.names.get(a) == self.placed[a]

    def _scopes(self):
        """``{address: name}`` of the labels inside scopes, the scope's own name and its
        ``_`` taken off where that leaves a name of its own, and of every name from outside."""
        local, outside = {}, dict(self.names)
        if not self.syntax.scope:
            return local, outside
        taken = {None: set(self.names.values())}
        for a in self.sorted_names:
            block = self._block(a)
            if a not in self.code or block in (None, a) or self._is_placed(a):
                continue
            name, prefix = self.names[a], self.names[block] + "_"
            short = name.removeprefix(prefix)
            short = "l_" + short if short[:1].isdigit() else short
            used = taken.setdefault(block, set())
            if not IDENT.match(short) or short in used | taken[None]:
                short = name
            used.add(short)
            local[a] = short
            outside[a] = "%s.%s" % (self.names[block], short)
        return local, outside

    def note(self, text=""):
        """``text`` as a comment line."""
        return self.syntax.comment + (" " + text if text else "")

    def _indented(self, lines):
        return [self.note("  " + line if line else "") for line in lines]

    def _beside(self, code, text):
        return code + "    " + self.note(text)

    def _heading(self, key, default):
        lines = self.project.raw.get("source", {}).get(key, default).strip("\n").split("\n")
        return [self.note(line) for line in (_RULE, *lines, _RULE)]

    def _equate(self, name, value, width=24, digits=4):
        """A constant; ACME takes the size of a value from its digits."""
        digits = 2 if self.dialect == "acme" and value < 0x100 else digits
        return "%s%-*s = $%0*X" % (self.syntax.constant, width, name, digits, value)

    def _named(self, a):
        """The nearest name at or before ``a``."""
        k = bisect_right(self.sorted_names, a)
        return self.names[self.sorted_names[k - 1]] if k else None

    def _in(self, a):
        name = self._named(a)
        return "$%04X in %s" % (a, name) if name else "$%04X" % a

    def _site(self, a):
        return "$%04X %s" % (a, self.names[a]) if a in self.names else self._in(a)

    # operands

    def _area(self, a, ram=False):
        for lo, hi, io in self.areas:
            if lo <= a < hi and lo in self.names and not (io and ram):
                return self._offset(self.names[lo], a - lo)
        return None

    @staticmethod
    def _offset(name, k):
        return "%s + $%02X" % (name, k) if k else name

    def _field(self, a):
        """``a`` as an expression over the record segment that holds it."""
        for seg in self.project.segments:
            if not seg["struct"] or not seg["start"] <= a < seg["end_excl"]:
                continue
            record, box = seg["struct"], seg.get("container")
            boxes, k = divmod(a - seg["start"], box["size"]) if box else (0, a - seg["start"])
            row, k = divmod(k, record["size"])
            named = next((f["name"] for f in record["fields"] if f["offset"] == k), None)
            if seg["instances"]:
                name, _ = seg["instances"][row]
                return name + self.syntax.member + named if k and named else self._offset(name, k)
            parts = [seg["name"]]
            parts += ["%d*%s_size" % (boxes, box["name"])] if boxes else []
            parts += ["%d*%s_size" % (row, record["name"])] if row else []
            parts += ["%s_%s" % (record["name"], named) if named else "$%02X" % k] if k else []
            return " + ".join(parts)
        return None

    def _operand(self, insn, block):
        """``name(address)`` of ``insn``'s operand, seen from inside ``block``."""
        ram = any(lo <= insn.pc < hi for lo, hi in self.banked)

        def label(a):
            if a in self.local and self._block(a) == block:
                return self.local[a]
            return self.qualified.get(a)

        def name(a):
            if insn.mode == "imm":
                return self.known.immediates.get(insn.pc)
            if insn.mode[:2] in ("zp", "in") and insn.mode != "ind":
                return label(a)
            if not ram and any(lo <= a < hi for lo, hi in self.banked) and self._area(a):
                return self._area(a)
            k = bisect_right(self.cuts, a)
            text = label(a) or self._field(a) or self._area(a, ram)
            if text or not k or self.cuts[k - 1] not in self.entries or not self._inside(a):
                return text
            return self._offset(label(self.cuts[k - 1]), a - self.cuts[k - 1])

        return name

    # comments

    def _callers(self, a):
        """``(field text, reachability lines)`` of what leads to ``a``."""
        if not self._inside(a):
            return "", []
        by = {}
        for x in self.refs.get(a, ()):
            by.setdefault(x.kind if not _refers(x) else "code", set()).add(x.pc)
        if "code" in by:
            sites = sorted(by["code"])
            shown = (
                "$%04X" % pc + " " * (pc in self.names) + self.names.get(pc, "") for pc in sites
            )
            return "%d code sites: %s" % (len(sites), _listed(shown, 8, "+%d more")), []
        out = []
        for pc in by.get("fall", ()):
            out.append("fall-through from %s (%d bytes earlier)" % (self._site(pc), a - pc))
        if "apparent" in by:
            out = out or ["none"]
            out.append(_listed(map(self._in, sorted(by["apparent"])), 4, "... +%d more"))
        labels = ("code edges:", "apparent (from data):")
        return "", ["%-20s %s" % row for row in zip(labels, out)]

    def _header(self, a):
        """The comment block of an annotated instruction."""
        body = self.known.facts.get(a, {}) | {k: v for k, v in self.entries[a].items() if v}
        called, reach = self._callers(a)
        body.setdefault("callers", called)
        out = ["", *(self.note(t) for t in (_RULE, "$%04X  %s" % (a, self.names[a]), _RULE))]
        out += [self.note(body["role"])] if "role" in body else []
        shown = []
        for key, label in _FIELDS:
            if isinstance(body.get(key), dict):
                kind, rows = _values(body)
                shown += [label + ":" + kind, *rows]
            elif body.get(key):
                shown.append("%-*s %s" % (_PAD, label + ":", body[key]))
        for lines in (shown, reach, _paragraphs(body.get("notes", ""))):
            out += self._indented(["", *lines]) if any(lines) else []
        return out

    def _patched(self, pc):
        """The comments on what rewrites the instruction at ``pc``."""
        mn = self.code[pc].mn
        for table, patch in (
            (table, self.patches.get(table, {}).get(pc)) for table in PATCHES[::-1]
        ):
            if patch is None:
                continue
            sources = ", ".join("$%04X" % a for a in patch.get("patch_sources", ()))
            lines = ["Patched at: " + (sources or "(unknown)")]
            said = [x for x in (patch.get("description") or "").strip().split("\n") if x]
            targets, width = patch.get("targets", ()), 32
            if table == "smc_opcode":
                head, width = "OPCODE — instruction TYPE changes at runtime", 28
                mn = patch.get("current_mnem", mn)
                if patch.get("candidate_opcodes"):
                    lines.append(
                        "%s can flip to: %s" % (mn, " / ".join(patch["candidate_opcodes"]))
                    )
                elif patch.get("inconclusive"):
                    lines.append(mn + " writer-source inconclusive (register-sourced or chained)")
            elif table == "smc_branch":
                head = "branch — static target is the unpatched default"
            else:
                known = "%d catalogued targets" % len(targets)
                head = "%s (%s)" % (mn, known if targets else "targets uncatalogued")
                lines, said = lines + said, []
            if targets:
                lines.append("When patched, jumps to:" if table == "smc_opcode" else "Targets:")
            for t in targets:
                context = "  [%s]" % t["context"] if t.get("context") else ""
                lines.append("  $%04X  %-*s%s" % (t["addr"], width, t.get("name", ""), context))
            yield self.note("──── SMC-patched %s ────" % head)
            yield from self._indented(lines + said)

    # sections

    def _title(self):
        source, syntax = self.project.raw.get("source", {}), self.syntax
        title = source.get(
            "title", "$%04X-$%04X" % (self.lst.spans[0][0], self.lst.spans[-1][1] - 1)
        )
        out = [*map(self.note, title.split("\n")), syntax.cpu]
        out += (
            map(self.note, source["overview"].rstrip("\n").split("\n"))
            if "overview" in source
            else ()
        )
        return [*out, ""]

    def _maps(self):
        maps = self.project.raw.get("map", ())
        if not maps:
            return []
        out = [*self._heading("map", "MEMORY MAP"), self.note()]
        for m in maps:
            bands = [(*self._span(b), b["text"], b["kind"]) for b in m.get("bands", ())]
            bands += self._bands() if m.get("image") else ()
            out += map(self.note, m["text"].split("\n")) if "text" in m else ()
            end = address(m.get("end_excl", "$0")) or 0x10000
            out += [self.note(s) for s in _map(sorted(bands), end)] + [self.note()]
        return [*out, self.note(_RULE), ""]

    def _bands(self):
        """The spans as bands of data segments and the code between them."""
        segments = [s for s in self.project.segments if not s["instances"]]
        named = [a for a in self.annotated if a in self.given]
        for low, hi in self.lst.spans:
            lo = low
            inside = [s for s in segments if s["start"] < hi and s["end_excl"] > lo]
            for seg in [*inside, {"start": hi, "end_excl": hi}]:
                start, end = max(seg["start"], low), min(seg["end_excl"], hi)
                if lo < start:
                    first = next((self.given[a] for a in named if lo <= a < start), None)
                    yield lo, start, "code" + " (first: %s)" % first * bool(first), "code"
                if start < end:
                    zero = 100 * int((self.lst.mem[start:end] == 0).sum()) // (end - start)
                    yield start, end, seg["name"] + " (~%d%% zero)" % zero * (zero >= 50), "data"
                lo = max(lo, end)

    def _instances(self):
        """The records that lie over code, each a scope that places labels and no bytes."""
        segments = [s for s in self.project.segments if s["instances"]]
        if not segments:
            return []
        out, placed = self._heading("instances", "RECORDS OVER CODE"), {}
        for seg in segments:
            placed.setdefault(seg["struct"]["name"], []).extend(seg["instances"])
        for seg in segments:
            record = seg["struct"]
            if record["name"] in placed:
                out += ["", *map(self.note, _record(record, placed.pop(record["name"]))), ""]
            out += ["", self.note("  %s: %s" % (seg["name"], seg.get("comment", "")))]
            for name, a in seg["instances"]:
                out += self._instance(record, name, a)
        return [*out, ""]

    def _instance(self, record, name, a):
        syntax = self.syntax
        if not syntax.virtual:
            fields = [
                (name, 0, {}),
                *((name + syntax.member + f["name"], f["offset"], f) for f in record["fields"]),
            ]
            return [self._equate(n, a + k) + self._remark(f) for n, k, f in fields]
        out, at = [syntax.virtual[0] % a, syntax.scope[0] % name], 0
        for f in record["fields"]:
            if f["offset"] > at:
                out.append(" " * 12 + syntax.fill % (f["offset"] - at, "0"))
            text = ("+$%02X  %s" % (f["offset"], f.get("comment", ""))).rstrip()
            out.append(self._beside("%-20s %s 0" % (f["name"] + ":", syntax.byte), text))
            at = f["offset"] + f.get("size", 1)
        if at < record["size"]:
            rest = "+$%02X..$%02X (unnamed tail)" % (at, record["size"] - 1)
            out.append(self._beside(" " * 12 + syntax.fill % (record["size"] - at, "0"), rest))
        return [*out, syntax.scope[1], *syntax.virtual[1:]]

    def _remark(self, f):
        return "    " + self.note(f["comment"]) if f.get("comment") else ""

    def _records(self):
        """The sizes and field offsets of the records data segments repeat."""
        segments = [s for s in self.project.segments if s["struct"] and not s["instances"]]
        if not segments:
            return []
        out, done = self._heading("records", "RECORDS"), set()
        for seg in segments:
            record, box = seg["struct"], seg.get("container")
            name, size = record["name"], record["size"]
            if box:
                about = "%s[%s]  (%s_size = %d, %s_size = %d)"
                about %= box["name"], box["element_count"], box["name"], box["size"], name, size
            else:
                about = "%s[]  (%s_size = %d; no fixed container — single-level array)" % (
                    name,
                    name,
                    size,
                )
            out += ["", self.note("%s: %s" % (seg["name"], about))]
            if box and box["name"] not in done:
                out.append(self._equate(box["name"] + "_size", box["size"], 40))
                done.add(box["name"])
            if name not in done:
                out += [
                    "",
                    *map(self.note, _record(record)),
                    "",
                    self._equate(name + "_size", size, 40),
                ]
                for f in record["fields"]:
                    out.append(
                        self._equate(name + "_" + f["name"], f["offset"], 40) + self._remark(f)
                    )
                done.add(name)
        return [*out, ""]

    def _constants(self):
        named = self.project.constants(self.lst.mem)
        if not named:
            return []
        out = self._heading("constants", "CONSTANTS")
        return [*out, *(self._equate(name, named[name], 40) for name in sorted(named)), ""]

    def _equates(self):
        """The names that label no instruction."""
        out = self._heading("equates", "EQUATES")
        bands = [(address(b["start"]), b["heading"]) for b in self.project.raw.get("band", ())]
        given, constants = self.project.value_names(), set()
        places = sorted(self.names.keys() - self.code.keys() - self.placed.keys())
        for band, at in groupby(places, lambda a: bisect_right(bands, (a, "\U0010ffff"))):
            if band:
                heading = "── %s " % bands[band - 1][1]
                out += ["", self.note(heading + "─" * max(1, 71 - len(heading)))]
            for a in at:
                out.append(self._equate(self.names[a], a))
                for value, name in sorted(given.get(a, {}).items()):
                    out += [self._equate(name, value, 24, 2)] if name not in constants else []
                    constants.add(name)
                out += self._indented(self._about(self.entries.get(a, {})) + self._callers(a)[1])
        return [*out, ""]

    @staticmethod
    def _about(body):
        """The values and notes of a name that labels no instruction."""
        out = []
        if isinstance(body.get("values"), dict):
            kind, rows = _values(body)
            out += ["values:" + kind, *rows]
        for key in ("values", "notes"):
            if isinstance(body.get(key), str) and body[key]:
                lines = _paragraphs(body[key])
                one = len(lines) == 1
                out += [key + ": " + lines[0]] if one else [key + ":"]
                out += [] if one else ["  " + line if line else "" for line in lines]
        return out

    # body

    def _rows(self, lo, hi):
        """The data ``[lo, hi)`` as rows, a run of one byte or of one row as a fill."""
        data = self.lst.mem[lo:hi]
        edges = [0, *(np.flatnonzero(np.diff(data)) + 1).tolist(), hi - lo]
        runs = [(a, b) for a, b in zip(edges, edges[1:]) if b - a >= _FILL]
        at = 0
        for a, b in [*runs, (hi - lo, hi - lo)]:
            rows = ((k, data[k : min(k + _ROW, a)].tobytes()) for k in range(at, a, _ROW))
            for row, group in groupby(rows, lambda kv: kv[1]):
                same = [lo + k for k, _ in group]
                if len(same) < _ROWS:
                    yield from (self._bytes(row, k) for k in same)
                    continue
                n = len(same) - 2
                yield self._bytes(row, same[0])
                where = "$%04X-$%04X (%d identical rows)" % (same[1], same[-2], n)
                yield from self._repeat(row, n, where)
                yield self._bytes(row, same[-1])
            if b > a:
                where = "$%04X-$%04X" % (lo + a, lo + b - 1)
                yield self._beside(_INDENT + self.syntax.fill % (b - a, "$%02X" % data[a]), where)
            at = b

    def _bytes(self, data, a=None, text=""):
        line = _INDENT + self.syntax.byte + " " + ", ".join("$%02X" % b for b in data)
        return line if a is None else self._beside(line, "$%04X%s" % (a, text))

    def _repeat(self, row, n, where):
        """``row`` ``n`` times."""
        syntax = self.syntax
        period = min(p for p in (1, 2, 4, 8, 16) if row == row[:p] * (16 // p))
        if syntax.cycle:
            text = "$%02X" % row[period - 1]
            for k in reversed(range(period - 1)):
                text = syntax.cycle % (period, k, row[k], text)
            yield self._beside(_INDENT + syntax.fill % (n * _ROW, text), where)
        else:
            yield _INDENT + self.note(where)
            yield from self._times(self._bytes(row), n)

    def _times(self, line, n):
        if not self.syntax.repeat or n == 1:
            return [line] * n
        return [_INDENT + self.syntax.repeat[0] % n, line, _INDENT + self.syntax.repeat[1]]

    def _literal(self, a, runs):
        """The declared runs at ``a``."""
        syntax = self.syntax
        text = runs[0][2]
        if text and syntax.text:
            said, wanted = text
            if wanted != self.encoding:
                self.encoding = wanted
                yield _INDENT + syntax.encoding[wanted]
            line = _INDENT + syntax.text % said.replace("\\", "\\\\").replace('"', '\\"')
            if runs[0][1] == 1:
                yield self._beside(line, "$%04X" % a)
                return
            yield _INDENT + self.note("$%04X" % a)
            yield from self._times(line, runs[0][1])
            return
        yield _INDENT + self.note("$%04X" % a + (' "%s"' % text[0] if text else ""))
        for data, n, _ in runs:
            if len(data) == 1 and n > 1:
                yield _INDENT + syntax.fill % (n, "$%02X" % data[0])
            else:
                yield from self._times(self._bytes(data), n)

    def _segment(self, seg):
        about = seg["name"], seg["start"], seg["end_excl"] - 1, seg["end_excl"] - seg["start"]
        head = "SEGMENT  %s  ($%04X-$%04X, %d bytes, element_size=%d)"
        yield ""
        yield self.note(_RULE)
        yield self.note(head % (*about, seg.get("element_size", 1)))
        if seg.get("comment"):
            yield from self._indented(seg["comment"].split("\n"))
        yield self.note(_RULE)

    def _instruction(self, pc, block):
        insn, syntax = self.code[pc], self.syntax
        inline = self.inline.get(pc)
        if inline:
            yield self.note("    " + inline)
        yield from map(self.note, self.known.above.get(pc, ()))
        yield from self._patched(pc)
        text = _insn(insn, self._operand(insn, block), syntax, self.code)
        own = self._is_placed(pc) or pc == block and syntax.scope
        label = "" if own else self.local.get(pc) or self.names.get(pc)
        beside = [*filter(None, [self.said.get(pc)]), *self.known.beside.get(pc, ())]
        if text is None:
            text = syntax.byte + " " + ", ".join("$%02X" % b for b in self.lst.mem[pc : insn.end])
            beside.insert(0, _plain(insn))
        mn, _, operand = text.partition(" ")
        if insn.mode == "imm" and pc + 1 in self.names:
            beside.append("; ← " + self.names[pc + 1])
        elif insn.mode == "imm" and pc + 1 in self.stored:
            beside.append("; ← (SMC operand at $%04X, no name)" % (pc + 1))
        label = label + syntax.suffix if label else ""
        line = "%-26s %-4s %s" % (label, mn, operand)
        yield self._beside(line.rstrip(), "  ".join(["$%04X" % pc, *beside]))

    def _body(self, lo, hi):
        """The span ``[lo, hi)``."""
        segments = [s for s in self.project.segments if not s["instances"]]
        starts, ends = ({s[key]: s for s in segments} for key in ("start", "end_excl"))
        literals = self.project.literals()
        stops = sorted({hi, *(a for a in (*self.code, *starts, *ends, *literals) if lo < a < hi)})
        a, block, scope = lo, None, self.syntax.scope
        yield ""
        while a < hi:
            if a in starts:
                yield from self._segment(starts[a])
            insn = self.code.get(a)
            if a in literals:
                yield from self._literal(a, literals[a])
                a += sum(len(data) * n for data, n, _ in literals[a])
            elif insn is not None and insn.end <= hi:
                if a in self.titled:
                    if block is not None and scope:
                        yield scope[1]
                    yield from self._header(a)
                    if scope:
                        yield scope[0] % self.names[a]
                    block = a
                yield from self._instruction(a, block)
                a = insn.end
            else:
                stop = stops[bisect_right(stops, a)]
                yield from self._rows(a, stop)
                a = stop
            if a in ends:
                yield self.note("─── end segment %s ───" % ends[a]["name"])
                yield ""
        if block is not None and scope:
            yield scope[1]

    def render(self):
        """The whole source."""
        blocks = {lo: self._body(lo, hi) for lo, hi in self.lst.spans}
        head = [
            self._title,
            self._maps,
            self._instances,
            self._records,
            self._constants,
            self._equates,
        ]
        out = [line for section in head for line in section()]
        return "\n".join([*out[:-1], *_blocks(self.lst, blocks, self.dialect, self.syntax)]) + "\n"


def document(lst, project, *, dialect="acme", known=None):
    """The source of ``lst`` documented with ``project`` and what ``known`` adds."""
    lst = replace(lst, insns=lst.primary(), overlaps={})
    return _Document(lst, project, dialect, known or Known()).render()
