"""Annotations of a program as data: TOML tables of names, roles, notes, values, text, records and
patched instructions keyed by address, and the checks that they agree with each other, with the
image and with a listing (format in docs/annotations.md)."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from functools import cached_property, reduce
from operator import or_
from pathlib import Path
from typing import Mapping

from vagrant_moses.media import CHARSETS

from .graph import callers, unnamed
from .labels import IDENT
from .model import Extent

__all__ = ["PATCHES", "PROSE", "Project", "address", "encode"]

#: The text fields of an entry that a listing shows, in its order.
PROSE = (
    "role",
    "callers",
    "inputs",
    "outputs",
    "registers_clobbered",
    "variables_changed",
    "values",
    "notes",
)
#: The tables of patched instructions: transfer targets, branch offsets and opcodes.
PATCHES = ("smc_dispatch", "smc_branch", "smc_opcode")
KINDS = ("exhaustive", "flagset", "open")
_FACTS = ("name", "values_kind", "value_names", "inline_comments", "register_inputs", "bank")
_ENTRIES = ("function", "region")
_ADDRESSED = ("names", "entry", "refuted", "text", "byte_runs", "imm", "branch", "beside")
_KEYED = (*_ENTRIES, *PATCHES, *_ADDRESSED)
_HEX = re.compile(r"\$([0-9A-Fa-f]{1,4})\Z")
_REFERENCE = re.compile(r"(?<![0-9A-Za-z$])\$([0-9A-Fa-f]{4}|[0-9A-Fa-f]{2})(?![0-9A-Fa-f])")
_STATED = r"\b%s\b\s*(?:==|=|:|is set to|is|set to|<-|←|→)\s*\$([0-9A-Fa-f]{1,4})\b"
_COUNTED = re.compile(r"\s*(?:reached from )?(\d+) +(?:[A-Z/]+ +)?(?:sites?|callers?)\b", re.I)
_FIELD = re.compile(r"([a-z_]+)\s*=")


def address(text):
    """The number ``$XXXX`` stands for; ``ValueError`` for any other text."""
    m = _HEX.match(text) if isinstance(text, str) else None
    if m is None:
        raise ValueError("%r is not $ and one to four hex digits" % (text,))
    return int(m[1], 16)


def encode(text, encoding="none"):
    """The bytes of ``text``: ASCII for ``none``, C64 screen codes of the upper-case character
    set for ``screen``."""
    if encoding == "none":
        return text.encode("ascii")
    if encoding != "screen":
        raise ValueError("unknown encoding %r" % encoding)
    codes = [CHARSETS["screen"].find(c) for c in text.lower()]
    if text != text.upper() or -1 in codes:
        raise ValueError("no screen codes for %r" % text)
    return bytes(codes)


def _merge(old, new):
    out = dict(old)
    for key, value in new.items():
        if key not in out:
            out[key] = value
        elif isinstance(value, dict) and isinstance(out[key], dict):
            out[key] = _merge(out[key], value)
        elif isinstance(value, list) and isinstance(out[key], list):
            out[key] = out[key] + value
        else:
            raise ValueError("%s is given twice" % key)
    return out


@dataclass(frozen=True)
class Project:
    """The annotation tables ``raw`` of one program."""

    raw: Mapping

    @classmethod
    def load(cls, *paths):
        """The tables of the TOML files ``paths`` together, each value given once."""
        return cls(reduce(_merge, (tomllib.loads(Path(p).read_text("utf-8")) for p in paths), {}))

    @cached_property
    def _tables(self):
        return {
            table: {address(key): body for key, body in self.raw.get(table, {}).items()}
            for table in _KEYED
        }

    def table(self, name):
        """``{address: body}`` of a table keyed by address."""
        return self._tables[name]

    @cached_property
    def entries(self):
        """``{address: fields}`` of the functions and regions."""
        return self.table("function") | self.table("region")

    @cached_property
    def structs(self):
        """``{name: record}``, each with its ``name``, ``size`` and ``fields`` by offset."""
        return {
            name: {**body, "name": name, "fields": sorted(body["fields"], key=_offset)}
            for name, body in self.raw.get("struct", {}).items()
        }

    @cached_property
    def segments(self):
        """The data segments by start, addresses as numbers and ``struct`` as the record; one
        with ``instances``, ``[(name, address)]`` of records over code, ends after the last."""
        out = []
        for row in self.raw.get("segment", ()):
            start, record = address(row["start"]), self.structs.get(row.get("struct"))
            named = [
                (n, start + k * record["size"]) for k, n in enumerate(row.get("instances", ()))
            ]
            end = start + len(named) * record["size"] if named else address(row["end_excl"])
            whole = {"start": start, "end_excl": end, "struct": record, "instances": named}
            out.append(row | whole)
        return sorted(out, key=lambda row: row["start"])

    def names(self, known=()):
        """``{address: name}``: the entries' names, under ``known`` names such as those of
        registers, under those of ``names`` and ``entry``, the segments and the state
        variables."""
        out = self._entry_names() | dict(known) | self.table("names") | self.table("entry")
        out |= {s["start"]: s["name"] for s in self.segments}
        return out | {address(row["addr"]): row["name"] for row in self.raw.get("state", ())}

    def _entry_names(self):
        return {a: body["name"] for a, body in self.entries.items() if "name" in body}

    def extents(self):
        """The segments as :class:`~dejennings.model.Extent`, one that another starts inside
        ending there."""
        rows = [s for s in self.segments if not s["instances"]]
        ends = [s["start"] for s in rows[1:]] + [0x10000]
        return [
            Extent(s["start"], min(s["end_excl"], end), s.get("element_size", 1), s["name"])
            for s, end in zip(rows, ends)
        ]

    def prose(self, fields=PROSE):
        """``(address, field, text)`` of every filled text field a listing shows."""
        for a, body in sorted(self.entries.items()):
            for field in fields:
                if isinstance(body.get(field), str) and body[field]:
                    yield a, field, body[field]

    def value_names(self):
        """``{variable: {value: constant}}``."""
        return {
            a: {address(v): name for v, name in body["value_names"].items()}
            for a, body in self.entries.items()
            if "value_names" in body
        }

    def inline(self):
        """``{address: text}`` of the comments ahead of single instructions."""
        comments = (body.get("inline_comments", {}) for body in self.entries.values())
        return {address(pc): text for given in comments for pc, text in given.items()}

    def register_inputs(self):
        """``{function: {register: variable}}``: what the registers hold on entry."""
        at = {name: a for names in (self.names(), self._entry_names()) for a, name in names.items()}
        return {
            a: {reg.lower(): at[name] for reg, name in body["register_inputs"].items()}
            for a, body in self.entries.items()
            if "register_inputs" in body
        }

    def patches(self, table):
        """``{instruction: patch}`` of one of :data:`PATCHES`, its addresses as numbers."""
        return {
            a: {
                **body,
                "patch_sources": [address(pc) for pc in body.get("patch_sources", ())],
                "targets": [{**t, "addr": address(t["addr"])} for t in body.get("targets", ())],
            }
            for a, body in self.table(table).items()
        }

    def literals(self):
        """``{address: [(bytes, repeats, text)]}`` of the declared text and byte runs, ``text``
        ``(string, encoding)`` or ``None``."""
        out = {}
        for a, body in self.table("text").items():
            text = body["string"], body.get("encoding", "none")
            out[a] = [(encode(*text), body.get("reps", 1), text)]
        for a, body in self.table("byte_runs").items():
            out[a] = [
                (
                    bytes(map(address, run.get("bytes") or [run["byte"]])),
                    run.get("reps", run.get("count", 1)),
                    None,
                )
                for run in body["runs"]
            ]
        return out

    def constants(self, mem):
        """``{name: value}`` of the immediates ``imm`` names in ``mem``."""
        out = {}
        for pc, body in sorted(self.table("imm").items()):
            if out.setdefault(body["name"], int(mem[pc + 1])) != mem[pc + 1]:
                raise ValueError("$%04X: %s has another value elsewhere" % (pc, body["name"]))
        return out

    def holds(self, variable, value, mask=0xFFFF):
        """Whether ``value`` can be ``variable & mask``: one of its declared values, any union
        of them for a ``flagset``, and always zero."""
        body = self.entries.get(variable, {})
        kind = body.get("values_kind", KINDS[0])
        if (
            value == 0
            or value & ~mask
            or kind == "open"
            or not isinstance(body.get("values"), dict)
        ):
            return not value & ~mask
        declared = [address(v) for v in body["values"]]
        if kind == "flagset":
            return not value & ~reduce(or_, declared, 0)
        return value in {v & mask for v in declared}

    def _finder(self, names):
        """``f(line) -> [(match, name)]``: what prose cites as ``$XXXX``, and as ``$XX`` on a
        line naming one variable whose values have names."""
        constants = {self.entries[a]["name"]: v for a, v in self.value_names().items()}

        def find(line):
            words = constants.keys() & set(re.findall(r"\w+", line))
            values = constants[words.pop()] if len(words) == 1 else {}
            for m in _REFERENCE.finditer(line):
                name = (names if len(m[1]) == 4 else values).get(int(m[1], 16))
                if name:
                    yield m, name

        return find

    def renamed(self, text, names=None):
        """The annotation file ``text`` with the named addresses and values its prose cites in
        hex replaced by their names."""
        find = self._finder(self.names() if names is None else names)
        shown = quoted = False
        out = []
        for line in text.split("\n"):
            if not quoted:
                field = _FIELD.match(line)
                shown = field is not None and field[1] in PROSE
            quoted ^= line.count('"""') % 2 == 1
            for m, name in reversed(list(find(line)) if shown else []):
                line = line[: m.start()] + name + line[m.end() :]
            out.append(line)
        return "\n".join(out)

    def check(self, lst=None, names=None, constants=()):
        """What is wrong with the annotations, one line each: their shape and prose, and with
        ``lst`` its bytes, instructions, callers and unnamed data, and which of ``constants``
        (the analysis provider's, of its code) a variable cannot hold. ``names`` replaces
        :meth:`names`."""
        names = self.names() if names is None else names
        out = [*self._schema(names)]
        if not out:
            out = [*self._prose(names), *(self._listing(lst) if lst is not None else ())]
            out += self._impossible(names, constants)
        return out

    def _schema(self, names):
        rules = self.raw.get("check", {})
        known = {*PROSE, *_FACTS, *rules.get("private", ())}
        at = {}
        for a, name in sorted(names.items()):
            if not IDENT.match(name):
                yield "$%04X: %r is not an identifier" % (a, name)
            if at.setdefault(name, a) != a:
                yield "$%04X: %s is also at $%04X" % (a, name, at[name])
        named, constants = at.keys() | self._entry_names().values(), {}
        for a, body in sorted(self.entries.items()):
            for key in sorted(body.keys() - known):
                yield "$%04X.%s: unknown field" % (a, key)
            for key, pattern in rules.get("fields", {}).items():
                if not re.fullmatch(pattern, str(body.get(key, ""))):
                    yield "$%04X.%s: %r does not match %s" % (a, key, body.get(key), pattern)
            for value, name in body.get("value_names", {}).items():
                if name in named or constants.setdefault(name, value) != value:
                    yield "$%04X.value_names: %s has another value elsewhere" % (a, name)
            for problem in (*_values(body), *_registers(body, named)):
                yield "$%04X.%s" % (a, problem)
        for a, body in sorted(self.table("refuted").items()):
            if body.keys() & {"name", "role"} or not {"former_name", "ruling"} <= body.keys():
                yield "$%04X: a refuted entry has a former_name and a ruling, no name" % a

    def _prose(self, names):
        bans = [(re.compile(ban["pattern"]), ban) for ban in self.raw.get("ban", ())]
        stated = {
            a: re.compile(_STATED % re.escape(body["name"]), re.I)
            for a, body in self.entries.items()
            if isinstance(body.get("values"), dict)
        }
        find = self._finder(names)
        for a, field, text in self.prose():
            at = "$%04X.%s: " % (a, field)
            for pattern, ban in bans:
                if field in ban.get("fields", PROSE) and (m := pattern.search(text)):
                    yield at + "%s: %r" % (ban["why"], m[0])
            for variable, pattern in stated.items():
                for value in pattern.findall(text):
                    if not self.holds(variable, int(value, 16)):
                        yield at + "%s cannot be $%s" % (self.entries[variable]["name"], value)
            for line in text.split("\n"):
                yield from (at + "%s is %s" % (m[0], name) for m, name in find(line))

    def _listing(self, lst):
        code = lst.primary()
        for a, runs in sorted(self.literals().items()):
            data = b"".join(part * n for part, n, _ in runs)
            if bytes(lst.mem[a : a + len(data)]) != data:
                yield "$%04X: the image does not hold the declared bytes" % a
        at = {table: self.table(table) for table in ("imm", "branch", "beside", *PATCHES)}
        for table, given in (at | {"inline_comments": self.inline()}).items():
            for a in sorted(given.keys() - code.keys()):
                yield "$%04X: %s names no instruction" % (a, table)
        for a in sorted(at["imm"].keys() & code.keys()):
            if code[a].mode != "imm":
                yield "$%04X: imm names no immediate" % a
        try:
            self.constants(lst.mem)
        except ValueError as exc:
            yield str(exc)
        refs = callers(lst)
        for a, body in sorted(self.entries.items()):
            if m := _COUNTED.match(body.get("callers", "")):
                n = len({x.pc for x in refs.get(a, ()) if x.kind not in ("fall", "apparent")})
                if n != int(m[1]):
                    yield "$%04X.callers: %s stated, %d found" % (a, m[1], n)
        for lo, hi in unnamed(lst, self.entries):
            yield "$%04X-$%04X: data without an entry" % (lo, hi - 1)

    def _impossible(self, names, constants):
        for c in constants:
            if not self.holds(c.variable, c.value, c.mask):
                name = names.get(c.variable, "$%04X" % c.variable) + " & $%02X" % c.mask * (
                    c.mask != 0xFF
                )
                yield "$%04X: #$%02X is no value of %s" % (c.site, c.value, name)


def _offset(field):
    return field["offset"]


def _values(body):
    """The problems of an entry's values, their constants and its inline comments."""
    values, kind = body.get("values", {}), body.get("values_kind", KINDS[0])
    table = values if isinstance(values, dict) else {}
    constants, inline = body.get("value_names", {}), body.get("inline_comments", {})
    if kind not in KINDS or "values_kind" in body and not table:
        yield "values_kind: %r is not one of %s for a table of values" % (kind, KINDS)
    for key in (*table, *inline):
        if not _HEX.match(key):
            yield "%s: not $ and hex digits" % key
        elif kind == "flagset" and key in table and address(key).bit_count() != 1:
            yield "values: %s of a flagset is not a single bit" % key
    for key, name in constants.items():
        if key not in table or not IDENT.match(name) or list(constants.values()).count(name) > 1:
            yield "value_names: %s = %r is not a new name of a declared value" % (key, name)
    for text in (*table.values(), *inline.values()):
        if not text.strip() or "\n" in text:
            yield "%r is not one line" % text


def _registers(body, named):
    for reg, name in body.get("register_inputs", {}).items():
        if reg.lower() not in ("a", "x", "y") or name not in named:
            yield "register_inputs: %s = %r is not a register and a named variable" % (reg, name)
