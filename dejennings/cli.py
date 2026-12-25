"""dejennings: disassemble, cross-reference, search, summarise and trace C64 programs."""

from __future__ import annotations

import argparse
from dataclasses import replace
import json
import re
import sys

from . import browse
from .acme import DIALECTS, roundtrip, source
from .patterns import Pattern, find
from .info import summary, summary_text
from .labels import read_symbols
from .linear import linear
from .load import LoadError, load
from .model import Copy, Extent, Oracle
from .render import text
from .sections import listings, sections
from .space import SPACES, verified_roms
from .xref import xrefs

__all__ = ["FrontEnd", "main", "oracle_from_json"]


class CliError(Exception):
    """A usage error reported without a traceback."""


class FrontEnd:
    """A front end's hooks into :func:`main` (docs/api.md, *CLI*). Subclass it and override
    any of: :meth:`options` adds the front end's options to every command (and its help),
    :meth:`load` gives IMAGE's ``Image``, :meth:`facts` gives the run facts and extents,
    :meth:`copies` the blocks the run copied and :meth:`notes` comments on rows.
    Each may raise :class:`~dejennings.load.LoadError`, reported as a usage error."""

    #: The heading of the front end's options in each command's help.
    title = "front-end options"

    def options(self, group):
        """Add the front end's options to ``group`` (an ``argparse`` argument group)."""
        del group

    def load(self, args, loader, path, base, kind):
        """IMAGE's ``Image`` and entries: ``loader(path, base, kind)`` by default; ``args``
        holds every option, the front end's included."""
        del args
        return loader(path, base, kind)

    def names(self, args, img):
        """Address names supplied by the front end before --labels and -D."""
        del args, img
        return {}

    def facts(self, args, img):
        """``(oracle, extents)`` of ``img`` once ``--overlay`` and ``--entry`` are in place:
        an :class:`~dejennings.model.Oracle` (``None``: none) and a list of
        :class:`~dejennings.model.Extent`, added to those of ``--facts`` and ``--extents``."""
        del args, img
        return None, []

    def stages(self, args, img):
        """The run's stages (:class:`~dejennings.sections.Stage`, or what
        :meth:`~dejennings.sections.Stage.of` reads): one listing each instead of one."""
        del args, img
        return []

    def spaces(self, args, img):
        """``{key: (Image, Oracle or None)}`` of other address spaces to list (a drive's)."""
        del args, img
        return {}

    def notes(self, args, img):
        """``{address: [comment text]}`` put on each listing's row at that address (and an
        entry's ``info`` line); comments only, the bytes are unchanged."""
        del args, img
        return {}

    def section_notes(self, args, img):
        """Per-listing overrides of notes, keyed as in listings()."""
        del args, img
        return {}

    def copies(self, args, img):
        """A list of :class:`~dejennings.model.Copy` the run made of ``img``, added to those
        of ``--copy``."""
        del args, img
        return []


def _addr(spec, names=None):
    names = names or {}
    m = re.fullmatch(r"\s*([^+\-\s]+)\s*(?:([+-])\s*(\S+))?\s*", spec)
    if m is None:
        raise CliError("bad address: %r" % spec)
    try:
        v = names[m[1]] if m[1] in names else int(m[1].lstrip("$").removeprefix("0x"), 16)
        if m[2]:
            v += int(m[3].lstrip("$"), 16) * (1 if m[2] == "+" else -1)
    except ValueError as e:
        raise CliError("bad address or unknown label: %r" % spec) from e
    if not 0 <= v <= 0x10000:
        raise CliError("address out of range: %r" % spec)
    return v


def _range(spec, names, count):
    """``(lo, hi)`` of ``LO:HI``/``LO-HI``, ``LO+N`` or a bare ``LO`` (``count`` bytes)."""
    if ":" in spec or "-" in spec:
        lo, _, hi = spec.partition(":") if ":" in spec else spec.rpartition("-")
        return _addr(lo, names), _addr(hi, names)
    if "+" in spec:
        lo, _, n = spec.rpartition("+")
        return _addr(lo, names), min(0x10000, _addr(lo, names) + int(n))
    lo = _addr(spec, names)
    return lo, min(0x10000, lo + count)


def _copy(spec):
    """The :class:`Copy` of ``SRC:DST+N`` (hex)."""
    src, _, rest = spec.partition(":")
    dst, plus, n = rest.rpartition("+")
    if not plus:
        raise CliError("--copy wants SRC:DST+N: %r" % spec)
    try:
        return Copy(_addr(src), _addr(dst), _addr(n))
    except ValueError as e:
        raise CliError("bad copy %r: %s" % (spec, e)) from e


def oracle_from_json(data):
    """An :class:`~dejennings.model.Oracle` from plain JSON (docs/api.md, *Oracle*)."""
    return Oracle(
        executed=frozenset(data.get("executed", ())),
        edges=frozenset(tuple(e) for e in data.get("edges", ())),
        fetches={int(a): frozenset(v) for a, v in data.get("fetches", {}).items()},
        accesses={(pc, bool(st)): frozenset(at) for pc, st, at in data.get("accesses", ())},
        entries=frozenset(int(a) for a in data.get("entries", ())),
        entry_kinds={int(a): k for a, k in data.get("entry_kinds", {}).items()},
    )


def _json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as e:
        raise CliError(str(e)) from e


def _context(args, loader, front):
    try:
        base = None if args.base is None else _addr(args.base)
        img = front.load(args, loader, args.image, base, args.kind)
        img.space = args.space or img.space
        for spec in args.overlay:
            path, _, at = spec.rpartition("@")
            with open(path, "rb") as f:
                img.place(_addr(at), f.read())
        names = dict(front.names(args, img))
        for path in args.labels:
            names.update(read_symbols(path))
    except (OSError, ValueError) as e:
        raise CliError(str(e)) from e
    for d in args.define:
        name, eq, value = d.partition("=")
        if not eq:
            raise CliError("-D wants NAME=ADDR: %r" % d)
        names[_addr(value)] = name
    for e in args.entry:
        img.entry(_addr(e, {n: a for a, n in names.items()}), "entry")
    oracle = oracle_from_json(_json(args.facts)) if args.facts else None
    extents = [Extent(**e) for e in _json(args.extents)] if args.extents else []
    try:
        given, more = front.facts(args, img)
        args.copies = [_copy(c) for c in args.copy] + list(front.copies(args, img))
        args.stages, args.spaces = list(front.stages(args, img)), dict(front.spaces(args, img))
        args.section_notes = dict(front.section_notes(args, img))
        args.notes = {int(a) & 0xFFFF: list(t) for a, t in dict(front.notes(args, img)).items()}
    except LoadError as e:
        raise CliError(str(e)) from e
    if given is not None and oracle is not None:
        raise CliError("the run gives the facts: drop --facts")
    return img, names, given if oracle is None else oracle, extents + list(more)


def _roms(args, spaces):
    if not getattr(args, "roms", False):
        return {}
    try:
        return {s: verified_roms(s) for s in sorted(spaces)}
    except (OSError, ValueError, RuntimeError) as e:
        raise CliError("--roms: %s" % e) from e


def _listings(args, img, names, oracle, extents):
    """``{key: Listing}`` of the command's image, stages, other spaces and ROM code."""
    if getattr(args, "linear", False):
        lst = linear(img, extents=extents, names=names)
        return {img.space: replace(lst, notes=args.notes) if args.notes else lst}
    spaces = {img.space} | {other.space for other, _ in args.spaces.values()}
    got = listings(
        img,
        oracle=oracle,
        stages=args.stages,
        roms=_roms(args, spaces),
        spaces=args.spaces,
        extents=extents,
        resolve=not args.no_resolve,
        prune=not args.no_prune,
        follow_rom=args.follow_rom,
        names=names,
        progress=sys.stderr.isatty(),
        copies=args.copies,
    )
    for key, listing in got.items():
        default = args.notes if listing.space == img.space else {}
        notes = args.section_notes.get(key, default)
        if notes:
            got[key] = replace(listing, notes=notes)
    return got


def _heading(lsts, key):
    return "; ==== %s (%s) ====" % (key, lsts[key].space) if len(lsts) > 1 else None


def cmd_dis(args, img, names, oracle, extents):
    lsts = _listings(args, img, names, oracle, extents)
    if args.dialect != "acme":
        if not args.source:
            raise CliError("--dialect requires --source")
        if args.check and args.dialect != "kickass":
            raise CliError("--check requires ACME or Kick Assembler source")
        if len(lsts) != 1:
            raise CliError("export one listing at a time with --dialect")
    if args.html or args.dot:
        if args.source or args.check or args.ranges or args.html and args.dot:
            raise CliError("choose --html or --dot alone for a complete listing")
        lines = (
            browse.html(lsts, show_bytes=not args.no_bytes)
            if args.html
            else browse.dot(lsts, args.dot == "calls")
        )
        for line in lines:
            print(line)
        return
    if args.source:
        for lst in lsts.values():
            if args.check:
                roundtrip(lst, dialect=args.dialect)
        try:
            sys.stdout.write(sections(lsts, lambda lst: source(lst, dialect=args.dialect)))
        except ValueError as exc:
            raise CliError(str(exc)) from exc
        return
    for key, lst in lsts.items():
        if _heading(lsts, key):
            print(_heading(lsts, key))
        inv = {n: a for a, n in lst.labels.items()}
        windows = [_range(r, inv, args.count) for r in args.ranges]
        for line in text(lst, bytes_column=not args.no_bytes).splitlines():
            a = int(line[:4], 16)
            if not windows or any(lo <= a < hi for lo, hi in windows):
                print(line)


def cmd_xref(args, img, names, oracle, extents):
    lsts = _listings(args, img, names, oracle, extents)
    for key, lst in lsts.items():
        if _heading(lsts, key):
            print(_heading(lsts, key))
        inv = {n: a for a, n in lst.labels.items()} | {n: a for a, n in names.items()}
        want = [(a, a + 1) for a in (_addr(t, inv) for t in args.addresses)]
        want += [_range(r, inv, 1) for r in args.range]
        for x in xrefs(lst):
            if want and not any(lo <= x.addr < hi for lo, hi in want):
                continue
            if args.io and x.io is None:
                continue
            fact = "  fact" if x.fact else ""
            print("%04X  %04X  %-7s %s%s" % (x.addr, x.pc, x.kind, x.io or "", fact))


def cmd_find(args, img, names, oracle, extents):
    del names, oracle, extents
    if args.text is not None:
        spec = args.text.encode("latin-1").hex()
    else:
        spec = " ".join(args.pattern)
    try:
        pat = Pattern(spec)
    except ValueError as e:
        raise CliError("bad pattern: %s" % e) from e
    # pylint: disable-next=import-outside-toplevel
    from .decode import insn_text

    for lo, hi in img.merged():
        for m in find(img.mem, pat, lo, hi):
            caps = "".join(" %s=$%0*X" % (n, 2 * w, m.captures[n]) for n, _, w in pat.captures)
            dis = "  " + insn_text(img.mem, m.addr, upper=True)[1] if args.dis else ""
            print("%04X%s%s" % (m.addr, caps, dis))


def cmd_info(args, img, names, oracle, extents):
    lsts = _listings(args, img, names, oracle, extents)
    got = {k: summary(lst, img if k == img.space else None) for k, lst in lsts.items()}
    if args.json:
        sys.stdout.write(
            json.dumps(got if len(got) > 1 else next(iter(got.values())), indent=1) + "\n"
        )
        return
    for key, s in got.items():
        if _heading(lsts, key):
            print(_heading(lsts, key))
        sys.stdout.write(summary_text(s))


def cmd_hex(args, img, names, oracle, extents):
    del oracle, extents
    windows = [_range(r, {n: a for a, n in names.items()}, 256) for r in args.ranges]
    for lo, hi in windows or img.merged():
        for a in range(lo, hi, 16):
            row = img.mem[a : min(a + 16, hi)]
            asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
            print("%04X  %-47s  %s" % (a, " ".join("%02X" % b for b in row), asc))


def cmd_trace(args, img, names, oracle, extents):
    del oracle, extents
    # pylint: disable-next=import-outside-toplevel
    from .trace import run_calls

    calls = []
    inv = {n: a for a, n in names.items()}
    init = next((a for a, w in img.entries.items() if w in ("init", "sys", "pc")), None)
    if args.init is not None:
        if init is None:
            raise CliError("no init entry: give --call")
        calls.append(("INIT", init, (_addr(args.init) & 0xFF if args.init else 0, 0, 0)))
    for spec in args.call:
        addr, *regs = spec.split(":")
        regs = [_addr(r) & 0xFF for r in regs] + [0, 0, 0]
        calls.append((addr, _addr(addr, inv), tuple(regs[:3])))
    play = next((a for a, w in img.entries.items() if w == "play"), None)
    if args.play and play is None:
        raise CliError("no play entry")
    if not calls and not args.play:
        raise CliError("nothing to run: give --call, --init or --play")
    plays = [("PLAY", play, (0, 0, 0))] * args.play
    out = run_calls(img.mem, calls, plays, args.max_cycles, names, args.quiet)
    for line in out:
        print(line)


_RANGES = (("ranges",), {"nargs": "*", "metavar": "RANGE", "help": "LO:HI, LO-HI, LO+N or LO"})
_DESCENT = [
    (("--linear",), {"action": "store_true", "help": "linear sweep of the segments"}),
    (("--no-prune",), {"action": "store_true", "help": "follow unreachable branch sides"}),
    (("--no-resolve",), {"action": "store_true", "help": "no static jump-table resolution"}),
    (("--follow-rom",), {"action": "store_true", "help": "decode into banked-in ROM"}),
    (("--roms",), {"action": "store_true", "help": "list executed ROM code from verified ROMs"}),
]
_COMMANDS = {
    "dis": (
        cmd_dis,
        "annotated listing (or ACME source) by recursive descent",
        [
            _RANGES,
            (("-n", "--count"), {"type": int, "default": 64, "help": "bytes for a bare LO"}),
            (("--no-bytes",), {"action": "store_true"}),
            (("--html",), {"action": "store_true", "help": "self-contained linked listing"}),
            (
                ("--dot",),
                {"choices": ("cfg", "calls"), "help": "Graphviz control flow or call graph"},
            ),
            (("--source",), {"action": "store_true", "help": "emit assembler source"}),
            (("--dialect",), {"choices": tuple(DIALECTS), "default": "acme"}),
            (("--check",), {"action": "store_true", "help": "with --source: prove round trip"}),
        ]
        + _DESCENT,
    ),
    "xref": (
        cmd_xref,
        "instructions referencing addresses",
        [
            (("addresses",), {"nargs": "*", "metavar": "ADDR"}),
            (("--range",), {"action": "append", "default": [], "metavar": "LO:HI"}),
            (("--io",), {"action": "store_true", "help": "only I/O register accesses"}),
        ]
        + _DESCENT,
    ),
    "find": (
        cmd_find,
        "search for a byte pattern (?? wildcards, {name} and {name:w} captures) or text",
        [
            (("pattern",), {"nargs": "*", "metavar": "PATTERN"}),
            (("--text",), {}),
            (("--dis",), {"action": "store_true", "help": "disassemble at each match"}),
        ],
    ),
    "info": (
        cmd_info,
        "segments, entries, code and data, I/O, SMC, vectors, unresolved jumps",
        [(("--json",), {"action": "store_true"})] + _DESCENT,
    ),
    "hex": (cmd_hex, "hex dump", [_RANGES]),
    "trace": (
        cmd_trace,
        "run calls on jennings and print each instruction",
        [
            (("--call",), {"action": "append", "default": [], "metavar": "ADDR[:A[:X[:Y]]]"}),
            (("--init",), {"nargs": "?", "const": "", "metavar": "A"}),
            (("--play",), {"type": int, "default": 0, "metavar": "N"}),
            (("--max-cycles",), {"type": int, "default": 1_000_000}),
            (("--quiet",), {"action": "store_true", "help": "summaries only"}),
        ],
    ),
}


def _parser(prog, front=None):
    front = front or FrontEnd()
    image = argparse.ArgumentParser(add_help=False)
    image.add_argument("image", metavar="IMAGE", help="PRG, VICE snapshot, dump or PATH@ADDR")
    image.add_argument("--base", metavar="ADDR", help="raw load address")
    image.add_argument("--kind", choices=("prg", "vsf", "dump", "raw"))
    image.add_argument("--space", choices=SPACES, help="address space (default c64)")
    image.add_argument("--overlay", action="append", default=[], metavar="PATH@ADDR")
    image.add_argument("--labels", action="append", default=[], metavar="FILE")
    image.add_argument("-D", dest="define", action="append", default=[], metavar="NAME=ADDR")
    image.add_argument("--entry", action="append", default=[], metavar="ADDR")
    image.add_argument("--facts", metavar="JSON", help="oracle run facts")
    image.add_argument("--extents", metavar="JSON", help="memory extents")
    image.add_argument(
        "--copy", action="append", default=[], metavar="SRC:DST+N", help="the run copied a block"
    )
    front.options(image.add_argument_group(front.title))
    ap = argparse.ArgumentParser(prog=prog, description=__doc__)
    sub = ap.add_subparsers(dest="command", required=True)
    for name, (fn, help_, spec) in _COMMANDS.items():
        p = sub.add_parser(name, parents=[image], help=help_, description=help_)
        for flags, kw in spec:
            p.add_argument(*flags, **kw)
        p.set_defaults(fn=fn)
    return ap


def main(argv=None, loader=load, prog="dejennings", front=None):
    """Run a command. ``loader(path, base, kind)`` gives the :class:`~dejennings.load.Image`
    of IMAGE and its entries (default :func:`~dejennings.load.load`), raising
    :class:`~dejennings.load.LoadError`: a container format's front end passes its own.
    ``front`` (a :class:`FrontEnd`) adds options, loading and run facts of its own."""
    front = front or FrontEnd()
    args = _parser(prog, front).parse_args(argv)
    try:
        args.fn(args, *_context(args, loader, front))
    except CliError as e:
        print("%s: error: %s" % (prog, e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
