"""Address labels from assembler and linker debug files."""

import csv
import re
from collections import defaultdict
from pathlib import Path

from jennings.image import read_labels

_FIELDS = re.compile(r'(\w+)=("[^"]*"|[^,]*)')


def _rows(lines, kinds):
    for line in lines:
        kind, _, fields = line.partition("\t")
        if kind in kinds:
            yield kind, {k: v.strip('"') for k, v in _FIELDS.findall(fields)}


def _ld65(lines):
    scopes, labels = {}, []
    for kind, row in _rows(lines, ("scope", "sym")):
        if kind == "scope":
            scopes[row["id"]] = row
        elif row.get("type") == "lab" and "val" in row:
            labels.append(row)
    for row in labels:
        names = [row["name"]]
        scope, seen = row.get("scope"), set()
        while scope in scopes:
            if scope in seen:
                raise ValueError("cyclic ld65 scope")
            seen.add(scope)
            parent = scopes[scope]
            if parent.get("name"):
                names.append(parent["name"])
            scope = parent.get("parent")
        yield "_".join(reversed(names)), int(row["val"], 0)


def _kick(text):
    # Source paths and breakpoint expressions may contain unescaped XML characters.
    block = re.search(r"<Labels\b[^>]*>(.*?)</Labels>", text, re.S)
    if block:
        for row in csv.reader(block[1].splitlines(), skipinitialspace=True):
            if len(row) >= 3:
                yield row[2].strip(), int(row[1].strip().removeprefix("$"), 16)


def read_names(source):
    """Read all unambiguous aliases from symbol text or a path, keyed by name."""
    if isinstance(source, Path) or "\n" not in str(source) and Path(str(source)).is_file():
        text = Path(source).read_text(encoding="latin-1")
    else:
        text = str(source)
    if "<C64debugger " in text:
        pairs = _kick(text)
    elif text.lstrip().startswith("version\tmajor="):
        pairs = _ld65(text.splitlines())
    else:
        return read_labels(re.sub(r"(?m)^\s*\.label[ \t]+", "", text))
    values = defaultdict(set)
    try:
        for name, addr in pairs:
            if name and 0 <= addr <= 0xFFFF:
                values[name].add(addr)
    except (KeyError, ValueError, csv.Error) as exc:
        raise ValueError("invalid debug symbols: %s" % exc) from exc
    return {n: next(iter(a)) for n, a in values.items() if len(a) == 1}


def read_lines(path):
    """Yield (address, source path, line) for each span of each line in an ld65 debug file.

    Source paths are resolved against the debug file's directory. A line without a span
    assembled no bytes and is skipped."""
    path = Path(path)
    tables = defaultdict(dict)
    for kind, row in _rows(
        path.read_text(encoding="latin-1").splitlines(), ("seg", "file", "line", "span")
    ):
        tables[kind][row.get("id")] = row
    try:
        for row in tables["line"].values():
            if "span" not in row:
                continue
            source = (path.parent / tables["file"][row["file"]]["name"]).resolve()
            for key in row["span"].split("+"):
                span = tables["span"][key]
                base = int(tables["seg"][span["seg"]]["start"], 0)
                yield base + int(span["start"], 0), source, int(row["line"])
    except (KeyError, ValueError) as exc:
        raise ValueError("invalid debug symbols: %s" % exc) from exc
