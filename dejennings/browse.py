"""Self-contained listings and Graphviz graphs keyed by section and CPU address."""

from collections import defaultdict
from html import escape
from json import dumps
import re

from .render import lines
from .xref import xrefs

_HEAD = """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Disassembly</title>
<style>
body{margin:0;background:#111922;color:#deebf0;font:15px/1.6 system-ui}
header,section{padding:1rem max(1rem,4vw)}
header{background:#1c2b37}h1,h2{margin:0}a{color:#86d7ff;text-decoration:none}
a:hover,a:focus{text-decoration:underline}
nav a,summary{padding-right:1rem}summary{cursor:pointer}
article{display:grid;grid-template-columns:minmax(28em,1fr) 1fr;gap:1rem;
font:14px/1.65 monospace;border-left:3px solid transparent;padding-left:.6rem}
code{white-space:pre-wrap;overflow-wrap:anywhere}
article:hover{background:#1e303b}article:target{background:#504221;border-color:#ffca65}
.run{border-color:#59ccaa}.run a:first-child,b{color:#70e2bf}
aside{color:#adc0cf}small{font-size:inherit;color:#ffca65}
@media(max-width:780px){article{display:block}aside{padding-left:2rem}}
</style><body><header><h1>Disassembly</h1>
<p><b>Executed</b> rows have a green edge. <small>Observed</small> links come from the run.
Follow a reference and use Back to return.</p><nav>"""
_ADDRESS = re.compile(r"\$([\da-fA-F]{4})\b")


def _anchor(index, pc):
    return f"s{index}-{pc:04X}"


def _link(index, rows, addr, title):
    if addr not in rows:
        return title
    return f'<a href="#{_anchor(index,rows[addr])}">{title}</a>'


def _links(lst, index, rows):
    links = defaultdict(list)
    observed = lst.oracle.edges if lst.oracle else ()
    refs = {(r.pc, r.addr, r.kind): r.fact for r in xrefs(lst)}
    for pc, targets in lst.resolved.items():
        for addr in targets:
            refs[pc, addr, "resolved"] = (pc, addr) in observed
    for pc, addr in sorted(observed):
        if pc in lst.insns:
            refs[pc, addr, "flow"] = True
    for (pc, addr, kind), fact in refs.items():
        desc = f"<small>observed {kind}</small>" if fact else kind
        for at, target, arrow in ((pc, addr, "→"), (addr, pc, "←")):
            if at in rows:
                name = escape(lst.labels.get(target, ""))
                label = f"{name} ${target:04X}".strip()
                origin = f"${at:04X} " if at != rows[at] else ""
                links[rows[at]].append(
                    f"{origin}{desc} {arrow} " + _link(index, rows, target, label)
                )
    return links


def _section(index, key, lst, show_bytes):
    rows = {a: row.pc for row in lst.rows for a in range(row.pc, row.pc + row.n)}
    links = _links(lst, index, rows)
    yield f'<section id="s{index}"><h2>{escape(key)}</h2>'
    yield "<details><summary>Labels</summary><nav>"
    for addr, name in sorted(lst.labels.items()):
        if addr in rows:
            yield _link(index, rows, addr, f"{escape(name)} ${addr:04X}")
    yield "</nav></details>"

    def address(match):
        return _link(index, rows, int(match[1], 16), match[0])

    for row, line in lines(lst, show_bytes):
        pc = row.pc
        run = ' class="run"' if lst.oracle and pc in lst.oracle.executed else ""
        ident = _anchor(index, pc)
        body, sep, comments = escape(line[4:]).partition("  ; ")
        if row.kind == "insn":
            target = lst.insns[pc].ref
            name = lst.labels.get(target)
            if name and target in rows:
                before, found, after = body.rpartition(escape(name))
                if found:
                    body = before + _link(index, rows, target, found) + after
        body += sep + _ADDRESS.sub(address, comments)
        refs = " · ".join(links[pc])
        yield (
            f'<article id="{ident}"{run}><code><a href="#{ident}">{pc:04X}</a>{body}</code>'
            f"<aside>{refs}</aside></article>"
        )
    yield "</section>"


def html(listings, *, show_bytes=True):
    """One standalone HTML document with a separate address index per listing."""
    yield _HEAD
    for i, key in enumerate(listings):
        yield f'<a href="#s{i}">{escape(key)}</a>'
    yield "</nav></header>"
    for i, (key, lst) in enumerate(listings.items()):
        yield from _section(i, key, lst, show_bytes)
    yield "</body></html>"


def _calls(lst):
    """Attribute shared code to every reachable caller without entering callees."""
    targets = {p: i.target for p, i in lst.insns.items() if i.mn == "JSR" and i.target is not None}
    roots = set(lst.entries) | set(targets.values())
    succ = defaultdict(list)
    for a, b in lst.edges() - lst.unreachable.keys():
        succ[a].append(b)
    edges = set()
    for root in sorted(roots):
        stack, seen = [root], set()
        while stack:
            pc = stack.pop()
            if pc in seen:
                continue
            seen.add(pc)
            if pc in targets:
                edges.add((root, targets[pc], pc))
            stack.extend(succ.get(pc, ()))
    return roots, edges


def dot(listings, calls=False):
    """Graphviz DOT with clickable references into the corresponding HTML document."""
    yield "digraph disassembly {"
    for index, (key, lst) in enumerate(listings.items()):
        yield f"subgraph cluster_{index} {{"
        yield f"label={dumps(key)};"
        if calls:
            nodes, edges = _calls(lst)
        else:
            nodes = set(lst.insns)
            edges = {(p, q, p) for p, q in lst.edges(calls=True) - lst.unreachable.keys()}
        for src, dst, _ in edges:
            nodes.update((src, dst))
        for pc in sorted(nodes):
            label = f"${pc:04X} " + lst.labels.get(pc, "")
            if not calls and pc in lst.insns:
                label += " " + lst.insns[pc].mn
            node = _anchor(index, pc)
            url = f',URL="#{node}"' if pc in lst.insns and pc not in lst.overlaps else ""
            yield f'"{node}" [label={dumps(label.strip())}{url}];'
        for src, dst, site in sorted(edges):
            attrs = []
            if calls:
                attrs.append(f'label="${site:04X}"')
            if lst.oracle and (site, dst) in lst.oracle.edges:
                attrs.append('color="seagreen"')
            yield f'"{_anchor(index,src)}" -> "{_anchor(index,dst)}" [{",".join(attrs)}];'
        yield "}"
    yield "}"
