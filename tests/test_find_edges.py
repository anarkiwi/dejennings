"""find patterns and captures; Listing.edges calls and returns; Listing.exits."""

from dataclasses import dataclass

import numpy as np
import pytest
from conftest import assemble

import dejennings as dj
from dejennings import Match, Pattern, find

CALLS = """
* = $1000
start   jsr sub
        clc
        bcc done
        !byte $02
done    jsr sub
        rts
sub     lda #1
        jsr leaf
        beq +
        rts
+       rts
leaf    rts
"""


def test_pattern_tokens_and_errors():
    p = Pattern("A9 ?? {v} 8D{dst:w}EE")
    assert p.length == 7 and p.literals == ((0, 0xA9), (3, 0x8D), (6, 0xEE))
    assert p.captures == (("v", 2, 1), ("dst", 4, 2)) and p.spec == "A9 ?? {v} 8D{dst:w}EE"
    for bad in ("", "  ", "8d ?", "{1x}", "A9 {v:q}", "zz"):
        with pytest.raises(ValueError):
            Pattern(bad)


def test_find_overlapping_bounded_and_captured():
    mem = np.zeros(0x10000, np.uint8)
    mem[0x2000:0x2008] = [0xAA, 0xAA, 0xAA, 0x20, 0x34, 0x12, 0x20, 0xFF]
    assert [m.addr for m in find(mem, "AA AA")] == [0x2000, 0x2001]
    assert [m.addr for m in find(mem, "AA AA", 0x2001, 0x2003)] == [0x2001]
    assert not find(mem, "AA AA", 0x2002, 0x2003)
    got = find(bytes(mem), "20 {t:w}")
    assert [(m.addr, m.captures) for m in got] == [(0x2003, {"t": 0x1234}), (0x2006, {"t": 0xFF})]
    m = got[0]
    assert (m.u8(), m.u8(2), m.u16(1)) == (0x20, 0x12, 0x1234)
    assert m == Match(0x2003, {"t": 0x1234}) and "buf" not in repr(m)
    assert [m.addr for m in find(mem, Pattern("?? ?? ?? ??"), 0xFFFC)] == [0xFFFC]


def test_match_subclasses():
    @dataclass(frozen=True)
    class Site(Match):
        alt: str | None = None

    s = Site(1, {"a": 2}, b"\x00\x07\x08", alt="on")
    assert s.u16() == 0x0807 and s.alt == "on" and s != Site(1, {"a": 2}, alt="off")


def test_edges_calls_returns_and_exits():
    img, sym = assemble(CALLS)
    img.entry(sym["start"], "entry")
    lst = dj.descend(img)
    start, sub, done, leaf = sym["start"], sym["sub"], sym["done"], sym["leaf"]
    base = lst.edges()
    assert lst.edges(calls=False, returns=False) == base
    assert lst.edges(calls=True) - base == {(start, sub), (done, sub), (sub + 2, leaf)}
    rts = sub + 7
    assert lst.edges(returns=True) - base == {(rts, start + 3), (rts, done + 3), (leaf, sub + 5)}
    assert lst.exits(start) == [done + 3] and lst.exits(sub) == [rts] and lst.exits(leaf) == [leaf]
    kept = dj.descend(img, prune=False)
    assert kept.exits(sub) == [rts, rts + 1]
    assert {(rts + 1, start + 3), (rts + 1, done + 3)} <= kept.edges(returns=True)
