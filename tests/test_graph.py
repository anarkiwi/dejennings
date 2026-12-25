"""Inbound edges, reachability and unnamed data over small programs."""

import dejennings as dj

PROGRAM = """
* = $1000
start   jsr sub
        bne skip
        jmp over
skip    nop
        rts
sub     inc count
        rts
over    rts
lost    lda count
        rts
count   !byte 0
fake    !byte $4c, 0, $a9, $d0, 2, $0f, 0, $a9, $a5, $a9
tail    !byte $20, 0
"""


def _listing(asm, **kw):
    img, sym = asm(PROGRAM)
    return dj.descend(img, [sym["start"], sym["lost"]], **kw), sym


def _edges(lst, addr):
    return {(x.pc, x.kind) for x in dj.callers(lst).get(addr, ())}


def test_callers_from_code_and_fall_through(asm):
    lst, sym = _listing(asm)
    start = sym["start"]
    assert _edges(lst, sym["skip"]) == {(start + 3, "branch")}
    assert _edges(lst, sym["over"]) == {(start + 5, "jump")}
    assert _edges(lst, start + 5) == {(start + 3, "fall")}
    assert _edges(lst, sym["count"]) == {(sym["sub"], "rmw"), (sym["lost"], "read")}
    assert not _edges(lst, sym["lost"])


def test_a_jump_to_the_next_instruction_does_not_fall():
    lst = dj.descend(dj.load_bytes(b"\x4c\3\x10\x60", base=0x1000), [0x1000])
    assert _edges(lst, 0x1003) == {(0x1000, "jump")}


def test_callers_from_data_that_reads_as_code(asm):
    """A word and a branch refer; an undocumented opcode, a zero-page operand and an
    instruction past the end of the listing do not."""
    lst, sym = _listing(asm)
    fake, got = sym["fake"], dj.callers(lst)
    apparent = {(x.pc, x.addr) for v in got.values() for x in v if x.kind == "apparent"}
    assert apparent == {(fake, 0xA900), (fake + 3, fake + 7)}
    assert list(got) == sorted(got)


def test_apparent_references_wrap_backwards_and_skip_code():
    img = dj.Image().place(0x0000, b"\xd0\x80\x60\x4c\0\0").place(0x2000, b"\x4c\1\2")
    lst = dj.descend(img, [0x0003], inside=[(3, 6)])
    got = {(x.pc, x.addr) for v in dj.callers(lst).values() for x in v if x.kind == "apparent"}
    assert got == {(0x0000, 0xFF82), (0x2000, 0x0201)}


def test_callers_through_a_resolved_transfer():
    img = dj.load_bytes(b"\x6c\0\x20\x60\x60", base=0x1000)
    oracle = dj.Oracle(executed=frozenset({0x1000, 0x1003}), edges=frozenset({(0x1000, 0x1003)}))
    lst = dj.descend(img, [0x1000], oracle=oracle)
    assert [(x.pc, x.kind, x.fact) for x in dj.callers(lst)[0x1003]] == [(0x1000, "resolved", True)]
    assert _edges(lst, 0x2000) == {(0x1000, "pointer")}
    assert dj.reachable(lst, [0x1000]) == {0x1000, 0x1003}


def test_a_side_proven_unreachable_is_no_edge(asm):
    source = "* = $1000\n clc\n bcc on\nnever nop\non rts\n"
    img, sym = asm(source)
    entries = [0x1000, sym["never"]]
    lst = dj.descend(img, entries)
    assert (0x1001, sym["never"]) in lst.unreachable
    assert not _edges(lst, sym["never"]) and sym["never"] not in dj.reachable(lst, [0x1000])
    lst = dj.descend(img, entries, prune=False)
    assert _edges(lst, sym["never"]) == {(0x1001, "fall")}
    assert sym["never"] in dj.reachable(lst, [0x1000])


def test_reachable_from_roots(asm):
    lst, sym = _listing(asm)
    code = set(lst.insns)
    lost = {sym["lost"], sym["lost"] + 3}
    assert dj.reachable(lst, [sym["start"], sym["count"]]) == code - lost
    assert dj.reachable(lst, [sym["sub"]]) == {sym["sub"], sym["sub"] + 3}
    assert dj.reachable(lst, []) == set()


def test_data_spans_and_the_unnamed(asm):
    extents = [dj.Extent(0x3000, 0x3004, 2)]
    img, sym = asm(PROGRAM)
    img.place(0x3000, bytes(6))
    lst = dj.descend(img, [sym["start"], sym["lost"]], extents=extents)
    count, fake, end = sym["count"], sym["fake"], sym["tail"] + 2
    assert dj.data_spans(lst) == [(count, end), (0x3000, 0x3006)]
    names = {fake: "fake", sym["sub"]: "sub", 0x3000: "buffer", 0x3005: "last"}
    assert dj.data_spans(lst, names) == [
        (count, fake),
        (fake, end),
        (0x3000, 0x3005),
        (0x3005, 0x3006),
    ]
    assert dj.unnamed(lst, names) == [(count, fake)]
    assert not dj.unnamed(lst, names | {count: "count"})


def test_data_spans_end_where_a_copied_block_begins():
    img = dj.load_bytes(b"\x60\0\0\1\1", base=0x1000)
    copy = dj.Copy(0x1003, 0x1003, 2)
    lst = dj.descend(img, [0x1000], copies=[copy])
    assert not lst.unplaced and dj.data_spans(lst) == [(0x1001, 0x1003), (0x1003, 0x1005)]
