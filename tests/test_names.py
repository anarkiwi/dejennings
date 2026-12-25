"""One address per name, in the listing and in every source dialect."""

import re

import pytest

import dejennings as dj

CALLS = bytes.fromhex("AD0020 AD0010 60")


def _operands(src):
    return re.findall(r"lda (\w+)", src)


def _values(src):
    """``{name: value}`` of the equates of ``src``."""
    return {n: int(v, 16) for n, v in re.findall(r"^(?:\.const )?(\w+) = \$(\w+)$", src, re.M)}


@pytest.mark.parametrize("dialect", ["acme", "64tass", "ca65", "kickass"])
@pytest.mark.parametrize(
    "names, inside",
    [({0x2000: "main", 0x1000: "main"}, "main_1000"), ({0x2000: "D1000"}, "D1000_1000")],
)
def test_a_name_outside_the_spans_equal_to_a_label(names, inside, dialect):
    lst = dj.descend(dj.load_bytes(CALLS, base=0x1000), [0x1000], names=names)
    if dialect == "acme":
        dj.roundtrip(lst)
    src = dj.source(lst, dialect=dialect)
    outer, inner = (n.removeprefix("dj_") for n in _operands(src))
    assert (outer, inner) == (names[0x2000], inside)
    prefix = "" if dialect == "acme" else "dj_"
    assert _values(src) == {prefix + outer: 0x2000}
    assert "LDA " + inside in dj.text(lst) and lst.names[0x2000] == names[0x2000]


def test_two_names_outside_the_spans():
    img = dj.load_bytes(bytes.fromhex("AD0020 AD0030 AD0040 60"), base=0x1000)
    names = {0x4000: "v_3000", 0x3000: "v", 0x2000: "v"}
    lst = dj.descend(img, [0x1000], names=names)
    assert _values(dj.roundtrip(lst)) == {"v": 0x2000, "v_3000": 0x3000, "v_3000_4000": 0x4000}
    assert lst.names == {0x2000: "v", 0x3000: "v_3000", 0x4000: "v_3000_4000"}
    assert dj.descend(img, [0x1000], names=dict(sorted(names.items()))).names == lst.names


@pytest.mark.parametrize("names", [{0x1000: "CHROUT"}, {0x2000: "CHROUT"}, {0x1FFF: "CHROUT+$1"}])
def test_a_given_name_beats_the_hardware_name(names):
    img = dj.load_bytes(bytes.fromhex("20D2FF AD0020 ADFF1F 60"), base=0x1000)
    lst = dj.descend(img, [0x1000], names=names)
    src = dj.roundtrip(lst)
    assert "jsr $FFD2" in src and "CHROUT" in src


def test_an_offset_name_shares_its_base_or_gives_way():
    img = dj.load_bytes(bytes.fromhex("AD0020 AD0120 AD0230 60"), base=0x1000)
    names = {0x2000: "buf", 0x2001: "buf+$1", 0x3002: "buf+$2"}
    src = dj.roundtrip(dj.descend(img, [0x1000], names=names))
    assert "lda buf\n" in src and "lda buf+$1\n" in src and "lda $3002\n" in src


def test_split_extents_at_names():
    names = {0x2000: "a", 0x2003: "b", 0x2008: "c", 0x3000: "d"}
    whole = dj.Extent(0x2000, 0x2008, 4, "t")
    assert whole.split(names) == [
        dj.Extent(0x2000, 0x2003, 4, "t"),
        dj.Extent(0x2003, 0x2008, 4),
    ]
    words = dj.Extent(0x2000, 0x2008, kind="code")
    assert words.split([0x2003, 0x2004]) == [
        dj.Extent(0x2000, 0x2004, kind="code"),
        dj.Extent(0x2004, 0x2008, kind="code"),
    ]
    mem = dj.Image().place(0x2000, range(32)).mem
    halves = dj.Extent(0x2000, 0x2008, kind="split", high=0x2010)
    pieces = halves.split(names)
    assert [p.high for p in pieces] == [0x2010, 0x2013]
    assert sum((p.pointers(mem) for p in pieces), []) == halves.pointers(mem)


def test_symbol_index_kinds(asm):
    img, sym = asm("* = $1000\nstart sta $d020\n jsr $ffd2\n rts\nvar !byte 0\n")
    names = {sym["start"]: "start", sym["var"]: "var", 1: "port", 0x0315: "irq_hi", 0xD020: "edge"}
    names |= {0x0002: "zp", 0xE000: "bitmap", 0xFFD2: "print", 0xA474: "ready"}
    lst = dj.descend(img, [sym["start"]], names=names)
    rows = [row.split() for row in dj.symbol_index(lst, names).splitlines()]
    assert [int(a[1:], 16) for a, _, _ in rows] == sorted(names)
    assert {n: k for _, k, n in rows} == {
        "start": "CODE",
        "var": "DATA",
        "port": "HW",
        "irq_hi": "HW",
        "edge": "HW",
        "zp": "DATA",
        "bitmap": "DATA",
        "print": "KERN",
        "ready": "BASIC",
    }
    drive = dj.Image(space="1541").place(0x0500, b"\x60")
    lst = dj.descend(drive, [0x0500], names={0x1800: "bus", 0xC100: "dos"})
    kinds = [row.split()[1:] for row in dj.symbol_index(lst).splitlines()]
    assert kinds == [["CODE", "L0500"], ["HW", "bus"], ["ROM", "dos"]]


def test_text_before_rows_and_wide_labels(asm):
    img, sym = asm("* = $1000\nstart lda table\n rts\ntable !byte 1\n")
    names = {sym["start"]: "beginning", sym["table"]: "short"}
    lst = dj.descend(img, [sym["start"]], names=names)

    def banner(row):
        return ["", "; " + lst.labels[row.pc]] if row.pc in lst.labels else ()

    got = dj.text(lst, before=banner, label_width=6).splitlines()
    assert got[:4] == ["", "; beginning", "beginning:", "1000  AD 04 10         LDA short"]
    assert got[5:7] == ["", "; short"] and got[7].startswith("1004  01        short: .byte $01")
    plain = [line for line in got if line[:4].isalnum() and line[4:6] == "  "]
    assert len(plain) == len(lst.rows) == len(dj.text(lst).splitlines())
