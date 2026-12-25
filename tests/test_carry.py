"""Facts and builds compared: the oracle's JSON, images and opcode streams."""

import json

import numpy as np
import pytest
from conftest import assemble

import dejennings as dj
from dejennings.cli import oracle_from_json

BODY = """
start   lda #1
        sta flag
        jsr sub
        rts
%s
sub     ldx flag
        inx
        stx count
        rts
flag    !byte 0
count   !byte 0
"""


def test_oracle_json_inverts_its_reader():
    oracle = dj.Oracle(
        executed=frozenset(np.arange(0x1000, 0x1028)),
        edges=frozenset({(0x1002, 0x1000), (0x1002, 0x0FFF)}),
        fetches={0x1003: frozenset({9, 2})},
        accesses={(0x1000, True): frozenset({5, 4}), (0x1000, False): frozenset({6})},
        entries=frozenset({0x1010}),
        entry_kinds={0x1010: "irq"},
    )
    data = oracle.to_json()
    assert data["edges"] == [[0x1002, 0x0FFF], [0x1002, 0x1000]]
    assert data["accesses"] == [[0x1000, False, [6]], [0x1000, True, [4, 5]]]
    text = oracle.dumps()
    assert json.loads(text) == data
    assert oracle_from_json(json.loads(text)) == oracle
    lines = text.splitlines()
    assert lines[1:5] == [
        '"executed": [',
        ", ".join(map(str, range(0x1000, 0x1010))) + ",",
        ", ".join(map(str, range(0x1010, 0x1020))) + ",",
        ", ".join(map(str, range(0x1020, 0x1028))),
    ]
    assert dj.Oracle().to_json() == {} == json.loads(dj.Oracle().dumps())


def test_differences_of_a_prg_and_an_image():
    want = dj.Image().place(0x1000, b"\0\1\2\3")
    assert not dj.differences(dj.load_bytes(b"\x00\x10\0\1\2\3", kind="prg"), want)
    got = dj.load_bytes(b"\x01\x10\1\7\3\0", kind="prg")
    assert dj.differences(got, want) == [(0x1000, None, 0), (0x1002, 7, 2), (0x1004, 0, None)]
    assert dj.differences(got, want, [(0x1001, 0x1003)]) == [(0x1002, 7, 2)]


def test_roundtrip_proves_every_loaded_byte_listed():
    img = dj.load_bytes(b"\xa9\1\x60\0", base=0x1000)
    lst = dj.descend(img, [0x1000])
    assert dj.roundtrip(lst, image=img) == dj.source(lst)
    img.place(0x3000, b"\0\0")
    with pytest.raises(dj.RoundTripError, match=r"2 loaded bytes .* first at \$3000"):
        dj.roundtrip(lst, image=img)
    img = dj.load_bytes(b"\xa9\2\x60\0", base=0x1000)
    with pytest.raises(dj.RoundTripError, match=r"1 loaded bytes .* first at \$1001"):
        dj.roundtrip(lst, image=img)


def test_a_copied_block_is_listed_at_its_load_address():
    img = dj.load_bytes(b"\x4c\0\xc0\xa9\1\x60", base=0x1000)
    lst = dj.descend(img, [0x1000], copies=[dj.Copy(0x1003, 0xC000, 3)])
    assert [lst.load_address(a) for a in (0x1002, 0xC000, 0xC002, 0xC003)] == [
        0x1002,
        0x1003,
        0x1005,
        0xC003,
    ]
    dj.roundtrip(lst, image=img)


def test_carry_names_between_two_builds():
    (a, old), (b, new) = (
        assemble("* = $%x" % org + BODY % extra)
        for org, extra in ((0x1000, "        nop"), (0x2000, "pad     bit pad\n        clc"))
    )
    one, two = (dj.descend(i, [s["start"]]) for i, s in ((a, old), (b, new)))
    code = dj.carry(one, two)
    assert code == dict(zip(one.insns, two.insns)) and len(code) == 8
    assert (code[old["start"]], code[old["sub"]]) == (new["start"], new["sub"])
    data = dj.agree((one.insns[p].ref, two.insns[q].ref) for p, q in code.items())
    assert data[new["flag"]] == old["flag"] and data[new["count"]] == old["count"]
    stream = [(pc, i.op) for pc, i in two.insns.items()]
    assert dj.carry(one, stream) == code and not dj.carry(stream, [])


def test_carry_keeps_runs_of_at_least():
    old = list(zip("abcde", b"\1\2\3\4\5"))
    new = list(zip(range(5), b"\1\2\3\7\5"))
    assert dj.carry(old, new) == {"a": 0, "b": 1, "c": 2, "e": 4}
    assert dj.carry(old, new, run=3) == {"a": 0, "b": 1, "c": 2}


def test_agree_needs_both_sides():
    pairs = [("a", 1), ("a", 1), ("a", 2), ("b", 1), ("c", 3), ("c", 4)]
    assert dj.agree(pairs) == {1: "a", 3: "c", 4: "c"}
