import struct

import numpy as np
import pytest

import dejennings as dj
from dejennings.linear import sweep
from dejennings.load import LoadError


def test_sweep_ends_instructions_by_hi_and_skips_data():
    m = np.zeros(0x10000, np.uint8)
    m[0x10:0x16] = [0xA9, 0x01, 0x8D, 0x00, 0xD4, 0x4C]
    assert sweep(m, 0x10, 0x16) == [0x10, 0x12]
    data = np.zeros(0x10000, bool)
    data[0x12] = True
    assert sweep(m, 0x10, 0x16, data=data) == [0x10, 0x13, 0x14]
    starts = np.zeros(0x10000, bool)
    starts[[0x10, 0x15]] = True
    assert sweep(m, 0x10, 0x16, starts=starts) == [0x10]


def test_every_opcode_round_trips_with_illegals_as_bytes():
    body = bytes(b for op in range(256) for b in (op, 0x34, 0x12))
    lst = dj.linear(body, 0x1000 - 0x1000, len(body))
    text = dj.roundtrip(lst)
    assert "!byte $0B,$34  ; ANC #$34" not in text and "anc #$34" in text
    assert "!byte $1A  ; NOP" in text
    assert "$1234" in dj.text(lst) and "LDA $1234,X" in dj.text(lst)


def test_linear_of_image_uses_segments_and_extents():
    img = dj.load_bytes(b"\x01\x08\x0b\x08\x0a\x00\x9e2061\x00\x00\x00\x60", kind="prg")
    lst = dj.linear(img)
    assert lst.spans == ((0x0801, 0x080E),)
    assert [r.kind for r in lst.rows] == ["extent", "insn"]
    dj.roundtrip(lst)


def test_prg_basic_stub_gives_sys_entry(tmp_path):
    stub = bytes([0x0B, 0x08, 0x0A, 0x00, 0x9E]) + b"2061" + bytes([0, 0, 0]) + b"\x60"
    p = tmp_path / "x.prg"
    p.write_bytes(b"\x01\x08" + stub)
    img = dj.load(p)
    assert img.kind == "prg" and img.entries == {2061: "sys"}
    assert img.extents[0].name == "BASIC" and img.extents[0].end == 0x080D
    lst = dj.descend(img)
    assert lst.labels[2061] == "SYS"


def _psid(kind=b"PSID", load=0x1000, init=0x1000, play=0x1003, body=b"\x60\x00\x00\x60"):
    head = bytearray(0x7C)
    head[:4] = kind
    struct.pack_into(">HHHHHHH", head, 4, 2, 0x7C, load, init, play, 3, 1)
    head[0x16:0x1B] = b"Tune\0"
    return bytes(head) + body


def test_psid_header_entries_and_ports():
    img = dj.load_bytes(_psid(load=0, init=0xA000, play=0xA003, body=b"\x00\xa0\x60\x00\x00\x60"))
    assert img.kind == "psid" and img.merged() == [(0xA000, 0xA004)]
    assert img.entries == {0xA000: "init", 0xA003: "play"}
    assert img.ports[0xA000] == 0x36 and img.header["name"] == "Tune"
    lst = dj.descend(img)
    assert {0xA000, 0xA003} <= set(lst.insns)
    rsid = dj.load_bytes(_psid(b"RSID", init=0x1000, play=0))
    assert rsid.kind == "rsid" and rsid.entries == {0x1000: "init"} and rsid.ports[0x1000] == 0x37


def test_psid_jump_slots_are_entries():
    body = b"\x4c\x09\x10\x4c\x0a\x10\x4c\x0b\x10\x60\x60\x60"
    img = dj.load_bytes(_psid(init=0, play=0, body=body))
    assert img.entries == {0x1000: "init", 0x1003: "slot", 0x1006: "slot"}


def test_vice_snapshot(tmp_path):
    ram = bytearray(0x10000)
    ram[0xC000] = 0x60
    mem = b"C64MEM".ljust(16, b"\0") + bytes([0, 0]) + struct.pack("<I", 22 + 4 + 0x10000)
    mem += bytes([0x37, 0x2F, 0, 0]) + bytes(ram)
    cpu = b"MAINCPU".ljust(16, b"\0") + bytes([1, 1]) + struct.pack("<I", 22 + 10)
    cpu += struct.pack("<IBBBBH", 0, 0, 0, 0, 0xFF, 0xC000)
    head = b"VICE Snapshot File\x1a" + bytes([2, 0]) + b"C64SC".ljust(16, b"\0")
    head += b"VICE Version\x1a" + bytes(8)
    p = tmp_path / "s.vsf"
    p.write_bytes(head + cpu + mem)
    img = dj.load(p)
    assert img.kind == "vsf" and img.entries == {0xC000: "pc"} and img.ports[0xC000] == 0x37
    assert img.merged() == [(0, 0x10000)]


def test_dump_raw_and_errors(tmp_path):
    p = tmp_path / "m.bin"
    p.write_bytes(bytes(0x10000))
    assert dj.load(p).kind == "dump"
    q = tmp_path / "r.bin"
    q.write_bytes(b"\xea\x60")
    img = dj.load(str(q) + "@c000")
    assert img.kind == "raw" and img.merged() == [(0xC000, 0xC002)]
    assert dj.load(q, base=0x2000).merged() == [(0x2000, 0x2002)]
    with pytest.raises(LoadError):
        dj.load(tmp_path / "missing.prg")
    with pytest.raises(LoadError):
        dj.load_bytes(b"\x01")
    with pytest.raises(LoadError):
        dj.load_bytes(b"PSID")
    with pytest.raises(LoadError):
        dj.load_bytes(bytes(0x10001), base=0)
    with pytest.raises(LoadError):
        dj.load_bytes(b"VICE Snapshot File\x1a" + bytes(18), kind="vsf")


def test_place_wraps_at_ffff():
    img = dj.Image().place(0xFFFE, b"\x01\x02\x03")
    assert img.merged() == [(0, 1), (0xFFFE, 0x10000)] and img.mem[0] == 3
