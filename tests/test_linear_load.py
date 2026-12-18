import struct

import numpy as np
import pytest
from vagrant_moses import vsf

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


def _module(name, version, body):
    return name.ljust(16, b"\0") + bytes(version) + struct.pack("<I", 22 + len(body)) + body


def _snapshot(cpu_version, cpu_body, pc=0xC000):
    ram = bytearray(0x10000)
    ram[pc] = 0x60
    head = b"VICE Snapshot File\x1a" + bytes([2, 0]) + b"C64SC".ljust(16, b"\0")
    head += b"VICE Version\x1a" + bytes(8)
    mem = _module(b"C64MEM", (0, 0), bytes([0x37, 0x2F, 0, 0]) + bytes(ram))
    return head + _module(b"MAINCPU", cpu_version, cpu_body) + mem


_REGS = {"a": 1, "x": 2, "y": 3, "sp": 0xF6, "p": 0x24, "port_data": 0x37, "port_dir": 0x2F}


@pytest.mark.parametrize(
    "version, body",
    [
        ((1, 1), struct.pack("<IBBBBHB", 7, 1, 2, 3, 0xF6, 0xC000, 0x24)),
        ((1, 4), struct.pack("<QBBBBHB", 0x0102030405, 1, 2, 3, 0xF6, 0xC000, 0x24) + bytes(9)),
    ],
)
def test_vice_snapshot(tmp_path, version, body):
    p = tmp_path / "s.vsf"
    p.write_bytes(_snapshot(version, body))
    found = vsf.modules(p.read_bytes())
    assert (found["MAINCPU"].major, found["MAINCPU"].minor) == version
    img = dj.load(p)
    assert img.kind == "vsf" and img.entries == {0xC000: "pc"} and img.ports[0xC000] == 0x37
    assert img.merged() == [(0, 0x10000)]
    assert {k: img.header[k] for k in _REGS} == _REGS


def test_vice_snapshot_truncated_cpu():
    with pytest.raises(LoadError, match="MAINCPU module 1.4"):
        dj.load_bytes(_snapshot((1, 4), bytes(10)))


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
    with pytest.raises(LoadError, match="jennings-handler dis"):
        dj.load_bytes(b"PSID" + bytes(0x7C))
    with pytest.raises(LoadError):
        dj.load_bytes(bytes(0x10001), base=0)
    with pytest.raises(LoadError):
        dj.load_bytes(b"VICE Snapshot File\x1a" + bytes(18), kind="vsf")


def test_place_wraps_at_ffff():
    img = dj.Image().place(0xFFFE, b"\x01\x02\x03")
    assert img.merged() == [(0, 1), (0xFFFE, 0x10000)] and img.mem[0] == 3
