import dataclasses

import numpy as np
import pytest
from conftest import prg_bytes

import dejennings as dj
from dejennings.cli import FrontEnd, main

RELOCATED = """
* = $0801
        !byte $0b,$08,$0a,$00,$9e,$32,$30,$36,$31,$00,$00,$00
start   ldx #0
copy    lda block,x
        sta $c000,x
        inx
        cpx #blockend-block
        bne copy
        jmp $c000
block
!pseudopc $c000 {
run     ldy #3
loop    jsr sub
        dey
        bne loop
        jmp done
sub     inc $d020
        rts
done    rts
}
blockend
"""


@pytest.fixture(name="prg")
def fixture_prg(asm):
    raw, sym = asm(RELOCATED)
    img = dj.load_bytes(prg_bytes(raw))
    assert img.entries == {sym["start"]: "sys"}
    return img, sym["block"], sym["blockend"] - sym["block"]


def test_copied_block_decodes_at_its_run_address(prg):
    img, src, n = prg
    plain = dj.descend(img)
    assert 0xC000 not in plain.insns and plain.origins == {} and not plain.unplaced
    lst = dj.descend(img, copies=[dj.Copy(src, 0xC000, n)])
    assert lst.origins == {0xC000: src} and not lst.unplaced
    assert (0xC000, 0xC000 + n) in lst.spans
    assert not any(lo <= src < hi for lo, hi in lst.spans)
    assert [lst.insns[a].mn for a in (0xC000, 0xC002, 0xC005, 0xC006)] == [
        "LDY",
        "JSR",
        "DEY",
        "BNE",
    ]
    targets = [lst.insns[a].target for a in (0xC002, 0xC006, 0xC008)]
    assert targets == [0xC00B, 0xC002, 0xC00F] and {0xC00B, 0xC00E, 0xC00F} <= set(lst.insns)
    assert lst.entries.get(0xC000) is None
    assert np.array_equal(lst.mem[0xC000 : 0xC000 + n], img.mem[src : src + n])
    first = next(line for line in dj.text(lst).splitlines() if line.startswith("C000"))
    assert first.endswith("; loaded at $%04X" % src)
    out = dj.source(lst)
    assert "* = $%04X\n!pseudopc $C000 {\n" % src in out
    assert out.count("{") == out.count("}") == 1
    assert dj.roundtrip(lst) == out


def test_tampered_copy_is_caught_at_its_load_address(prg):
    img, src, n = prg
    lst = dj.descend(img, copies=[dj.Copy(src, 0xC000, n)])
    mem = lst.mem.copy()
    mem[0xC005] ^= 0xFF
    bad = dataclasses.replace(lst, mem=mem)
    with pytest.raises(dj.RoundTripError, match=r"\$C005 \(loaded at \$%04X\)" % (src + 5)):
        dj.roundtrip(bad, dj.source(lst))
    moved = dj.source(lst).replace("* = $%04X\n!pseudopc" % src, "* = $%04X\n!pseudopc" % (src + 1))
    with pytest.raises(dj.RoundTripError, match=r"\$C000 \(loaded at \$%04X\)" % src):
        dj.roundtrip(lst, moved)


def test_overlapping_copies_are_not_placed(prg):
    img, src, n = prg
    into_load = dj.Copy(src, 0x0810, n)
    lst = dj.descend(img, copies=[into_load])
    assert lst.unplaced == (into_load,) and lst.origins == {}
    assert any(lo <= src < hi for lo, hi in lst.spans)
    assert np.array_equal(lst.mem, img.mem)
    dj.roundtrip(lst)
    a, b = dj.Copy(src, 0xC000, n), dj.Copy(src + 2, 0xC004, 4)
    lst = dj.descend(img, copies=[a, b])
    assert set(lst.unplaced) == {a, b} and 0xC000 not in lst.insns
    unloaded = dj.Copy(0x2000, 0xC000, 4)
    lst = dj.descend(img, copies=[unloaded, dj.Copy(src, 0xE000, n)])
    assert lst.unplaced == (unloaded,) and lst.origins == {0xE000: src}
    dj.roundtrip(lst)


def test_raw_memory_copy_and_bad_ranges():
    m = np.zeros(0x10000, np.uint8)
    m[0x1000:0x1004] = [0xEE, 0x20, 0xD0, 0x60]
    lst = dj.descend(m, [0x4000], copies=[dj.Copy(0x1000, 0x4000, 4)])
    assert lst.insns[0x4000].mn == "INC" and lst.insns[0x4003].mn == "RTS"
    assert lst.spans == ((0x4000, 0x4004),) and lst.origins == {0x4000: 0x1000}
    assert "!pseudopc $4000" in dj.roundtrip(lst)
    for bad in ((0, 0xFFFF, 2), (0xFFFF, 0, 2), (0, 0, 0)):
        with pytest.raises(ValueError):
            dj.Copy(*bad)


def run(capsys, *argv, front=None):
    code = main([str(a) for a in argv], prog="front", front=front)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_copy_and_front_end_hook(prg, capsys, tmp_path):
    img, src, n = prg
    p = tmp_path / "r.prg"
    p.write_bytes(prg_bytes(img))
    spec = "%04x:c000+%x" % (src, n)
    code, out, _ = run(capsys, "dis", p, "--copy", spec, "--no-bytes")
    assert code == 0 and "C000  DC000: LDY #$03  ; loaded at $%04X" % src in out
    code, out, _ = run(capsys, "dis", p, "--copy", spec, "--source", "--check")
    assert code == 0 and "!pseudopc $C000 {" in out
    code, _, err = run(capsys, "dis", p, "--copy", "c000")
    assert code == 1 and "SRC:DST+N" in err
    code, _, err = run(capsys, "dis", p, "--copy", "0:ffff+2")
    assert code == 1 and "bad copy" in err

    class Front(FrontEnd):
        def copies(self, args, img):
            if args.entry:
                raise dj.LoadError("no copies")
            return [dj.Copy(src, 0xC000, n)]

    code, out, _ = run(capsys, "dis", p, "--no-bytes", front=Front())
    assert code == 0 and "loaded at $%04X" % src in out
    code, _, err = run(capsys, "dis", p, "--entry", "c000", front=Front())
    assert code == 1 and err == "front: error: no copies\n"
    code, out, _ = run(capsys, "dis", p, "--no-bytes")
    assert "loaded at" not in out and "unloaded $C000" in out
