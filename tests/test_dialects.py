"""Use the target assemblers as compatibility checks against jennings and the input."""

import os
import shutil
import subprocess

import pytest
from deity_informant_analysis.flow.graph import LEN
from conftest import prg_bytes
from test_copies import RELOCATED

import dejennings as dj
from dejennings.cli import main

DIALECTS = ("64tass", "ca65", "kickass")


def verify(dialect, lst, tmp_path, src):
    """Assemble ``src`` with the dialect's assembler and compare every span of ``lst``."""
    if dialect == "kickass":
        dj.roundtrip(lst, src, dialect=dialect)
        return
    (tmp_path / "code.asm").write_text(src)
    cfg = "MEMORY { ALL: start=$0000, size=$10000; } SEGMENTS { CODE: load=ALL; }"
    (tmp_path / "image.cfg").write_text(cfg)
    commands = {
        "64tass": [["64tass", "-C", "-b", "-o", "image.bin", "code.asm"]],
        "ca65": [
            ["ca65", "-o", "code.o", "code.asm"],
            ["ld65", "-C", "image.cfg", "-o", "image.bin", "code.o"],
        ],
    }
    for cmd in commands[dialect]:
        if not shutil.which(cmd[0]):
            if os.environ.get("DIALECT_VERIFIERS"):
                pytest.fail(f"missing {dialect} verifier")
            pytest.skip(f"install {dialect} verifier or run docker/Dockerfile")
        subprocess.run(cmd, cwd=tmp_path, check=True, timeout=30)
    data = (tmp_path / "image.bin").read_bytes()
    base = min(lst.origins.get(lo, lo) for lo, _ in lst.spans)
    for lo, hi in lst.spans:
        pos = lst.origins.get(lo, lo) - base
        assert data[pos : pos + hi - lo] == lst.mem[lo:hi].tobytes()


@pytest.mark.parametrize("dialect", DIALECTS)
def test_opcode_encodings(dialect, tmp_path):
    raw = b"".join(bytes([op, 0x34, high])[: LEN[op]] for high in (0, 0x12) for op in range(256))
    img = dj.Image().place(0x2000, raw)
    lst = dj.linear(img, names={0x1234: "table", 0x34: "cell"})
    assert len(lst.insns) == 512
    dj.roundtrip(lst)
    src = dj.source(lst, dialect=dialect)
    wide = {"64tass": "lda @w dj_cell", "ca65": "lda a:dj_cell", "kickass": "lda.abs dj_cell"}
    assert "lda dj_table" in src and "lda dj_cell\n" in src and wide[dialect] in src
    assert "slo dj_table" in src and "lda (dj_cell),y" in src
    verify(dialect, lst, tmp_path, src)
    given = dj.source(lst, dialect=dialect, prefix="")
    assert "lda table" in given and "dj_" not in given
    verify(dialect, lst, tmp_path, given)


@pytest.mark.parametrize("dialect", DIALECTS)
def test_relocation_and_gaps(dialect, tmp_path, asm):
    img, sym = asm(RELOCATED)
    img.entry(sym["start"], "entry")
    img.place(0x0900, b"hello")
    copy = dj.Copy(sym["block"], 0xC000, sym["blockend"] - sym["block"])
    lst = dj.descend(img, copies=[copy])
    dj.roundtrip(lst)
    src = dj.source(lst, dialect=dialect)
    assert "$C000" in src and "jsr dj_" in src and ".byte " in src
    verify(dialect, lst, tmp_path, src)


@pytest.mark.parametrize("dialect", DIALECTS)
def test_zero_page_code_keeps_its_operand_sizes(dialect, tmp_path):
    """A label of the source itself in the zero page has no size when first read."""
    img = dj.load_bytes(bytes.fromhex("A512 AD1200 D0F9 60 00"), base=0x0B)
    lst = dj.linear(img, names={0x12: "ahead"}, data=[(0x12, 0x13)])
    src = dj.source(lst, dialect=dialect)
    assert src.count("dj_ahead") == 3
    verify(dialect, lst, tmp_path, src)


def test_cli_selects_source_dialect(asm, tmp_path, capsys):
    img, _ = asm(RELOCATED)
    path = tmp_path / "input.prg"
    path.write_bytes(prg_bytes(img))
    args = ["dis", str(path), "--dialect", "kickass"]
    assert main([*args, "--source"]) == 0
    assert "//" in capsys.readouterr().out
    assert main(args) == 1
    assert main([*args, "--source", "--check"]) == 0
    assert main([*args[:-1], "ca65", "--source", "--check"]) == 1
    with pytest.raises(ValueError, match="unknown source dialect"):
        dj.source(dj.linear(img), dialect="other")


def test_shared_load_ranges(asm, capsys, tmp_path):
    img, _ = asm(RELOCATED)
    p = tmp_path / "copy.prg"
    p.write_bytes(prg_bytes(img))
    args = ["dis", str(p), "--copy", "0801:4000+3", "--copy", "0801:5000+3", "--source"]
    assert main([*args, "--dialect", "ca65"]) == 1
    assert "non-overlapping load ranges" in capsys.readouterr().err


def test_roundtrip_reads_the_dialect_it_is_given():
    img = dj.load_bytes(bytes.fromhex("EA 60"), base=0x1000)
    lst = dj.linear(img)
    text = dj.roundtrip(lst, image=img, dialect="kickass")
    assert text == dj.source(lst, dialect="kickass")
    with pytest.raises(dj.RoundTripError, match=r"\$1001 assembles to \$EA"):
        dj.roundtrip(lst, text.replace("rts", "nop"), dialect="kickass")
    with pytest.raises(ValueError, match="ca65"):
        dj.roundtrip(lst, dialect="ca65")
