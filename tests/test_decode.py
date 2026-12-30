import json
from pathlib import Path

import numpy as np
import pytest
from deity_informant_6502.isa import OPCODES

from dejennings import decode, insn_text
from dejennings.decode import CANONICAL, as_image

#: ``{opcode: [[size, text with labels], [size, text]]}`` of py65's disassembler (as jennings
#: 0.39.0 shipped it) at ``$1234`` over the operand bytes ``$0A $10``.
PY65 = json.loads((Path(__file__).parent / "data" / "py65_text.json").read_text())


@pytest.mark.parametrize("op", range(256))
def test_insn_text_matches_py65_disassembler(op):
    mem = bytearray(0x10000)
    mem[0x1234:0x1237] = bytes([op, 0x0A, 0x10])
    labelled, plain = PY65["%02x" % op]
    assert insn_text(mem, 0x1234, {0x100A: "here", 0x0A: "zp"}) == tuple(labelled)
    assert insn_text(mem, 0x1234) == tuple(plain)


def test_upper_case_hex():
    mem = bytearray(0x10000)
    mem[0:3] = b"\xad\x0a\x10"
    assert insn_text(mem, 0, upper=True) == (3, "LDA $100A")
    assert insn_text(mem, 0) == (3, "LDA $100a")


def test_decode_wraps_at_ffff():
    m = as_image(b"")
    m[0xFFFF], m[0], m[1] = 0x4C, 0x34, 0x12
    i = decode(m, 0xFFFF)
    assert (i.mn, i.size, i.target, i.end) == ("JMP", 3, 0x1234, 0x10002)
    assert i.succ == ((1, 0x1234),)


def test_decode_fields_by_mode():
    m = as_image(bytes([0xD0, 0xFE, 0xB1, 0x20, 0x0B, 0x07, 0x20, 0x00, 0xC0]))
    br, ind, anc, jsr = decode(m, 0), decode(m, 2), decode(m, 4), decode(m, 6)
    assert (br.ref, br.target, br.operand) == (0, 0, 0xFE)
    assert (ind.mode, ind.ref, ind.target) == ("indy", 0x20, None)
    assert anc.illegal and anc.canonical and anc.ref is None
    assert jsr.target == 0xC000 and jsr.shape() == ("JSR", "abs", 3)


def test_canonical_is_what_acme_encodes_back():
    assert 0x00 in CANONICAL and 0xEA in CANONICAL
    assert 0x1A not in CANONICAL
    assert len(CANONICAL) < 256 and all(OPCODES[op] for op in CANONICAL)


def test_as_image_pads_and_truncates():
    assert as_image(b"\x01\x02").tolist()[:3] == [1, 2, 0]
    assert as_image(np.ones(0x10010, np.uint8)).size == 0x10000
