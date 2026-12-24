"""Code in the RAM under I/O, and what stores there reach."""

import pytest

import dejennings as dj
from dejennings import Klass

UNDER_IO = """
* = $1000
start   lda #%s
        sta $01
        sta hidden+1
        lda #$34
        sta $01
        jmp hidden
* = $d400
hidden  jsr $d500
        rts
* = $d500
        rts
"""


def listing(asm, src):
    img, sym = asm(src)
    img.entry(sym["start"], "entry")
    lst = dj.descend(img)
    dj.roundtrip(lst)
    return lst, sym


@pytest.mark.parametrize("port, target", [("$35", True), ("$34", False), ("$37", True)])
def test_a_chip_store_does_not_patch_the_code_under_it(asm, port, target):
    lst, sym = listing(asm, UNDER_IO % port)
    assert sym["hidden"] in lst.insns
    assert (0xD500 in lst.insns) == target
    assert bool(lst.klass[sym["hidden"] + 1] & Klass.SMC_OPERAND) != target
    assert (sym["hidden"] in lst.unresolved) != target


def test_a_store_under_an_unknown_port_may_patch(asm):
    lst, sym = listing(asm, UNDER_IO.replace("lda #%s", "lda $2000"))
    assert 0xD500 not in lst.insns and sym["hidden"] in lst.unresolved


def test_a_loaded_entry_under_io_is_ram_code(asm):
    img, _ = asm("* = $d400\n rts\n")
    lst = dj.descend(img, [0xD400])
    assert lst.insns[0xD400].mn == "RTS" and lst.bank[0xD400] == 4
    given = dj.descend(img, [0xD400], ports={0xD400: 0x35})
    assert not given.insns and list(given.entries) == [0xD400]
