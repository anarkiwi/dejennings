"""Values stored to the CPU port and the vectors, past a store through a pointer."""

import pytest

import dejennings as dj

CELL = """
* = $c000
start   lda #%s
        sta $02
        ldy #0
        tya
        %s
        lda $02
        sta %s
        lda #>irq
        sta $0315
done    rts
irq     rti
"""


def listing(asm, *fields):
    img, sym = asm(CELL % fields)
    img.entry(sym["start"], "entry")
    return dj.descend(img), sym


@pytest.mark.parametrize("store, bank", [("sta $03", 5), ("sta ($fb),y", -1)])
def test_a_pointer_store_may_change_the_cell_the_port_is_set_from(asm, store, bank):
    lst, sym = listing(asm, "$35", store, "$01")
    assert lst.bank[sym["done"]] == bank


@pytest.mark.parametrize("store, known", [("sta $03", True), ("sta ($fb),y", False)])
def test_a_pointer_store_may_change_the_cell_a_vector_is_set_from(asm, store, known):
    lst, sym = listing(asm, "<irq", store, "$0314")
    assert lst.vectors == ({0x0314: (sym["irq"],)} if known else {})
