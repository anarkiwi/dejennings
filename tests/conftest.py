import pytest
from jennings.acme import Acme

import dejennings as dj

IRQ_PROGRAM = """
* = $c000
start   sei
        lda #<irq
        sta $0314
        lda #>irq
        sta $0315
        cli
        lda tab
        jsr $ffd2
        rts
irq     inc $d020
        lda $dc0d
        jmp $ea31
tab     !byte 1
"""


def assemble(src):
    """``(image, symbols)`` of ACME ``src`` assembled by jennings for the 6510."""
    a = Acme([("t", "!cpu 6510\n" + src)], cpu="6510").run()
    lo, data = a.image()
    img = dj.Image().place(lo, data)
    if lo + len(data) > 0x10000:
        img.segments = [(lo, 0x10000)]
    return img, a.symbols()


def prg_bytes(img):
    """The PRG of ``img``'s first segment."""
    lo, hi = img.merged()[0]
    return bytes([lo & 0xFF, lo >> 8]) + img.mem[lo:hi].tobytes()


@pytest.fixture(name="asm")
def fixture_asm():
    return assemble
