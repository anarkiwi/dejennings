import os
from pathlib import Path

import pytest
from jennings.acme import Acme

import dejennings as dj

GI = Path(os.environ.get("DEJENNINGS_GI", "/scratch/claude/anarkiwi/re/gravity-inversion"))
HVSC = Path(os.environ.get("DEJENNINGS_HVSC", "/scratch/datasets/hvsc"))
CURATED = {
    "commando": GI / "tunes" / "commando" / "build" / "ref.sid",
    "automatas": GI / "fixtures" / "Automatas.sid",
    "ghouls": GI / "fixtures" / "Ghouls_n_Ghosts.sid",
    "incoherent": GI / "fixtures" / "Incoherent_Nightmare_tune_2.sid",
    "emomyst": GI / "fixtures" / "Emomyst.sid",
}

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


@pytest.fixture(name="asm")
def fixture_asm():
    return assemble
