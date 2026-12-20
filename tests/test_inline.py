"""Return frames and inline bytes."""

import pytest

import dejennings as dj


def test_adjusted_nested_return(asm):
    img, s = asm("""
* = $2000
outer jsr caller
      rts
caller jsr skip
payload !byte $ea,$ea
resume rts
skip  pla
      cld
      clc
      adc #2
      pha
exit  rts
""")
    img.entry(s["outer"], "entry")
    lst = dj.descend(img)
    assert s["payload"] not in lst.insns
    assert s["resume"] in lst.insns
    assert (s["exit"], s["resume"]) in lst.edges(returns=True)
    assert (s["resume"], s["outer"] + 3) in lst.edges(returns=True)
    assert lst.exits(s["caller"]) == [s["resume"]]
    dj.roundtrip(lst)


def test_consumed_return_and_independent_entry(asm):
    img, s = asm("""
* = $2000
start jsr take
data !byte $ea
other rts
take pla
     sta $fb
     pla
     sta $fc
     jmp other
""")
    img.entry(s["start"], "entry")
    lst = dj.descend(img)
    assert not lst.insns[s["start"]].succ
    assert s["data"] not in lst.insns and s["other"] in lst.insns
    assert (s["other"], s["data"]) not in lst.edges(returns=True)
    img.entry(s["data"], "entry")
    assert s["data"] in dj.descend(img).insns


@pytest.mark.parametrize("body", ["pla:clc:adc #1:pha", "pla:tax:txa:pha", "pla:pla:pla"])
def test_unknown_frame_preserves_fallthrough(asm, body):
    img, s = asm(f"""
* = $2000
start jsr proc
next  rts
proc  {body}
      rts
""")
    img.entry(s["start"], "entry")
    assert s["next"] in dj.descend(img).insns
