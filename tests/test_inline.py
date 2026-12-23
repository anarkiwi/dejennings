"""Return frames and inline bytes."""

import pytest

import dejennings as dj


@pytest.mark.parametrize("helper", ["", "jsr noop"])
def test_adjusted_nested_return(asm, helper):
    img, s = asm(f"""
* = $2000
outer jsr caller
      rts
caller jsr skip
payload !byte $ea,$ea
resume rts
skip {helper}
      pla
      cld
      clc
      adc #2
      pha
exit  rts
noop rts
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


SCAN = """
take pla
     sta $fb
     pla
     sta $fc
     ldy #0
read inc $fb
     bne fetch
     inc $fc
fetch lda ($fb),y
     bne read
"""

RESTORE = """
     lda $fc
     pha
     lda $fb
     pha
done rts
"""

TRANSFER = """
     inc $fb
     bne done
     inc $fc
done jmp ($fb)
"""


@pytest.mark.parametrize("suffix", [RESTORE, TRANSFER])
@pytest.mark.parametrize(
    "reader", [SCAN, SCAN.replace("take pla", "take bcc readfirst\n     clc\nreadfirst pla")]
)
def test_each_inline_string_has_its_own_continuation(asm, suffix, reader):
    img, s = asm("""
*=$20fb
start jsr take
first !byte $ea,$ea,$ea,0
second jsr take
empty !byte 0
resume rts
""" + reader + suffix)
    img.entry(s["start"], "entry")
    lst = dj.descend(img)
    assert not set(range(s["first"], s["second"])) & set(lst.insns)
    assert s["empty"] not in lst.insns
    assert {s["second"], s["resume"]} <= set(lst.insns)
    assert {(s["done"], s["second"]), (s["done"], s["resume"])} <= lst.edges(returns=True)
    dj.roundtrip(lst)


def test_length_byte_controls_the_number_of_skipped_bytes(asm):
    img, s = asm("""
*=$4000
start jsr take
payload !byte 3,$ea,$ea,$ea
resume rts
take pla
     sta $fb
     pla
     sta $fc
     ldy #1
     lda ($fb),y
     tax
skip inc $fb
     dex
     bpl skip
""" + RESTORE)
    img.entry(s["start"], "entry")
    lst = dj.descend(img)
    assert s["resume"] in lst.insns and s["payload"] not in lst.insns
    dj.roundtrip(lst)


@pytest.mark.parametrize(
    "case", ["indexed", "written", "branch", "loop", "unknown", "mixed", "port", "stack", "sp"]
)
def test_inconclusive_scans_retain_the_normal_site(asm, case):
    scan = SCAN
    if case in ("branch", "loop", "unknown", "port", "stack", "sp"):
        probe = {
            "branch": "bcs read",
            "loop": "bne fetch",
            "unknown": "lda $15",
            "port": "sta $01",
            "stack": "lda $01fe",
            "sp": "tsx",
        }[case]
        scan = scan.replace("fetch lda", f"fetch {probe}\n     lda")
    prefix = "sta payload,x" if case == "indexed" else "nop"
    img, s = asm(f"""
*=$2000
start {prefix}
      jsr take
payload !byte $ea,0
resume rts
""" + scan + RESTORE)
    img.entry(s["start"], "entry")
    writes = {(s["start"], True): {s["payload"]}} if case == "written" else {}
    forms = {s["fetch"]: {0xB1, 0xB2}} if case == "mixed" else {}
    lst = dj.descend(img, oracle=dj.Oracle(accesses=writes, fetches=forms))
    assert s["payload"] in lst.insns
    dj.roundtrip(lst)


def test_indexed_scan_with_an_independent_start_and_a_declared_table(asm):
    img, s = asm("""
*=$3000
start jsr take
payload !byte $ea,$ea,0
resume rts
take ldy #0
     pla
     sta $fb
     pla
     sta $fc
scan iny
     lda ($fb),y
     bne scan
     tya
     cld
     clc
     adc $fb
     sta $fb
     bcc finish
     inc $fc
finish nop
""" + RESTORE)
    img.entry(s["start"], "entry")
    lst = dj.descend(img, extents=[dj.Extent(s["payload"], s["resume"])])
    assert (s["done"], s["resume"]) in lst.edges(returns=True)
    dj.roundtrip(lst)
    img.entry(s["payload"] + 1, "entry")
    more = dj.descend(img)
    assert s["payload"] + 1 in more.insns and s["payload"] not in more.insns
    dj.roundtrip(more)


def test_nested_reader_and_restored_frame(asm):
    img, s = asm(
        """
*=$20fb
start jsr take
payload !byte $ea,$ea,$ea,0
resume rts
take pla
     sta $fb
     pla
     sta $fc
     jsr scan
"""
        + RESTORE
        + """
scan ldy #0
again jsr next
      bne again
      rts
next inc $fb
     bne fetch
     inc $fc
fetch lda ($fb),y
      rts
"""
    )
    img.entry(s["start"], "entry")
    lst = dj.descend(img)
    assert not set(range(s["payload"], s["resume"])) & set(lst.insns)
    assert (s["done"], s["resume"]) in lst.edges(returns=True)
    assert s["fetch"] in lst.insns
    dj.roundtrip(lst)


def test_nested_recursive_or_unknown_keeps_fallthrough(asm):
    img, s = asm("""
*=$2000
start jsr take
payload !byte $ea
resume rts
take jsr take
     rts
""")
    img.entry(s["start"], "entry")
    assert s["payload"] in dj.descend(img).insns


@pytest.mark.parametrize("delta", [0, 1, 2])
def test_both_outcomes_edit_private_frames(asm, delta):
    img, s = asm(f"""
*=$2000
start jsr take
payload !byte $ea
one rts
two rts
take bcc other
     pla
     cld
     clc
     adc #1
     pha
     rts
other pla
      cld
      clc
      adc #{delta}
      pha
      rts
""")
    img.entry(s["start"], "entry")
    lst = dj.descend(img)
    assert {t for _, t in lst.insns[s["start"]].succ} == {s["one"], s["payload"] + delta}
    assert (s["payload"] in lst.insns) == (delta == 0)
    dj.roundtrip(lst)


@pytest.mark.parametrize("bad", ["lda $22", "jmp other"])
def test_one_unprovable_path_preserves_fallthrough(asm, bad):
    img, s = asm(f"""
*=$2000
start jsr take
payload !byte $ea
resume rts
take bcs edit
other {bad}
edit pla
     cld
     clc
     adc #1
     pha
     rts
""")
    img.entry(s["start"], "entry")
    lst = dj.descend(img)
    assert [t for _, t in lst.insns[s["start"]].succ] == [s["payload"]]
