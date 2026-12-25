import numpy as np
import pytest
from conftest import IRQ_PROGRAM

import dejennings as dj
from dejennings import Klass, Oracle

DISPATCH = """
* = $1000
start   ldx #2
        lda tab,x
        sta $fb
        lda tab+1,x
        sta $fc
        jmp ($00fb)
rtsd    ldx #0
        lda hi,x
        pha
        lda lo,x
        pha
        rts
a1      clc
        bcc a2
        !byte $02,$02
a2      brk
        !byte $ff
b1      rts
b2      rts
tab     !word a1, b1
hi      !byte >(b2-1)
lo      !byte <(b2-1)
"""


def listing(asm, src, *entries, **kw):
    img, sym = asm(src)
    for name in entries or ("start",):
        img.entry(sym[name], "entry")
    lst = dj.descend(img, **kw)
    dj.roundtrip(lst)
    return lst, sym


def test_tables_and_rts_dispatch_resolve_by_value(asm):
    lst, sym = listing(asm, DISPATCH, "start", "rtsd")
    jmp = sym["start"] + 12
    assert lst.resolved[jmp] == (sym["b1"],)
    assert lst.resolved[sym["rtsd"] + 10] == (sym["b2"],)
    assert sym["a1"] not in lst.insns and not lst.unresolved


def test_forced_branch_side_is_unreachable_and_reported(asm):
    lst, sym = listing(asm, DISPATCH, "a1")
    bcc = sym["a1"] + 1
    assert (bcc, bcc + 2) in lst.unreachable and bcc + 2 not in lst.insns
    assert sym["a2"] in lst.insns
    kept, _ = listing(asm, DISPATCH, "a1", prune=False)
    assert bcc + 2 in kept.insns and not kept.unreachable


def test_brk_stops_and_its_padding_is_data(asm):
    lst, sym = listing(asm, DISPATCH, "a2", prune=False)
    assert sym["a2"] + 1 not in lst.insns
    assert lst.klass[sym["a2"] + 1] & Klass.OPCODE == 0


def test_unresolved_transfer_is_listed_never_guessed(asm):
    lst, sym = listing(asm, "* = $2000\nstart lda $c000\n sta $fb\n jmp ($00fb)\n")
    assert lst.unresolved == (sym["start"] + 5,)
    assert "unresolved" in dj.text(lst)


def test_oracle_edges_resolve_first(asm):
    img, sym = asm("* = $2000\nstart jmp ($00fb)\nthere rts\n")
    img.entry(sym["start"], "init")
    o = Oracle(executed=frozenset({sym["start"]}), edges=frozenset({(sym["start"], sym["there"])}))
    lst = dj.descend(img, oracle=o)
    assert lst.resolved[sym["start"]] == (sym["there"],)
    assert (sym["start"], sym["there"]) in lst.facts
    assert lst.klass[sym["there"]] & Klass.UNRUN
    assert lst.klass[sym["start"]] & Klass.EXECUTED


def test_resolvers_extend_and_clear_unresolved(asm):
    img, sym = asm("* = $2000\nstart jmp ($00fb)\nthere rts\n")
    img.entry(sym["start"], "init")
    seen = []

    def mine(m, insns, unresolved):
        seen.append((m.size, sorted(insns), unresolved))
        return {sym["start"]: [sym["there"]]}

    lst = dj.descend(img, resolvers=[mine])
    assert lst.resolved[sym["start"]] == (sym["there"],) and not lst.unresolved
    assert seen[0][2] == [sym["start"]]


def test_executed_overlap_is_primary_and_others_are_equates(asm):
    src = "* = $3000\nstart bit $00a9\n rts\n"
    img, sym = asm(src)
    img.entry(sym["start"], "init")
    inner = sym["start"] + 1
    o = Oracle(executed=frozenset({inner}))
    lst = dj.descend(img, oracle=o)
    assert lst.overlaps == {sym["start"]: (-1, 0)}
    assert [r.kind for r in lst.rows][:2] == ["data", "insn"]
    plain = dj.descend(img, [inner])
    assert plain.overlaps[inner] == (sym["start"], 1)
    text = dj.source(plain)
    assert "%s = %s + 1" % (plain.labels[inner], plain.labels[sym["start"]]) in text
    dj.roundtrip(plain)
    dj.roundtrip(lst)


def test_patched_jump_is_not_followed_by_its_image_target(asm):
    src = """
* = $4000
start   lda #<there
        sta jump+1
        lda #>there
        sta jump+2
jump    jmp $0000
there   rts
"""
    lst, sym = listing(asm, src)
    assert 0 not in lst.insns
    assert lst.klass[sym["jump"] + 1] & Klass.SMC_OPERAND
    assert "smc_%04X" % (sym["jump"] + 1) in lst.labels.values()
    assert sym["jump"] in lst.unresolved or sym["there"] in lst.resolved.get(sym["jump"], ())


def test_decoding_wraps_at_ffff(asm):
    img, _ = asm("* = $fffd\n !byte $ea, $4c, $00\n")
    img.place(0, b"\x10\x60")
    img.entry(0xFFFD, "init", 0x34)
    lst = dj.descend(img)
    assert lst.insns[0xFFFE].target == 0x1000
    assert lst.spans == ((0x0000, 0x0002), (0xFFFD, 0x10000))
    text = dj.roundtrip(lst)
    assert "!byte $4C,$00" in text


def test_kernal_call_is_named_and_not_followed(asm):
    img, sym = asm("* = $c000\nstart jsr $ffd2\n rts\n")
    img.entry(sym["start"], "init", 0x37)
    lst = dj.descend(img)
    assert lst.external[sym["start"]] == (0xFFD2, "rom")
    assert "JSR CHROUT" in dj.text(lst) and "rom $FFD2 CHROUT" in dj.text(lst)
    dj.roundtrip(lst)


def test_banked_out_kernal_is_ram_code(asm):
    src = """
* = $c000
start   lda #$35
        sta $01
        jsr $e000
        rts
* = $e000
        rts
"""
    img, sym = asm(src)
    img.segments = [(0xC000, 0xC008), (0xE000, 0xE001)]
    img.entry(sym["start"], "init", 0x37)
    lst = dj.descend(img)
    assert 0xE000 in lst.insns and lst.bank[0xE000] == 5
    assert lst.bank[sym["start"]] == 7
    kept = dj.descend(img, follow_rom=False, ports={sym["start"]: 0x37})
    assert 0xE000 in kept.insns


def test_unknown_bank_is_reported(asm):
    src = """
* = $c000
start   lda $c100
        sta $01
        jmp $e000
* = $e000
        rts
"""
    img, sym = asm(src)
    img.segments = [(0xC000, 0xC008), (0xE000, 0xE001)]
    img.entry(sym["start"], "init")
    lst = dj.descend(img)
    assert 0xE000 in lst.bank_unknown and 0xE000 in lst.insns
    assert lst.bank[0xE000] == -1


def test_irq_vector_install_is_an_entry(asm):
    lst, sym = listing(asm, IRQ_PROGRAM)
    assert lst.vectors == {0x0314: (sym["irq"],)}
    assert lst.entries[sym["irq"]] == "irq"
    text = dj.text(lst)
    assert "INC VIC_EXTCOL" in text and "STA RAM_IRQ_VECTOR" in text
    assert lst.external[sym["irq"] + 6] == (0xEA31, "rom")
    off, _ = listing(asm, IRQ_PROGRAM, vectors=False)
    assert off.vectors == lst.vectors and sym["irq"] not in off.entries
    assert sym["irq"] not in off.insns and set(off.insns) == set(lst.insns) - {
        sym["irq"],
        sym["irq"] + 3,
        sym["irq"] + 6,
    }


def test_io_mirror_named_and_round_trips(asm):
    lst, _ = listing(asm, "* = $1000\nstart sta $d438\n sta $d418\n lda $dc0d\n rts\n")
    text = dj.text(lst)
    assert "SID_MODE_VOL+$20" in text and "CIA1_ICR" in text
    src = dj.source(lst)
    assert "SID_MODE_VOL = $D418" in src


def test_extents_render_rows_and_seed_entries(asm):
    src = "* = $1000\nstart rts\nf1 rts\nf2 rts\ntab !word f1, f2\ndata !byte 1,2,3,4,5,6\n"
    img, sym = asm(src)
    img.entry(sym["start"], "init")
    ext = [
        dj.Extent(sym["tab"], sym["tab"] + 4, 2, "handlers", "code"),
        dj.Extent(sym["data"], sym["data"] + 6, 3, "pairs", "bytes"),
    ]
    lst = dj.descend(img, extents=ext)
    assert sym["f1"] in lst.insns and sym["f2"] in lst.insns
    assert lst.klass[sym["tab"]] & Klass.TABLE
    rows = [r for r in lst.rows if r.kind == "extent"]
    assert [r.n for r in rows] == [2, 2, 3, 3]
    assert "handlers:" in dj.text(lst) and ".word $%04X" % sym["f1"] in dj.text(lst)
    dj.roundtrip(lst)


def test_code_that_ran_inside_a_table_is_listed(asm):
    """Two voice blocks of code and operands, indexed as one table of the block's stride."""
    block = " lda #1\n sta $d400\n !byte 9,8\n"
    img, sym = asm("* = $1000\nstart jmp code\ntab !byte 7\ncode" + block + block + " rts\n")
    img.entry(sym["start"], "init")
    ran = {sym["start"]} | {sym["code"] + k for k in (0, 2, 7, 9)}
    table = dj.Extent(sym["tab"], sym["tab"] + 15, 7)
    lst = dj.descend(img, oracle=Oracle(executed=frozenset(ran)), extents=[table])
    assert ran <= {r.pc for r in lst.rows if r.kind == "insn"}
    rows = [(r.pc, r.n) for r in lst.rows if r.kind == "extent"]
    assert rows == [(sym["tab"] + 7 * k, 1) for k in range(3)]
    assert sum(r.n for r in lst.rows) == img.loaded().sum()
    dj.roundtrip(lst)


def test_oracle_accesses_class_data_and_forms(asm):
    img, sym = asm("* = $1000\nstart lda tab\n rts\ntab !byte 7\n")
    img.entry(sym["start"], "init")
    o = Oracle(
        executed=frozenset({sym["start"]}),
        fetches={sym["start"]: frozenset({0xAD, 0xAE})},
        accesses={(sym["start"], False): frozenset({sym["tab"]})},
    )
    lst = dj.descend(img, oracle=o)
    assert lst.klass[sym["tab"]] & Klass.DATA
    assert lst.insns[sym["start"]].forms == (0xAD, 0xAE)
    assert lst.klass[sym["start"]] & Klass.SMC_OPCODE
    assert "forms $AD,$AE" in dj.text(lst)
    assert lst.code_bytes()[sym["start"] : sym["start"] + 3].all()


def test_names_and_labeler_hooks(asm):
    img, sym = asm("* = $1000\nstart jsr sub\n rts\nsub rts\n")
    img.entry(sym["start"], "init")
    lst = dj.descend(img, names={sym["sub"]: "routine"})
    assert lst.labels[sym["sub"]] == "routine"
    lst = dj.descend(img, labeler=lambda a, why: "c_%x" % a if "call" in why else None)
    assert lst.labels[sym["sub"]] == "c_%x" % sym["sub"]
    assert lst.labels[sym["start"]] == "INIT"


def test_listing_accessors(asm):
    lst, sym = listing(asm, DISPATCH, "start", "rtsd")
    assert lst.starts().sum() == len(lst.insns)
    assert (sym["start"] + 12, sym["b1"]) in lst.edges()
    assert lst.line_of(sym["start"]) == 1 and lst.line_of(sym["tab"]) is None
    assert lst.lines()[0].tolist() == [1, sym["start"]]
    counts = lst.counts()
    assert counts["opcode"] == len(lst.primary()) and counts["bytes"] == 41


def test_whole_image_without_segments():
    m = np.zeros(0x10000, np.uint8)
    m[0x0200:0x0204] = [0xA9, 0x01, 0xD0, 0xFC]
    lst = dj.descend(m, [0x0200])
    assert lst.spans == ((0x0200, 0x0204),)
    dj.roundtrip(lst)


@pytest.mark.parametrize("seed", [1, 2])
def test_random_images_round_trip(seed):
    m = np.random.default_rng(seed).integers(0, 256, 0x10000).astype(np.uint8)
    lst = dj.descend(m, range(0, 0x10000, 211), prune=False, resolve=False)
    dj.roundtrip(lst)
    assert lst.overlaps


def test_io_rom_and_vector_classes(asm):
    lst, _ = listing(asm, IRQ_PROGRAM)
    assert lst.klass[0xD020] & Klass.IO and lst.klass[0xDC0D] & Klass.IO
    assert lst.klass[0xFFD2] & Klass.ROM and lst.klass[0xEA31] & Klass.ROM
    assert lst.klass[0x0314] & Klass.VECTOR and lst.klass[0x0315] & Klass.VECTOR
    ram, _ = listing(asm, "* = $c000\nstart lda #$34\n sta $01\n lda $d020\n rts\n")
    assert not ram.klass[0xD020] & Klass.IO


SPLIT = """
* = $1000
start   {touch}
        lda $10
        and #1
        tax
        lda lo,x
        sta $fb
        lda hi,x
        sta $fc
via     jmp ($00fb)
h0      lda #$00
        rts
h1      iny
        rts
lo      !byte <h0, <h1
hi      !byte >h0, >h1
"""


def _ran_to_h1(asm, touch="nop", reads=()):
    """``SPLIT`` with an oracle of the run through ``h1``: its executed starts and edges."""
    img, sym = asm(SPLIT.format(touch=touch))
    img.entry(sym["start"], "entry")
    path = sorted(pc for pc in dj.descend(img).insns if sym["start"] <= pc <= sym["via"])
    path += [sym["h1"], sym["h1"] + 1]
    edges = set(zip(path, path[1:]))
    accesses = {(sym["start"], False): frozenset(reads)} if reads else {}
    o = Oracle(executed=frozenset(path), edges=frozenset(edges), accesses=accesses)
    return dj.descend(img, oracle=o), sym


def test_an_executed_transfer_resolves_its_table_past_executed_starts(asm):
    """A run's edge does not stand in for the table: the table's untaken target is resolved
    too, its backward path running through executed code, and only the run's edges no table
    gives are facts."""
    lst, sym = _ran_to_h1(asm)
    assert lst.resolved[sym["via"]] == (sym["h0"], sym["h1"])
    assert sym["h0"] in lst.insns and (sym["via"], sym["h1"]) not in lst.facts


def test_a_target_the_run_only_reads_is_data(asm):
    """A table target whose bytes the run reads and never writes is not taken."""
    lst, sym = _ran_to_h1(asm, "lda h0+1", reads=[0])
    assert lst.resolved[sym["via"]] == (sym["h0"], sym["h1"])
    _, sym = asm(SPLIT.format(touch="lda h0+1"))
    lst, sym = _ran_to_h1(asm, "lda h0+1", reads=[sym["h0"] + 1])
    assert lst.resolved[sym["via"]] == (sym["h1"],) and sym["h0"] not in lst.insns


def test_a_target_inside_a_decoded_instruction_is_not_taken(asm):
    """Of table targets ``h0`` and ``h0+1``, the one inside ``h0``'s instruction is dropped."""
    src = SPLIT.format(touch="nop").replace("lda #$00", "lda #$ea")
    src = src.replace("lo      !byte <h0, <h1", "lo      !byte <h0, <h0+1")
    src = src.replace("hi      !byte >h0, >h1", "hi      !byte >h0, >h0+1")
    lst, sym = listing(asm, src)
    assert lst.resolved[sym["via"]] == (sym["h0"],)


@pytest.mark.parametrize("bank", [5, 7])
def test_modified_indirect_banked_table(asm, bank):
    img, s = asm(f"""
*=$2000
start lda #${bank:02x}
      sta $01
      ldx #2
      lda $a000,x
      sta $fb
      lda $a001,x
      sta $fc
      lda #$fb
      sta jump+1
jump  jmp ($00f8)
ram   rts
rom   rts
""")
    img.entry(s["start"], "entry")
    img.place(0xA002, s["ram"].to_bytes(2, "little"))
    lst = dj.descend(img, roms={0xA002: s["rom"].to_bytes(2, "little")})
    assert lst.resolved[s["jump"]] == (s["ram" if bank == 5 else "rom"],)
    dj.roundtrip(lst)
    if bank == 7:
        assert s["jump"] in dj.descend(img).unresolved


def test_dispatch_keeps_each_selector_pair(asm):
    img, s = asm("""
*=$2000
start and #1
      asl
      tax
      lda $a000,x
      sta $fb
      lda $a001,x
      sta $fc
jump  jmp ($00fb)
one   rts
*=$2110
two   rts
""")
    img.entry(s["start"], "entry", 0x37)
    table = b"".join(s[label].to_bytes(2, "little") for label in ("one", "two"))
    lst = dj.descend(img, roms={0xA000: table})
    assert lst.resolved[s["jump"]] == (s["one"], s["two"])
    dj.roundtrip(lst)


@pytest.mark.parametrize(
    "vector,body",
    [
        ("$30ff", "lda #<dest:sta $30ff:lda #>dest:sta $3000:!fill 64,$ea"),
        ("$00fb", "lda #$34:sta $01:lda $d000:sta $fb:lda $d001:sta $fc:lda #$37:sta $01"),
    ],
)
def test_modified_vector(asm, vector, body):
    img, s = asm(f"""
*=$2000
start {body}
jump jmp ({vector})
dest rts
""")
    img.entry(s["start"], "entry")
    if vector == "$00fb":
        img.place(0xD000, s["dest"].to_bytes(2, "little"))
    lst = dj.descend(img)
    assert lst.resolved[s["jump"]] == (s["dest"],)
    dj.roundtrip(lst)


def test_unknown_table_bank_remains_unresolved(asm):
    img, s = asm("""
*=$2000
start sta $01
jump jmp ($a000)
dest rts
other rts
""")
    img.entry(s["start"], "entry")
    img.place(0xA000, s["dest"].to_bytes(2, "little"))
    lst = dj.descend(img, roms={0xA000: s["other"].to_bytes(2, "little")})
    assert s["jump"] in lst.unresolved
    dj.roundtrip(lst)
