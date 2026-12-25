"""What analysis adds to the annotations of small programs."""

import pytest

import dejennings as dj
from dejennings.explain import Prose

MODE, COUNT, HELPER, PTR = 0x2000, 0x2001, 0x3000, 0xFB
NAMES = {MODE: "mode", COUNT: "count", HELPER: "helper", PTR: "ptr"}
ENTRY = {"name": "mode", "values": {"$00": "off", "$02": "edit", "$04": "play"}}
ENTRY["value_names"] = {"$00": "OFF", "$02": "EDIT"}
TABLES = {
    "function": {"$1000": {"name": "start"}, "$3000": {"name": "helper"}},
    "region": {"$2000": ENTRY},
    "names": {"$2001": "count", "$00FB": "ptr"},
}


def explained(asm, code, entries=("start",), **tables):
    """``(Known, Findings, symbols)`` of ``code`` at $1000 with ``helper`` at $3000."""
    src = "* = $1000\nstart\n%s\n rts\nend\n* = $3000\nhelper lda $2001\n sec\n rts\n" % code
    img, sym = asm(src)
    img.segments = [(0x1000, sym["end"]), (0x3000, 0x3005)]
    lst = dj.descend(img, [sym[e] for e in entries] + [HELPER], resolve=False, prune=False)
    notes = dj.Project(TABLES | tables)
    found = dj.analyse(lst, notes, [0x1000])
    return dj.explain(lst, notes, found=found), found, sym


def said(asm, code, **tables):
    """The words beside the branch at the label ``at``."""
    known, _, sym = explained(asm, code, **tables)
    return known.beside.get(sym["at"], [None])[0]


@pytest.mark.parametrize(
    "code, words",
    [
        ("cmp #2\nat beq *+2", "mode was EDIT?"),
        ("cmp #7\nat bne *+2", "mode was not $07?"),
        ("cmp #7\nat bcc *+2", "mode was below $07?"),
        ("cmp count\nat bcs *+2", "mode was count or above?"),
        ("at beq *+2", "mode was OFF?"),
        ("at bne *+2", "mode was not OFF?"),
        ("ldx count\nat bne *+2", "count was non-zero?"),
        ("at bmi *+2", "mode had bit 7 set?"),
        ("asl\nat bpl *+2", "mode had bit 6 clear?"),
        ("asl\nat bcs *+2", "mode had bit 7 set?"),
        ("and #4\nat beq *+2", "(mode & $04) was zero?"),
        ("eor count\nat bne *+2", "(mode ^ count) was non-zero?"),
        ("lsr\ncmp #3\nat beq *+2", "(mode >> 1) was $03?"),
        ("clc\nadc #5\nat bcc *+2", "mode + $05 did not carry?"),
        ("sec\nsbc #5\nat bcs *+2", "mode − $05 did not borrow?"),
        ("sec\nadc #5\nat bcs *+2", "mode + $05 + 1 carried?"),
        ("cmp count\nadc #5\nat bcs *+2", "mode + $05 with carry carried?"),
        ("clc\nadc count\ncmp #9\nat beq *+2", "(mode + count) was $09?"),
        ("clc\nadc count\nat bvs *+2", "overflow((mode + count)) was non-zero?"),
        ("tax\ninx\ninx\ncpx #4\nat beq *+2", "(mode + 2) was $04?"),
        ("tax\ninx\ndex\nat beq *+2", "mode was OFF?"),
        ("jsr helper\nat bcs *+2", "helper returned carry set?"),
        ("jsr helper\nat beq *+2", "helper returned zero?"),
        ("jsr helper\ncmp #1\nat beq *+2", "helper->A was $01?"),
        ("jsr $4000\ncpx #1\nat beq *+2", "$4000->X was $01?"),
        ("lda #1\nat bne *+2", "always taken"),
        ("lda #0\nat bne *+2", "never taken"),
        ("lda (ptr),y\nat beq *+2", "(ptr),Y was zero?"),
        ("lda (ptr,x)\nat beq *+2", "(ptr,X) was zero?"),
        ("lda count,x\nat beq *+2", "count,X was zero?"),
        ("cpy #2\nat beq *+2", "Y was $02?"),
        ("pla\nat beq *+2", "pulled byte was zero?"),
        ("at bcs *+2", "carry was non-zero?"),
        ("bne t\nldx #3\nt cpx count\nat beq *+2", "(X or $03) was count?"),
        ("lda #0\nsta t+1\nt lda #1\nat beq *+2", "start_$9 was zero?"),
        ("sta t+1\nt lda count\nat beq *+2", "memory through start_$7 was zero?"),
        ("ldx #5\nt dex\nat bne t", "(X − 1) was non-zero?"),
    ],
)
def test_words(asm, code, words):
    names = "ptr = $fb\nmode = $2000\ncount = $2001\n"
    assert said(asm, names + "lda mode\n" + code) == words


def test_a_place_without_a_name():
    prose = Prose(NAMES, {0x1000: "start"}, {})
    assert [prose.place(a) for a in (MODE, 0x0FFF, 0x1010)] == ["mode", "$0FFF", "start_$10"]


def test_no_block_names_memory_outside_the_program(asm):
    code = "lda $1800\nat beq *+2"
    assert said(asm, code) == "$1800 was zero?"
    assert said(asm, code, names={"$1800": "flag"}) == "flag was zero?"


def test_an_unknown_choice_has_no_words(asm):
    steps = "".join("t%d bne t%d\nldx #%d\n" % (n, n + 1, n + 3) for n in range(3))
    code = "lda $2000\n%st3 cpx $2001\nat beq *+2"
    assert said(asm, code % steps) is None
    assert said(asm, code % steps, branch={}) is None


def test_the_projects_words_win(asm):
    src = "lda $2000\ncmp #2\nat beq *+2"
    at = {"$1005": {"condition": "editing?"}}
    assert said(asm, src, branch=at) == "editing?"


def test_register_inputs_name_the_variable(asm):
    held = {"$1000": {"name": "start", "register_inputs": {"Y": "mode"}}}
    assert said(asm, "cpy #2\nat beq *+2", function=held) == "mode was EDIT?"


def test_a_switch_lists_its_cases(asm):
    tests = "".join("cmp #%d\nbeq far\n" % value for value in (1, 2, 3))
    known, _, sym = explained(asm, "lda $2000\ncase %slda #0\nrts\nfar inx" % tests)
    assert known.above == {
        sym["case"]: [
            "─── switch (mode) — 3 cases ───",
            "    case $01                    → start_1",
            "    case EDIT                   → start_1",
            "    case $03                    → start_1",
            "    default                     → $%04X" % (sym["case"] + 12),
        ]
    }
    assert not explained(asm, "lda $2000\ncmp #1\nbeq far\ncmp #2\nbeq far\nfar inx")[0].above


def test_an_immediate_is_named_when_all_it_meets_agree(asm):
    def names(code, **tables):
        return explained(asm, code, **tables)[0].immediates

    assert names("lda #2\nsta $2000") == {0x1000: "EDIT"}
    assert names("lda #4\nsta $2000") == {}
    assert names("lda $2000\nand #2\ncmp #2") == {}
    other = ENTRY | {"name": "count", "value_names": {"$02": "TWO"}}
    both = {"$2000": ENTRY, "$2001": other}
    assert names("lda #2\nsta $2000\nsta $2001") == {0x1000: "EDIT"}
    assert names("lda #2\nsta $2000\nsta $2001", region=both) == {}
    assert names("lda #2\nsta $2000", imm={"$1000": {"name": "MINE"}}) == {0x1000: "MINE"}


def test_what_a_store_sets_in_a_register(asm):
    code = "lda #$21\nsta $d404\nsta $2001\nsta $d404,x\nlda $2000\nsta $d404"
    known, _, _ = explained(asm, code, names={"$D404": "voice"})
    assert known.beside == {0x1002: ["; voice := SAW GATE"]}
    ram = {"$1000": {"name": "start", "bank": "ram"}}
    assert not explained(asm, code, function=ram)[0].beside


def test_the_registers_of_functions(asm):
    code = "jsr helper\nsta $2000\njsr $ffd2"
    known, _, _ = explained(asm, code)
    want = {"inputs": "", "outputs": "A", "registers_clobbered": "A"}
    assert known.facts[HELPER] == want and known.facts[0x1000] == want | {"outputs": ""}
    assert 0x1000 not in explained(asm, "jsr $4000")[0].facts
    kept = explained(asm, "inc $2000")[0].facts[0x1000]
    assert kept["registers_clobbered"] == "none (preserves A/X/Y)"


PATCHED = """
 lda #$ea
 sta op
 stx call+1
 stx way+1
 stx load+1
op asl
way bne way
call jsr helper
load lda #0
"""


def test_patched_instructions_join_the_projects(asm):
    known, _, sym = explained(asm, PATCHED)
    op = {"patch_sources": [0x1002], "candidate_opcodes": ["NOP"], "inconclusive": False}
    assert known.patches == {
        "smc_opcode": {sym["op"]: op},
        "smc_branch": {sym["way"]: {"patch_sources": [0x1008]}},
        "smc_dispatch": {sym["call"]: {"patch_sources": [0x1005]}},
    }
    mine = {"patch_sources": ["$3000"], "candidate_opcodes": ["JMP"], "description": "d"}
    at = "$%04X" % sym["op"]
    got = explained(asm, PATCHED, smc_opcode={at: mine})[0].patches["smc_opcode"][sym["op"]]
    assert got["patch_sources"] == [0x1002, 0x3000] and got["description"] == "d"
    assert got["candidate_opcodes"] == ["JMP"]
    (unknown,) = explained(asm, "sty op\nop asl")[0].patches["smc_opcode"].values()
    assert unknown["inconclusive"] and not unknown["candidate_opcodes"]


def test_the_targets_a_project_gives_a_patched_call(asm):
    code = "sta call+1\ncall jsr $4000\nat bcs *+2"
    known, _, sym = explained(asm, code)
    assert 0x1000 not in known.facts
    assert known.beside[sym["at"]] == ["callee returned carry set?"]
    given = {"$1003": {"targets": [{"addr": "$3000"}]}}
    known, found, _ = explained(asm, code, smc_dispatch=given)
    assert known.facts[0x1000]["registers_clobbered"] == "A"
    assert known.beside[sym["at"]] == ["helper returned carry set?"]
    assert found.patches["smc_dispatch"][0x1003]["patch_sources"] == [0x1000]


def test_a_store_to_the_io_area_patches_only_ram(asm):
    src = "* = $1000\n lda #$ea\n sta $d400\n rts\n* = $d400\n asl\n rts\n"
    img, _ = asm(src)
    img.segments = [(0x1000, 0x1006), (0xD400, 0xD402)]
    lst = dj.descend(img, [0x1000, 0xD400], resolve=False)
    entry = {"name": "start"}
    chips = dj.analyse(lst, dj.Project({"function": {"$1000": entry}}))
    ram = dj.analyse(lst, dj.Project({"function": {"$1000": entry | {"bank": "ram"}}}))
    assert not chips.patches["smc_opcode"]
    assert ram.patches["smc_opcode"][0xD400]["candidate_opcodes"] == ["NOP"]


@pytest.mark.parametrize(
    "kind, code, wrong",
    [
        ("exhaustive", "lda $2000\ncmp #2", None),
        ("exhaustive", "lda $2000\ncmp #3", "$1003: #$03 is no value of mode"),
        ("exhaustive", "lda $2000\nand #1\ncmp #1", None),
        ("exhaustive", "lda $2000\nand #3\ncmp #3", "$1005: #$03 is no value of mode & $03"),
        ("exhaustive", "lda #5\nsta $2000", "$1002: #$05 is no value of mode"),
        ("flagset", "lda $2000\ncmp #6", None),
        ("open", "lda $2000\ncmp #9", None),
    ],
)
def test_check_names_constants_a_variable_cannot_hold(asm, kind, code, wrong):
    values = {"$02": "a", "$04": "b"} | ({} if kind == "flagset" else {"$15": "c"})
    entry = {"name": "mode", "values_kind": kind, "values": values}
    _, found, _ = explained(asm, code, region={"$2000": entry})
    notes = dj.Project({"region": {"$2000": entry}})
    assert notes.check(constants=found.code.constants()) == [wrong] * bool(wrong)


def test_the_source_shows_what_was_found(asm):
    src = "* = $1000\nstart lda $2000\n cmp #2\n beq *+2\n sty op\nop asl\n rts\n"
    lst = dj.descend(asm(src)[0], [0x1000], resolve=False)
    notes = dj.Project({k: v for k, v in TABLES.items() if k != "names"})
    text = dj.source(lst, project=notes, known=dj.explain(lst, notes))
    dj.roundtrip(lst, text)
    assert "mode was EDIT?" in text and "#EDIT" in text and "Patched at: $1007" in text
