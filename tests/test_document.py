"""Documented source of a small program, in every dialect and back through its assembler."""

import re
import tomllib

import pytest
from test_dialects import DIALECTS, verify

import dejennings as dj
from dejennings.document import Known, document, numbered
from dejennings.project import Project

CODE = """
zp = 5
* = $1000
start     lda mode
          cmp #2
          bne start_out
again     jsr show
          dec zp
          bne again
start_out jmp ($1100)
show      ldx #0
patched   lda #0
          sta patched+1
          lda records+6
          lda records+17,x
          sta $0402,x
          sta $d812,x
          jsr hidden
          rts
hidden    lda voices+1
          sta voices+3
          sta show+1
          !byte $07, $05
voices    ldy #1
          lda #2
          !byte $a7, $05, $ad, $05, $00
          rts
mode      !byte 0
          * = $1100
vector    !byte <show, >show
greeting  !byte 8, 9, 33, 8, 9, 33
runs      !byte 7, 7, 7, 1, 2, 1, 2, 9
records   !fill 32, 3
pattern   !fill 160, 0
          !byte 1
          * = $1200
"""
NOTES = r"""
[source]
title = "A small program."
overview = "It shows."
equates = "NAMES"

[names]
"$0005" = "zp"
"$0400" = "screen"
"$1007" = "again"
"$D800" = "colours"

[function."$1000"]
name = "start"
role = "Shows until done."
inputs = "none"
notes = "First.\n\n\nSecond."

[region."$1011"]
name = "show"
role = "Shows."

[region."$1028"]
name = "hidden"
role = "Runs under the I/O area."
bank = "ram"

[region."$103D"]
name = "mode"
role = "What to show."
values_kind = "open"
values = { "$02" = "play", "$01" = "edit" }
value_names = { "$01" = "EDIT", "$02" = "PLAY" }
notes = "One line."

[region."$1102"]
name = "greeting"
role = "A greeting."
notes = "Two\nlines."

[text."$1102"]
encoding = "screen"
string = "HI!"
reps = 2

[byte_runs."$1108"]
runs = [{ byte = "$07", count = 3 }, { bytes = ["$01", "$02"], reps = 2 }, { bytes = ["$09"] }]

[imm."$1013"]
name = "NOTHING"

[[area]]
start = "$0400"
end_excl = "$0800"

[[area]]
start = "$D800"
end_excl = "$DC00"
io = true

[[band]]
start = "$0000"
heading = "LOW"

[[band]]
start = "$1000"
heading = "PROGRAM"

[struct.Pair]
size = 4
fields = [
    { offset = 2, name = "hi", comment = "high part" },
    { offset = 0, name = "lo", bit_layout = [{ bit = 7, name = "on", meaning = "is on" }, { bits = "3..0", name = "level" }] },
]

[struct.Voice]
size = 5
fields = [{ offset = 1, name = "pitch" }, { offset = 3, name = "wave" }]

[[segment]]
start = "$1110"
end_excl = "$1130"
name = "records"
element_size = 4
struct = "Pair"
container = { name = "Block", size = 16, element_count = 2 }
comment = "Pairs."

[[segment]]
start = "$1033"
name = "voice_a"
struct = "Voice"
instances = ["voice_a"]

[[map]]
image = true
bands = [{ start = "$0400", end_excl = "$0800", kind = "sys", text = "screen" }]

[smc_dispatch."$100E"]
description = "Two\nlines."
patch_sources = ["$1000"]
targets = [{ addr = "$1011", name = "show", context = "always" }]
"""


def program(asm, code=CODE):
    """The listing of ``code`` and its symbols."""
    img, sym = asm(code)
    entries = [sym[n] for n in ("start", "show", "hidden") if n in sym]
    return dj.descend(img, entries, resolve=False), sym


@pytest.fixture(name="notes")
def fixture_notes():
    return Project(tomllib.loads(NOTES))


@pytest.fixture(name="lst")
def fixture_lst(asm):
    return program(asm)[0]


def lines(src):
    """The lines of ``src`` with runs of blanks as one."""
    return [" ".join(line.split()) for line in src.splitlines()]


@pytest.mark.parametrize("dialect", DIALECTS)
def test_every_dialect_assembles_to_the_image(notes, lst, dialect, tmp_path):
    src = dj.source(lst, dialect=dialect, project=notes)
    assert "slo zp" in " ".join(src.split()) and "dj_" not in src
    verify(dialect, lst, tmp_path, src)


def test_acme_round_trips(notes, lst):
    dj.roundtrip(lst, dj.source(lst, project=notes))


@pytest.mark.parametrize("bare", ["function", "region", "struct", "text", "segment", "map"])
def test_no_table_is_needed(notes, lst, bare):
    raw = {k: v for k, v in notes.raw.items() if k != bare}
    if bare == "struct":
        del raw["segment"]
    dj.roundtrip(lst, dj.source(lst, project=Project(raw)))


def test_operands_say_what_they_reach(notes, lst):
    src = lines(dj.source(lst, dialect="kickass", project=notes))
    for text in (
        "lda mode // $1000",
        "again: jsr show // $1007",
        "bne again // $100C",
        "sta show + $03 // $1015",
        "lda records + 1*Pair_size + Pair_hi // $1018",
        "lda records + 1*Block_size + $01,x // $101B",
        "sta screen + $02,x // $101E",
        "sta colours + $12,x // $1021",
        "lda voice_a.pitch // $1028",
        "sta voice_a.wave // $102B",
        "lda.abs zp // $1039",
    ):
        assert text in src, text


def test_data_rows(notes, lst):
    src = "\n".join(lines(dj.source(lst, dialect="kickass", project=notes)))
    assert '.for (var i=0; i<2; i++) {\n.text "HI!"\n}' in src
    assert ".fill 3, $07\n.for (var i=0; i<2; i++) {\n.byte $01, $02\n}\n.byte $09" in src
    assert ".fill 32, $03 // $1110-$112F" in src
    assert src.index("SEGMENT records ($1110-$112F, 32 bytes, element_size=4)") < src.index(
        ".fill 32, $03"
    )


def test_a_block_is_a_scope_with_its_prose_above(notes, lst):
    src = dj.source(lst, dialect="kickass", project=notes)
    head, body = src.split("\nshow: {\n")
    assert "// $1011  show" in head and "// Shows." in head
    assert "callers:" in head.rsplit("$1011  show", 1)[1] and "$1007" in head
    assert body.index("rts") < body.index("\n}\n")
    ca65 = dj.source(lst, dialect="ca65", project=notes)
    assert re.search(r"^show: +ldx", ca65, re.M) and "{" not in ca65


def test_equates_constants_and_layouts(notes, lst):
    src = "\n".join(lines(dj.source(lst, dialect="kickass", project=notes)))
    assert ".label zp = $0005" in src and ".label screen = $0400" in src
    assert ".label mode = $103D\n.label EDIT = $01\n.label PLAY = $02" in src
    assert ".label NOTHING = $0000" in src
    assert src.index("── LOW ") < src.index(".label zp") < src.index("── PROGRAM ")
    assert src.index("── PROGRAM ") < src.index(".label mode")
    assert ".label Pair_size = $0004" in src and ".label Pair_hi = $0002 // high part" in src
    assert "on = is on" in src and "Pair.lo (bit layout, byte +$00)" in src


def test_memory_map(notes, lst):
    src = lines(dj.source(lst, dialect="kickass", project=notes))
    assert "// $0400 ········ 1 K screen" in src
    assert "// $1110 ▒▒▒▒▒▒▒▒ 32 B records" in src
    assert any(line.startswith("// $1000 ████████ 272 B code") for line in src)


def test_nested_segments_leave_no_unused_gap(lst):
    outer = {"start": "$1100", "end_excl": "$11D1", "name": "outer"}
    inner = {"start": "$1110", "end_excl": "$1120", "name": "inner"}
    notes = Project({"source": {"title": "T"}, "segment": [outer, inner], "map": [{"image": True}]})
    src = dj.source(lst, dialect="kickass", project=notes)
    rows = [line for line in lines(src) if "unused" in line]
    assert not [row for row in rows if "$11" in row and "$11D1" not in row], rows


def test_patched_instruction_note(notes, lst):
    src = dj.source(lst, dialect="kickass", project=notes)
    note = src[src.index("SMC-patched JMP") : src.index("// $100E")]
    assert "Patched at: $1000" in note and "$1011  show" in note and "[always]" in note


def test_known_facts_are_written_in(notes, lst):
    known = Known(
        names=notes.names() | {0x100E: "leave"},
        immediates={0x1003: "PLAY"},
        above={0x1007: ["draws it"]},
        beside={0x100A: ["one less"]},
        facts={0x1011: {"registers_clobbered": "A, X"}, 0x1000: {"inputs": "ignored"}},
    )
    src = lines(document(lst, notes, dialect="kickass", known=known))
    assert "cmp #PLAY // $1003" in src
    assert "leave: jmp (mode + $C3) // $100E" in src
    above = next(i for i, line in enumerate(src) if line.startswith("again: jsr show"))
    assert "draws it" in src[above - 1]
    assert any(line.startswith("dec zp // $100A") and "one less" in line for line in src)
    assert "// registers clobbered: A, X" in src and "// inputs: none" in src
    assert not any("ignored" in line for line in src)


def test_inline_comment_stands_above_its_instruction(notes, lst):
    body = {"name": "start", "inline_comments": {"$1003": "is it on"}}
    raw = notes.raw | {"function": {"$1000": body}}
    src = lines(dj.source(lst, dialect="kickass", project=Project(raw)))
    assert src[src.index("cmp #$02 // $1003") - 1] == "// is it on"


def test_a_remark_stands_beside_its_instruction(notes, lst):
    raw = notes.raw | {"beside": {"$1003": "is it on", "$1012": "unseen"}}
    known = Known(beside={0x1003: ["asked once"]})
    src = lines(dj.source(lst, dialect="kickass", project=Project(raw), known=known))
    assert "cmp #$02 // $1003 is it on asked once" in src
    assert "$1012: beside names no instruction" in Project(raw).check(lst)


@pytest.mark.parametrize("dialect", ["acme", *DIALECTS])
def test_a_record_over_code_names_its_address_once(notes, lst, dialect):
    src = dj.source(lst, dialect=dialect, project=notes)
    assert len(re.findall(r"^(?:\.label )?voice_a(?: *=| *:|\b *\.block)", src, re.M)) == 1


def test_only_code_under_io_sees_the_ram(asm):
    """An address with a register and RAM behind it is named by which the code reaches."""
    img, _ = asm("* = $1000\n sta $d015\n rts\n* = $d010\n lda $d015\n rts\n !byte 0, 0, 0\n")
    img.segments = [(0x1000, 0x1004), (0xD010, 0xD017)]
    lst = dj.descend(img, [0x1000, 0xD010], resolve=False)
    tables = {
        "function": {"$1000": {"name": "start"}, "$D010": {"name": "hidden", "bank": "ram"}},
        "names": {"$D000": "chips"},
        "area": [{"start": "$D000", "end_excl": "$D400", "io": True}],
    }
    src = dj.source(lst, project=Project(tables))
    dj.roundtrip(lst, src)
    assert "sta  chips + $15" in src and "lda  hidden + $05" in src


def test_numbered_names_skip_taken_ones(lst):
    given = {0x1000: "start", 0x1011: "start_1"}
    names = numbered(lst, given, {0x1000: "start"})
    fresh = {a: n for a, n in names.items() if a not in given}
    assert fresh[0x1007] == "start_2" and len(set(names.values())) == len(names)


def test_nothing_is_named_without_tables(lst):
    src = dj.source(lst, project=Project({}))
    dj.roundtrip(lst, src)
    assert "$1000" in src and "zp" not in src and "MEMORY MAP" not in src


DATA = (
    """
* = $1000
start   lda pat
        jmp ghost
ghost   lda voice+1
        !byte $02
sparse  rts
bytes   !byte $20, <sparse, >sparse
pat     """
    + "!byte "
    + ", ".join(["1, 2, 3, 4"] * 40)
    + """
odd     !byte 9
voice   !fill 24, 5
"""
)


@pytest.fixture(name="table")
def fixture_table(asm):
    """A listing with repeated rows, a jam and a record of data, and its symbols."""
    img, sym = asm(DATA)
    return dj.descend(img, [sym["start"], sym["sparse"]], resolve=False), sym


@pytest.mark.parametrize("dialect", ["acme", *DIALECTS])
def test_rows_records_and_jams_of_data(table, dialect, tmp_path):
    lst, sym = table
    record = {"size": 24, "fields": [{"offset": 1, "name": "pitch"}]}
    over = {"start": "$%04X" % sym["voice"], "name": "voice", "struct": "V", "instances": ["voice"]}
    names = {"$%04X" % sym["sparse"]: "sparse"}
    notes = Project({"struct": {"V": record}, "segment": [over], "names": names})
    src = dj.source(lst, dialect=dialect, project=notes)
    assert "identical rows)" in src and "no named fields, +$08..+$17" in src
    assert len(re.findall(r"^(?:\.label )?voice\b[ :]*(?:=|\{|\.block)", src, re.M)) == 1
    if dialect == "acme":
        dj.roundtrip(lst, src)
    else:
        verify(dialect, lst, tmp_path, src)


def test_reached_only_by_data(table):
    lst, sym = table
    region = {"$%04X" % sym["sparse"]: {"name": "sparse", "role": "Ends."}}
    src = lines(dj.source(lst, project=Project({"region": region})))
    assert [line for line in src if line.startswith("; apparent (from data):")]


@pytest.mark.parametrize(
    "table_name, patch, said",
    [
        ("smc_opcode", {"candidate_opcodes": ["LDA", "LDX"]}, "LDA can flip to: LDA / LDX"),
        ("smc_opcode", {"inconclusive": True}, "LDA writer-source inconclusive"),
        ("smc_opcode", {"targets": [{"addr": "$1012"}]}, "When patched, jumps to:"),
        ("smc_branch", {}, "branch — static target is the unpatched default"),
        ("smc_dispatch", {}, "LDA (targets uncatalogued)"),
    ],
)
def test_each_sort_of_patch_is_described(lst, table_name, patch, said):
    raw = {table_name: {"$1000": patch}}
    src = dj.source(lst, project=Project(raw))
    assert said in src and "Patched at: (unknown)" in src
    dj.roundtrip(lst, src)
