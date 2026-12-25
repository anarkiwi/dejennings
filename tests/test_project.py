"""Annotation tables as names, extents and prose, and what the checks refuse."""

import copy

import pytest

import dejennings as dj
from dejennings.project import Project, encode

CODE = """
* = $1000
start   lda mode
        cmp #2
        bne done
        jsr paint
done    rts
paint   lda #1
        sta mode
        rts
mode    !byte 0
text    !byte 8, 9, 33
"""
NOTES = """
[check]
private = ["evidence"]
fields = { name = "[a-z_]+", role = '[^\\n]+\\.' }

[[ban]]
pattern = '(?i)\\bperhaps\\b'
why = "speculation"

[[ban]]
pattern = '\\bLDA\\b'
why = "mnemonic"
fields = ["role"]

[function."$1000"]
name = "start"
role = "Paints once."
register_inputs = { A = "mode" }

[function."$100B"]
name = "paint"
role = "Sets mode."
callers = "1 site"
inline_comments = { "$100D" = "remember it" }

[region."$1011"]
name = "mode"
role = "What to show."
values = { "$01" = "edit", "$02" = "play" }
value_names = { "$01" = "EDIT", "$02" = "PLAY" }

[region."$1012"]
name = "text"
role = "A greeting."
evidence = "Perhaps read by $1000."

[text."$1012"]
encoding = "screen"
string = "HI!"

[imm."$1003"]
name = "PLAY_MODE"
"""


@pytest.fixture(name="notes")
def fixture_notes(tmp_path):
    """The tables of ``NOTES``."""
    path = tmp_path / "notes.toml"
    path.write_text(NOTES, "utf-8")
    return Project.load(path)


@pytest.fixture(name="lst")
def fixture_lst(asm):
    """The listing of ``CODE``."""
    img, sym = asm(CODE)
    return dj.descend(img, [sym["start"]])


def changed(notes, table, key, change):
    """``notes`` with ``change`` merged into one entry, ``None`` dropping a field."""
    raw = copy.deepcopy(notes.raw)
    body = raw.setdefault(table, {}).setdefault(key, {})
    body.update(change)
    raw[table][key] = {k: v for k, v in body.items() if v is not None}
    return Project(raw)


def test_the_tables_agree_with_the_listing(notes, lst):
    assert notes.check(lst) == []


@pytest.mark.parametrize(
    "table, key, change, complaint",
    [
        ("function", "$1000", {"name": "Start"}, "$1000.name: 'Start' does not match"),
        ("function", "$1000", {"role": None}, "$1000.role: None does not match"),
        ("function", "$1000", {"summary": "x"}, "$1000.summary: unknown field"),
        ("function", "$1000", {"name": "a"}, "$1000: 'a' is not an identifier"),
        ("function", "$1000", {"name": "text"}, "$1012: text is also at $1000"),
        ("function", "$1000", {"register_inputs": {"P": "mode"}}, "register_inputs: P"),
        ("function", "$1000", {"register_inputs": {"A": "none"}}, "register_inputs: A"),
        ("region", "$1011", {"values_kind": "some"}, "values_kind: 'some'"),
        ("region", "$1012", {"values_kind": "open"}, "values_kind: 'open'"),
        ("region", "$1012", {"values": {"1": "x"}}, "1: not $ and hex digits"),
        ("region", "$1012", {"values": {"$01": " "}}, "' ' is not one line"),
        (
            "region",
            "$1012",
            {"values": {"$03": "x"}, "values_kind": "flagset"},
            "$03 of a flagset is not a single bit",
        ),
        ("region", "$1012", {"value_names": {"$01": "ON"}}, "$01 = 'ON' is not a new name"),
        ("region", "$1011", {"value_names": {"$01": "text"}}, "text has another value"),
        (
            "region",
            "$1012",
            {"values": {"$04": "x"}, "value_names": {"$04": "EDIT"}},
            "EDIT has another value",
        ),
        ("function", "$1000", {"inline_comments": {"$1000": "a\nb"}}, "is not one line"),
        (
            "function",
            "$1000",
            {"inline_comments": {"$1001": "a"}},
            "$1001: inline_comments names no",
        ),
        ("refuted", "$1008", {"former_name": "x"}, "$1008: a refuted entry"),
        ("refuted", "$1008", {"former_name": "x", "ruling": "y", "name": "z"}, "no name"),
        ("function", "$1000", {"role": "Perhaps paints."}, "speculation: 'Perhaps'"),
        ("function", "$1000", {"role": "Runs LDA."}, "mnemonic: 'LDA'"),
        ("function", "$1000", {"notes": "Sets mode to $03: mode = $03."}, "mode cannot be $03"),
        ("function", "$1000", {"notes": "Calls $100B."}, "$100B is paint"),
        ("function", "$1000", {"notes": "Ends with mode at $02."}, "$02 is PLAY"),
        ("function", "$100B", {"callers": "2 JSR callers"}, "2 stated, 1 found"),
        ("text", "$1012", {"string": "HO!"}, "does not hold the declared bytes"),
        (
            "byte_runs",
            "$1011",
            {"runs": [{"byte": "$01", "count": 1}]},
            "$1011: the image does not",
        ),
        ("imm", "$1000", {"name": "X_MODE"}, "$1000: imm names no immediate"),
        ("smc_dispatch", "$1001", {}, "$1001: smc_dispatch names no instruction"),
        ("region", "$1012", {"name": None}, "$1012.name: None"),
    ],
)
def test_a_wrong_field_is_named(notes, lst, table, key, change, complaint):
    found = changed(notes, table, key, change).check(lst)
    assert any(complaint in line for line in found), found


@pytest.mark.parametrize(
    "change",
    [
        {"role": "Runs lda."},
        {"notes": "Runs LDA."},
        {"evidence": "Perhaps, says $100B."},
        {"notes": "Sets mode, then mode = $00."},
        {"notes": "Costs $0200 cycles, or $100BB."},
    ],
)
def test_allowed_prose(notes, lst, change):
    assert changed(notes, "function", "$1000", change).check(lst) == []


def test_data_needs_an_entry(notes, lst):
    raw = copy.deepcopy(notes.raw)
    del raw["region"]["$1012"], raw["text"]
    assert Project(raw).check(lst) == []
    del raw["region"]["$1011"], raw["function"]["$1000"]["register_inputs"]
    assert Project(raw).check(lst) == ["$1011-$1014: data without an entry"]


def test_renamed_rewrites_prose_only(notes):
    text = (
        '[function."$1000"]\nrole = "Calls $100B."\nevidence = "$100B"\n'
        'notes = """\nmode is $02 here, $02\n$100B,x and $03\n"""\nsignature = "$1011"\n'
    )
    out = notes.renamed(text)
    assert out == text.replace("Calls $100B", "Calls paint").replace(
        "mode is $02 here, $02\n$100B,x", "mode is PLAY here, PLAY\npaint,x"
    )
    assert notes.renamed(out) == out


def test_later_tables_name_an_address(tmp_path):
    first, second = tmp_path / "a.toml", tmp_path / "b.toml"
    first.write_text(
        '[function."$1000"]\nname = "one"\n[function."$1001"]\nname = "two"\n'
        '[function."$1002"]\nname = "three"\n[function."$1003"]\nname = "four"\n'
        '[names]\n"$1001" = "deux"\n"$1002" = "trois"\n'
        '[[state]]\naddr = "$1005"\nname = "flag"\n'
    )
    second.write_text(
        '[entry]\n"$1002" = "drei"\n'
        '[[state]]\naddr = "$1006"\nname = "count"\n'
        '[[segment]]\nstart = "$2000"\nend_excl = "$2100"\nname = "low"\nelement_size = 4\n'
        '[[segment]]\nstart = "$2080"\nend_excl = "$2090"\nname = "high"\n'
    )
    notes = Project.load(first, second)
    known = {0x1000: "HW", 0x1001: "HW1", 0xD020: "BORDER"}
    assert notes.names(known) == {
        0x1000: "HW",
        0x1001: "deux",
        0x1002: "drei",
        0x1003: "four",
        0x1005: "flag",
        0x1006: "count",
        0x2000: "low",
        0x2080: "high",
        0xD020: "BORDER",
    }
    assert notes.table("entry") == {0x1002: "drei"}
    assert notes.extents() == [
        dj.Extent(0x2000, 0x2080, 4, "low"),
        dj.Extent(0x2080, 0x2090, 1, "high"),
    ]
    second.write_text('[names]\n"$1001" = "zwei"\n')
    with pytest.raises(ValueError, match=r"\$1001 is given twice"):
        Project.load(first, second)


def test_facts_by_address(notes, lst):
    assert notes.register_inputs() == {0x1000: {"a": 0x1011}}
    assert notes.value_names() == {0x1011: {1: "EDIT", 2: "PLAY"}}
    assert notes.inline() == {0x100D: "remember it"}
    assert notes.constants(lst.mem) == {"PLAY_MODE": 2}
    assert [(a, f) for a, f, _ in notes.prose(("role", "callers"))] == [
        (0x1000, "role"),
        (0x100B, "role"),
        (0x100B, "callers"),
        (0x1011, "role"),
        (0x1012, "role"),
    ]


def test_one_constant_has_one_value(notes, lst):
    twice = changed(notes, "imm", "$100B", {"name": "PLAY_MODE"})
    assert twice.check(lst) == ["$100B: PLAY_MODE has another value elsewhere"]


@pytest.mark.parametrize(
    "kind, value, mask, held",
    [
        ("exhaustive", 2, 0xFF, True),
        ("exhaustive", 6, 0xFF, False),
        ("exhaustive", 0, 0xFF, True),
        ("exhaustive", 1, 0x01, False),
        ("flagset", 6, 0xFF, True),
        ("flagset", 8, 0xFF, False),
        ("open", 9, 0xFF, True),
        ("open", 2, 0x01, False),
    ],
)
def test_values_a_variable_holds(kind, value, mask, held):
    entry = {"name": "v", "values_kind": kind, "values": {"$02": "a", "$04": "b"}}
    assert Project({"region": {"$2000": entry}}).holds(0x2000, value, mask) == held


@pytest.mark.parametrize(
    "text, encoding, data",
    [
        ("Hi", "none", b"Hi"),
        ("@AZ[]", "screen", b"\x00\x01\x1a\x1b\x1d"),
        (" 9?", "screen", b" 9?"),
    ],
)
def test_text_encodings(text, encoding, data):
    assert encode(text, encoding) == data


@pytest.mark.parametrize("text, encoding", [("hi", "screen"), ("~", "screen"), ("A", "ebcdic")])
def test_text_without_an_encoding(text, encoding):
    with pytest.raises(ValueError):
        encode(text, encoding)


@pytest.mark.parametrize("text", ["1000", "$", "$12345", "$1000 ", 4096])
def test_an_address_is_a_dollar_and_digits(text):
    with pytest.raises(ValueError):
        dj.project.address(text)
