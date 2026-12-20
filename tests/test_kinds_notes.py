"""Entry kinds through Oracle, Stage.of and end_facts; front-end notes on rows and info."""

import json
from dataclasses import replace
from types import SimpleNamespace

from conftest import prg_bytes

import dejennings as dj
from dejennings.cli import FrontEnd, main, oracle_from_json
from dejennings.info import summary, summary_text

PROGRAM = """
* = $0801
start   lda #1
        jmp start
handler inc $d020
        rti
irq2    rti
"""


def _stage(pc, mem, starts, entries):
    facts = SimpleNamespace(
        starts=list(starts),
        edges=list(zip(starts, starts[1:])),
        fetches={a: [int(mem[a])] for a in starts},
        accesses={},
        entries=entries,
    )
    state = SimpleNamespace(ram=mem, port_data=0x37, port_dir=0x2F)
    return SimpleNamespace(pc=pc, cycle=0, end=None, facts=facts, state=state)


def _program(asm):
    img, sym = asm(PROGRAM)
    img.entry(sym["start"], "entry")
    return img, sym


def test_stage_entry_kinds_name_interrupt_entries(asm):
    img, sym = _program(asm)
    h, h2 = sym["handler"], sym["irq2"]
    stages = [
        _stage(sym["start"], img.mem.copy(), [sym["start"], sym["start"] + 2], {}),
        _stage(h, img.mem.copy(), [h, h + 3], {h: "irq"}),
        _stage(sym["start"], img.mem.copy(), [sym["start"], h2], [h2]),
    ]
    assert dj.Stage.of(stages[1], 1).oracle.entry_kinds == {h: "irq"}
    assert dj.Stage.of(stages[2], 2).oracle.entry_kinds == {}
    lsts = dj.listings(img, stages=stages)
    assert lsts["stage1"].entries[h] == "irq" and lsts["stage1"].labels[h] == "IRQ_%04X" % h
    assert lsts["stage0"].entries.get(h) is None
    assert lsts["stage2"].entries[h2] == "dynamic"
    stages[2].facts.entries = {h: "nmi", h2: "irq"}
    facts = dj.end_facts(stages)
    assert facts.entry_kinds == {h: "nmi", h2: "irq"} and facts.entries == {h, h2}
    o = oracle_from_json({"entries": [h], "entry_kinds": {str(h): "nmi"}})
    assert o.entry_kinds == {h: "nmi"}
    assert dj.descend(img, oracle=o).labels[h] == "NMI_%04X" % h


def test_notes_are_comments_on_rows_and_entries(asm):
    img, sym = _program(asm)
    img.entry(sym["handler"], "irq")
    h = sym["handler"]
    lst = dj.descend(img)
    data = max(lst.spans)[1] - 1
    noted = replace(lst, notes={h: ["entered at line 48\ncycle 7", "and 2 more"], data: ["x"]})
    rows = {r[:4]: r for r in dj.text(noted).splitlines()}
    assert rows["%04X" % h].endswith("; entered at line 48 cycle 7; and 2 more")
    assert dj.text(noted, comments_column=False) == dj.text(lst, comments_column=False)
    src = dj.source(noted)
    assert "; entered at line 48 cycle 7; and 2 more" in src
    assert dj.source(noted, notes=False) == dj.source(lst, notes=False)
    dj.roundtrip(noted)
    s = summary(noted, img)
    assert s["notes"]["$%04X" % h] == ["entered at line 48 cycle 7", "and 2 more"]
    line = next(ln for ln in summary_text(s).splitlines() if "$%04X" % h in ln)
    assert line.endswith("irq  ; entered at line 48 cycle 7; and 2 more")


def test_front_end_notes_reach_dis_info_and_linear(asm, capsys, tmp_path):
    img, sym = _program(asm)
    h = sym["handler"]

    class Front(FrontEnd):
        def notes(self, args, img):
            return {h: ["beam 48:7"], sym["start"]: ("start note",)}

    p = tmp_path / "n.prg"
    p.write_bytes(prg_bytes(img))
    for argv in (["dis", str(p), "--entry", "$%04X" % h], ["dis", str(p), "--linear"]):
        assert main(argv, front=Front()) == 0
        out = capsys.readouterr().out
        assert "; beam 48:7" in out and "; start note" in out
    assert main(["info", str(p), "--json"], front=Front()) == 0
    assert json.loads(capsys.readouterr().out)["notes"]["$%04X" % h] == ["beam 48:7"]
    assert main(["dis", str(p)]) == 0 and "beam" not in capsys.readouterr().out


def test_section_notes_override_shared_addresses(asm, capsys, tmp_path):
    img, sym = _program(asm)
    pc = sym["start"]

    class Front(FrontEnd):
        def notes(self, args, img):
            return {pc: ["first bank"]}

        def spaces(self, args, img):
            return {"second": (img, None)}

        def section_notes(self, args, img):
            return {"second": {pc: ["second bank"]}}

    p = tmp_path / "bank.prg"
    p.write_bytes(prg_bytes(img))
    assert main(["dis", str(p), "--entry", "$0801"], front=Front()) == 0
    left, right = capsys.readouterr().out.split("; ==== second")
    assert "first bank" in left and "second bank" not in left
    assert "second bank" in right and "first bank" not in right


def test_stage_extents_are_local(asm):
    img, sym = _program(asm)
    pc = sym["start"]
    stage = dj.Stage.of(_stage(pc, img.mem, [pc], {}), 0)
    data = dj.Extent(pc + 2, pc + 5)
    assert replace(stage, extents=(data,)).image(img).extents == [data]
    assert not stage.image(img).extents
