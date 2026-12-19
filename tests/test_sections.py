import json
from types import SimpleNamespace

import numpy as np
import pytest
from conftest import prg_bytes
from vagrant_moses.roms import RomFetchError

import dejennings as dj
from dejennings import cli as cli_mod
from dejennings import space as space_mod
from dejennings.cli import FrontEnd, main
from dejennings.info import summary
from dejennings.load import LoadError
from dejennings.sections import runs, sections
from dejennings.space import space
from dejennings.xref import xrefs

DRIVE_CODE = """
* = $0500
start   lda $1c00
        ora #$08
        sta $1c00
        lda $3801
        ldx $00
        sta $0345
        jsr $c100
        rts
"""

RAM_CALLS_ROM = """
* = $c000
start   lda #$41
        jsr $ffd2
        rts
"""


def _rom_bytes():
    """A stand-in KERNAL image: ``$FFD2`` jumps to ``$F1CA``, which returns."""
    rom = bytearray(0x2000)
    rom[0xFFD2 - 0xE000 : 0xFFD5 - 0xE000] = bytes([0x4C, 0xCA, 0xF1])
    rom[0xF1CA - 0xE000] = 0x60
    return {0xE000: bytes(rom)}


def _ram_run(asm, executed=(0xC000, 0xC002, 0xC005, 0xFFD2, 0xF1CA)):
    img, _ = asm(RAM_CALLS_ROM)
    run = dj.Image(mem=img.mem.copy()).place(0, img.mem.tobytes())
    oracle = dj.Oracle(
        executed=frozenset(executed),
        edges=frozenset({(0xC002, 0xFFD2), (0xFFD2, 0xF1CA), (0xF1CA, 0xC005)}),
        fetches={0xFFD2: frozenset({0x4C}), 0xF1CA: frozenset({0x60})},
    )
    return run, oracle


def test_spaces_name_drive_registers_and_job_queue():
    s = space("1541")
    assert [s.hardware_name(a, 0) for a in (0x1800, 0x1C00, 0x3C01, 0x00, 0x06, 0x345)] == [
        "VIA1_PB",
        "VIA2_PB",
        "VIA2_PA+$2000",
        "JOB0",
        "TRACK0",
        "BUF0+$45",
    ]
    assert (s.region(0xC000, 0), s.region(0x1C0F, 0), s.region(0x0400, 0)) == ("rom", "io", "ram")
    assert s.rom == ((0xC000, 0x10000),) and not s.banked and s.rom_name(0xC000) is None
    assert space("1571").volatile == ((0x1800, 0x4010),) and space("1581").rom == (
        (0x8000, 0x10000),
    )
    c64 = space("c64")
    assert (c64.rom_name(0xFFD2), c64.rom_name(0xEA31), c64.rom_name(0x1234)) == (
        "CHROUT",
        "KEY",
        None,
    )
    with pytest.raises(ValueError, match="no address space"):
        space("1551")


def test_verified_roms_place_each_space(monkeypatch):
    monkeypatch.setattr(space_mod, "load_roms", lambda names, **kw: {0xE000: b"k", 0xA000: b"b"})
    monkeypatch.setattr(space_mod, "drive_rom", lambda model, **kw: model.encode())
    assert space_mod.verified_roms("c64") == {0xE000: b"k", 0xA000: b"b"}
    assert space_mod.verified_roms("1541") == {0xC000: b"1541"}
    assert space_mod.verified_roms("1571") == {0x8000: b"1571"}
    assert space_mod.verified_roms("1581") == {0x8000: b"1581"}
    monkeypatch.setattr(space_mod, "DRIVE_ROMS", {})
    with pytest.raises(ValueError, match="no ROM"):
        space_mod.verified_roms("1581")


def test_drive_listing_names_vias_and_keeps_rom_external(asm):
    img, _ = asm(DRIVE_CODE)
    img.space = "1541"
    img.entry(0x0500, "entry")
    lst = dj.descend(img)
    assert lst.space == "1541" and lst.vectors == {}
    out = dj.text(lst)
    assert "LDA VIA2_PB" in out and "STA VIA2_PB" in out and "LDA VIA1_PA+$2000" in out
    assert "LDX JOB0" in out and "STA BUF0+$45" in out
    assert "rom $C100" in out and 0xC100 not in lst.insns
    assert {x.io for x in xrefs(lst) if x.io} == {"VIA2_PB", "VIA1_PA+$2000"}
    assert "VIA2_PB = $1C00" in dj.roundtrip(lst)
    c64 = dj.descend(img, space="c64")
    assert "LDA VIA2_PB" not in dj.text(c64)


def test_executed_rom_is_named_and_left_out(asm):
    run, oracle = _ram_run(asm)
    lst = dj.descend(run, oracle=oracle)
    assert lst.rom == {0xF1CA: "NBSOUT", 0xFFD2: "CHROUT"}
    assert 0xFFD2 not in lst.insns and 0xF1CA not in lst.insns
    assert "BRK" not in dj.text(lst) and "rom $FFD2 CHROUT" in dj.text(lst)
    assert summary(lst)["rom"] == {"$F1CA": "NBSOUT", "$FFD2": "CHROUT"}
    kept = dj.descend(run, oracle=oracle, split_rom=False)
    assert kept.insns[0xFFD2].mn == "BRK" and kept.rom == {}


def test_rom_code_listed_from_given_rom_bytes(asm):
    run, oracle = _ram_run(asm)
    lsts = dj.listings(run, oracle=oracle, roms={"c64": _rom_bytes()})
    assert list(lsts) == ["c64", "c64.rom"]
    rom = lsts["c64.rom"]
    assert rom.space == "c64" and set(rom.insns) == {0xFFD2, 0xF1CA}
    assert rom.insns[0xFFD2].mn == "JMP" and rom.insns[0xF1CA].mn == "RTS"
    assert rom.spans == ((0xF1CA, 0xF1CB), (0xFFD2, 0xFFD5))
    dj.roundtrip(rom)
    text = sections(lsts)
    assert text.startswith("; ==== c64 (c64) ====") and "; ==== c64.rom (c64) ====" in text
    assert "LF1CA: RTS  ; -> $C005" in text and "JMP LF1CA" in text


def test_rom_bytes_that_disagree_with_the_run_are_not_rom(asm):
    run, oracle = _ram_run(asm)
    wrong = {0xE000: bytes(0x2000)}
    lst = dj.descend(run, oracle=oracle, roms=wrong)
    assert lst.rom == {}
    assert dj.listings(run, oracle=oracle, roms={"c64": wrong}).keys() == {"c64"}


def test_ram_under_rom_that_ran_stays_in_the_listing(asm):
    run, oracle = _ram_run(asm)
    run.mem[0xFFD2:0xFFD5] = [0x4C, 0xCA, 0xF1]
    run.mem[0xF1CA] = 0x60
    lst = dj.descend(run, oracle=oracle)
    assert lst.rom == {} and lst.insns[0xFFD2].mn == "JMP"
    written = dj.Oracle(
        executed=frozenset({0xC000, 0xFFD2}),
        fetches={0xFFD2: frozenset({0x4C})},
        accesses={(0xC000, True): frozenset({0xFFD2})},
    )
    run.mem[0xFFD2] = 0
    assert dj.descend(run, oracle=written).rom == {}


def _stage(pc, cycle, mem, starts, writes=(), port=(0x37, 0x2F), end=None):
    facts = SimpleNamespace(
        starts=list(starts),
        edges=list(zip(starts, starts[1:])),
        fetches={a: [int(mem[a])] for a in starts},
        accesses={(starts[0], True): list(writes)} if writes else {},
        entries={},
    )
    state = SimpleNamespace(ram=mem, port_data=port[0], port_dir=port[1])
    return SimpleNamespace(pc=pc, cycle=cycle, end=end, facts=facts, state=state)


def test_stages_list_each_generation(asm):
    img, sym = asm("""
* = $0801
start   lda #$60
        sta $0400
        jmp $0400
""")
    img.entry(0x0801, "entry")
    first = img.mem.copy()
    second = first.copy()
    second[0x0400] = 0x60
    stages = [
        _stage(0x0801, 0, first, [0x0801, 0x0803, 0x0806], writes=[0x0400], end=12),
        _stage(0x0400, 12, second, [0x0400], port=(0x35, 0x2F)),
    ]
    lsts = dj.listings(img, stages=stages)
    assert list(lsts) == ["stage0", "stage1"]
    s0, s1 = lsts["stage0"], lsts["stage1"]
    assert 0x0400 not in s0.insns and s0.entries[sym["start"]] == "entry"
    assert s1.insns[0x0400].mn == "RTS" and s1.labels[0x0400] == "STAGE"
    assert (0x0400, 0x0401) in s1.spans and (0x0400, 0x0401) not in s0.spans
    assert s1.entries == {0x0400: "stage"} and s1.bank[0x0400] == 5
    st = dj.Stage.of(stages[1], 1)
    assert st.port == 0x35 and st.cycle == 12 and st.end is None
    assert dj.Stage.of(stages[0], 0).end == 12
    assert st.image().merged() == [(0, 0x10000)]
    text = sections(lsts)
    assert "; ==== stage1 (c64) ====" in text and "STAGE:" in text
    for lst in lsts.values():
        dj.roundtrip(lst)


def test_listings_add_other_spaces(asm):
    drive, _ = asm(DRIVE_CODE)
    drive.space = "1541"
    drive.entry(0x0500, "entry")
    img, _ = asm(RAM_CALLS_ROM)
    img.entry(0xC000, "entry")
    lsts = dj.listings(img, spaces={"drive8": (drive, None)})
    assert list(lsts) == ["c64", "drive8"] and lsts["drive8"].space == "1541"
    assert sections({"one": lsts["c64"]}) == dj.text(lsts["c64"])


def test_runs():
    m = np.zeros(0x10000, bool)
    m[[1, 2, 5, 0xFFFF]] = True
    assert runs(m) == [(1, 3), (5, 6), (0xFFFF, 0x10000)]


def _cli(capsys, argv, front=None):
    code = main([str(a) for a in argv], front=front)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_space_and_roms(asm, capsys, tmp_path, monkeypatch):
    drive, _ = asm(DRIVE_CODE)
    p = tmp_path / "drive.bin"
    p.write_bytes(drive.mem[0x0500:0x0600].tobytes())
    code, out, _ = _cli(capsys, ["dis", "%s@0500" % p, "--space", "1541", "--entry", "0500"])
    assert code == 0 and "LDA VIA2_PB" in out
    code, out, _ = _cli(capsys, ["info", "%s@0500" % p, "--space", "1541", "--entry", "0500"])
    assert "space     1541" in out
    run, oracle = _ram_run(asm)
    dump, facts = tmp_path / "run.bin", tmp_path / "facts.json"
    dump.write_bytes(run.mem.tobytes())
    facts.write_text(
        json.dumps(
            {
                "executed": sorted(oracle.executed),
                "edges": sorted(oracle.edges),
                "fetches": {str(a): sorted(v) for a, v in oracle.fetches.items()},
            }
        )
    )
    monkeypatch.setattr(cli_mod, "verified_roms", lambda name: _rom_bytes())
    code, out, _ = _cli(capsys, ["dis", dump, "c000+8", "ffd2+3", "--facts", facts, "--roms"])
    assert code == 0 and "; ==== c64.rom (c64) ====" in out and "JMP LF1CA" in out
    code, out, _ = _cli(capsys, ["dis", dump, "--facts", facts, "--roms", "--source", "--check"])
    assert code == 0 and out.count("!cpu 6510") == 2
    code, out, _ = _cli(capsys, ["info", dump, "--facts", facts, "--roms", "--json"])
    assert json.loads(out)["c64"]["rom"] == {"$F1CA": "NBSOUT", "$FFD2": "CHROUT"}
    code, out, _ = _cli(capsys, ["info", dump, "--facts", facts, "--roms"])
    assert "rom       $FFD2 CHROUT" in out and "; ==== c64.rom (c64) ====" in out
    code, out, _ = _cli(capsys, ["xref", dump, "f1ca", "--facts", facts, "--roms"])
    assert "; ==== c64.rom (c64) ====" in out and "F1CA  FFD2  jump" in out

    def offline(name):
        raise RomFetchError("%s: unavailable" % name)

    monkeypatch.setattr(cli_mod, "verified_roms", offline)
    code, _, err = _cli(capsys, ["dis", dump, "--facts", facts, "--roms"])
    assert code == 1 and "--roms: c64: unavailable" in err


def test_cli_front_end_stages_and_spaces(asm, capsys, tmp_path):
    img, _ = asm("""
* = $0801
start   lda #$60
        sta $0400
        jmp $0400
""")
    second = img.mem.copy()
    second[0x0400] = 0x60
    drive, _ = asm(DRIVE_CODE)
    drive.space = "1541"
    drive.entry(0x0500, "entry")

    class Front(FrontEnd):
        def stages(self, args, img):
            return [
                _stage(0x0801, 0, img.mem.copy(), [0x0801, 0x0803, 0x0806], writes=[0x0400]),
                _stage(0x0400, 12, second, [0x0400]),
            ]

        def spaces(self, args, img):
            return {"drive8": (drive, None)}

    p = tmp_path / "s.prg"
    p.write_bytes(prg_bytes(img))
    code, out, _ = _cli(capsys, ["dis", p], Front())
    assert code == 0
    assert [ln for ln in out.splitlines() if ln.startswith("; ====")] == [
        "; ==== stage0 (c64) ====",
        "; ==== stage1 (c64) ====",
        "; ==== drive8 (1541) ====",
    ]
    assert "0400  60        STAGE: RTS" in out and "LDA VIA2_PB" in out
    code, out, _ = _cli(capsys, ["info", p, "--json"], Front())
    assert set(json.loads(out)) == {"stage0", "stage1", "drive8"}

    class Broken(FrontEnd):
        def stages(self, args, img):
            raise LoadError("no run")

    code, _, err = _cli(capsys, ["dis", p], Broken())
    assert code == 1 and "no run" in err


def test_end_facts_decode_each_address_as_its_last_stage_ran_it(asm):
    img, _ = asm("""
* = $0801
start   tsx
        lda #$78
        sta $0801
        jmp $0801
""")
    img.entry(0x0801, "entry")
    first = img.mem.copy()
    second = first.copy()
    second[0x0801] = 0x78
    code = [0x0801, 0x0802, 0x0804, 0x0807]
    stages = [
        _stage(0x0801, 0, first, code, writes=[0x0801], end=20),
        _stage(0x0801, 20, second, code, writes=[0x0801]),
    ]
    stages[1].facts.entries = {0x0900}
    end = img
    end.mem[:] = second
    whole = dj.Oracle(
        executed=frozenset(code),
        edges=frozenset(zip(code, code[1:])),
        fetches={0x0801: frozenset({0xBA, 0x78}), 0x0802: frozenset({0xA9})},
    )
    assert "forms $78,$BA" in dj.text(dj.descend(end, oracle=whole))
    facts = dj.end_facts(stages)
    assert facts.fetches[0x0801] == frozenset({0x78}) and facts.executed == frozenset(code)
    assert facts.edges == frozenset(zip(code, code[1:])) and facts.entries == {0x0900}
    assert facts.accesses == {(0x0801, True): frozenset({0x0801})}
    assert facts == dj.end_facts([dj.Stage.of(s, k) for k, s in enumerate(stages)])
    lst = dj.descend(end, oracle=facts)
    row = next(r for r in dj.text(lst).splitlines() if r.startswith("0801"))
    assert row.startswith("0801  78") and "SEI" in row and "forms" not in row
    dj.roundtrip(lst)


def test_end_facts_keep_earlier_stages_code_and_drop_its_stale_edges():
    mem = np.zeros(0x10000, np.uint8)
    a = dj.Stage(
        0, mem, dj.Oracle(executed=frozenset({1, 2}), edges=frozenset({(1, 2), (2, 9)})), 1
    )
    b = dj.Stage(1, mem, dj.Oracle(executed=frozenset({2, 3}), edges=frozenset({(2, 3)})), 2)
    facts = dj.end_facts([a, b])
    assert facts.executed == {1, 2, 3} and facts.edges == {(1, 2), (2, 3)}
    assert dj.end_facts([]) == dj.Oracle()
