import json

import pytest
from conftest import IRQ_PROGRAM as PROGRAM
from conftest import prg_bytes

import dejennings as dj
from dejennings.cli import FrontEnd, main, oracle_from_json
from dejennings.info import summary, summary_text
from dejennings.labels import default_labeler, read_symbols
from dejennings.trace import run_calls
from dejennings.xref import io_touched, xrefs


@pytest.fixture(name="prg")
def fixture_prg(asm, tmp_path):
    img, sym = asm(PROGRAM)
    p = tmp_path / "p.prg"
    p.write_bytes(prg_bytes(img))
    return p, sym


def run(capsys, *argv):
    code = main([str(a) for a in argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_dis_finds_entries_names_hardware_and_lists_vectors(prg, capsys):
    p, sym = prg
    code, out, _ = run(capsys, "dis", p, "--entry", "c000")
    assert code == 0
    assert "STA RAM_IRQ_VECTOR" in out and "INC VIC_EXTCOL" in out and "JSR CHROUT" in out
    assert "IRQ_%04X:" % sym["irq"] in out
    code, window, _ = run(capsys, "dis", p, "c000+2", "--entry", "c000", "--no-bytes")
    assert window.splitlines() == ["C000  LC000: SEI", "C001         LDA #$13"]


def test_dis_source_check_and_linear(prg, capsys):
    p, _ = prg
    code, out, _ = run(capsys, "dis", p, "--entry", "c000", "--source", "--check")
    assert code == 0 and out.startswith("!cpu 6510")
    code, out, _ = run(capsys, "dis", p, "--linear")
    assert code == 0 and "SEI" in out


def test_xref_and_io(prg, capsys):
    p, sym = prg
    _, out, _ = run(capsys, "xref", p, "--entry", "c000", "--io")
    assert "D020" in out and "rmw" in out and "CIA1_ICR" in out
    _, out, _ = run(capsys, "xref", p, "%04x" % sym["tab"], "--entry", "c000")
    assert out.split()[:3] == ["%04X" % sym["tab"], "%04X" % (sym["start"] + 12), "read"]


def test_info_text_and_json(prg, capsys):
    p, sym = prg
    _, out, _ = run(capsys, "info", p, "--entry", "c000")
    assert "vector    $0314 -> $%04X" % sym["irq"] in out and "external" in out
    _, out, _ = run(capsys, "info", p, "--entry", "c000", "--json")
    s = json.loads(out)
    assert s["vectors"] == {"$0314": ["$%04X" % sym["irq"]]} and "VIC_EXTCOL" in s["io"]


def test_find_hex_and_errors(prg, capsys):
    p, _ = prg
    _, out, _ = run(capsys, "find", p, "8d ?? 03", "--dis")
    assert out.splitlines()[0].endswith("STA $0314")
    _, out2, _ = run(capsys, "find", p, "8d {vec:w}")
    assert out2.splitlines()[0] == out.splitlines()[0][:4] + " vec=$0314"
    _, out, _ = run(capsys, "find", p, "--text", "zz")
    assert out == ""
    _, out, _ = run(capsys, "hex", p, "c000+4")
    assert out.startswith("C000  78 A9")
    code, _, err = run(capsys, "find", p, "8d ?")
    assert code == 1 and "bad pattern" in err
    code, _, err = run(capsys, "dis", p, "-D", "nope")
    assert code == 1 and "NAME=ADDR" in err
    code, _, err = run(capsys, "dis", p / "x")
    assert code == 1


def test_facts_extents_labels_and_defines(prg, capsys, tmp_path):
    p, sym = prg
    facts = tmp_path / "f.json"
    facts.write_text(
        json.dumps(
            {
                "executed": [sym["start"]],
                "edges": [],
                "fetches": {},
                "accesses": [[sym["start"] + 11, 0, [sym["tab"]]]],
                "entries": [],
            }
        )
    )
    ext = tmp_path / "e.json"
    ext.write_text(json.dumps([{"start": sym["tab"], "end": sym["tab"] + 1, "name": "the_tab"}]))
    labels = tmp_path / "l.txt"
    labels.write_text("al C:%04X .tune_irq\n" % sym["irq"])
    _, out, _ = run(
        capsys, "dis", p, "--facts", facts, "--extents", ext, "--labels", labels, "-D", "go=c000"
    )
    assert "tune_irq:" in out and "the_tab:" in out and "go:" in out


def test_trace(prg, capsys, asm):
    p, _ = prg
    code, out, _ = run(capsys, "trace", p, "--call", "c000")
    assert code == 0 and "C000  SEI" in out and "cycles" in out
    code, _, err = run(capsys, "trace", p)
    assert code == 1 and "nothing to run" in err
    img, _ = asm("* = $1000\n jmp init\n jmp play\ninit lda #1\n rts\nplay inc $d020\n rts\n")
    lines = run_calls(img.mem, [("INIT", 0x1000, (0, 0, 0))], [("PLAY", 0x1003, (0, 0, 0))] * 2)
    assert lines[-1].startswith("PLAY $1003") and any("INC $D020" in x for x in lines)
    quiet = run_calls(img.mem, [("INIT", 0x1000, (0, 0, 0))], quiet=True)
    assert len(quiet) == 1


def test_loader_gives_the_image_and_its_entries(capsys, asm):
    img, _ = asm("* = $1000\n jmp init\n jmp play\ninit lda #1\n rts\nplay inc $d020\n rts\n")
    img.entry(0x1000, "init").entry(0x1003, "play")
    seen = []

    def loader(path, base, kind):
        seen.append((path, base, kind))
        if path == "bad":
            raise dj.LoadError("not a tune")
        return img

    argv = ["trace", "t.sid", "--init", "--play", "2", "--quiet"]
    assert main(argv, loader=loader) == 0
    out = capsys.readouterr().out
    assert out.count("PLAY $1003") == 2 and out.startswith("INIT $1000")
    assert seen == [("t.sid", None, None)]
    assert main(["dis", "bad"], loader=loader, prog="front") == 1
    assert capsys.readouterr().err == "front: error: not a tune\n"


def test_library_pieces(asm):
    img, sym = asm(PROGRAM)
    img.entry(sym["start"], "init")
    lst = dj.descend(img)
    refs = xrefs(lst)
    assert io_touched(refs)["VIC_EXTCOL"] == {"rmw"}
    s = summary(lst, img)
    assert "vector    $0314" in summary_text(s)
    o = oracle_from_json({"accesses": [[sym["irq"], 0, [0xD012]]]})
    assert any(x.fact and x.io == "VIC_RASTER" for x in xrefs(lst, o))
    assert default_labeler(0x1234, frozenset({"nmi"})) == "NMI_1234"
    assert default_labeler(0x1234, frozenset({"table"})) == "D1234"
    assert default_labeler(0x1006, frozenset({"slot"})) == "SLOT_1006"
    assert default_labeler(0x1000, frozenset({"slot", "init"})) == "INIT"
    assert read_symbols("foo = $1234\n\tbar\t= $c000\n") == {0x1234: "foo", 0xC000: "bar"}


def test_front_end_options_load_and_facts(prg, capsys, tmp_path):
    p, sym = prg
    seen = {}
    irq = sym["irq"]

    class Front(FrontEnd):
        title = "front options"

        def options(self, group):
            group.add_argument("--flavour", default="plain")

        def load(self, args, loader, path, base, kind):
            seen["flavour"] = args.flavour
            return loader(path, base, kind)

        def facts(self, args, img):
            seen["entries"] = dict(img.entries)
            if args.flavour == "bad":
                raise dj.LoadError("no facts")
            oracle = dj.Oracle(accesses={(irq, False): frozenset({0x0400})})
            return oracle, [dj.Extent(0xC000, 0xC001)]

    front = Front()
    code, out, _ = run_front(capsys, front, "xref", p, "0400", "--entry", "c001", "--flavour", "x")
    assert code == 0 and seen == {"flavour": "x", "entries": {0xC001: "entry"}}
    assert out.split() == ["0400", "%04X" % irq, "rmw", "fact"]
    _, out, _ = run_front(capsys, front, "dis", p, "c000+1", "--entry", "c001", "--no-bytes")
    assert "SEI" not in out
    code, _, err = run_front(capsys, front, "dis", p, "--flavour", "bad")
    assert code == 1 and err == "front: error: no facts\n"
    facts = tmp_path / "f.json"
    facts.write_text("{}")
    code, _, err = run_front(capsys, front, "dis", p, "--facts", facts)
    assert code == 1 and "drop --facts" in err
    with pytest.raises(SystemExit):
        run_front(capsys, front, "dis", "--help")
    assert "front options:" in capsys.readouterr().out


def run_front(capsys, front, *argv):
    code = main([str(a) for a in argv], prog="front", front=front)
    out = capsys.readouterr()
    return code, out.out, out.err
