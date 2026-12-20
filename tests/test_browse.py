from dataclasses import replace
import re

import pytest
from conftest import prg_bytes

from dejennings import Oracle, descend
from dejennings.browse import dot, html
from dejennings.cli import main
from dejennings.debug_symbols import read_names
from dejennings.labels import read_symbols


def test_symbols(tmp_path):
    kick = tmp_path / "code.dbg"
    kick.write_text("""<C64debugger version="1.0">
<Sources>1,A&B</Sources>
<Labels values="SEGMENT,ADDRESS,NAME">
Default,$c000,start,1,2,1,2,6
Default,$c000,alias
A,$c002,loop
B,$c006,loop
</Labels></C64debugger>""")
    assert read_names(kick) == {"start": 0xC000, "alias": 0xC000}
    assert read_symbols(kick) == {0xC000: "start"}
    assert read_names(".label begin=$1234\n") == {"begin": 0x1234}
    ld = """version\tmajor=2,minor=0
sym\tid=1,name="play",scope=0,val=0x1000,type=lab
sym\tid=2,name="next",scope=1,val=0x1002,type=lab
sym\tid=3,name="size",val=0x10,type=equ
sym\tid=4,name="other",val=0x11000,type=lab
scope\tid=0,name=""
scope\tid=1,name="play",parent=0
"""
    assert read_symbols(ld) == {0x1000: "play", 0x1002: "play_next"}
    with pytest.raises(ValueError, match="cyclic"):
        read_symbols(ld.replace("parent=0", "parent=1"))


@pytest.fixture(name="image")
def fixture_image(asm):
    img, _ = asm("""*=$1000
    jsr sub
    bne end
    jsr sub
end rts
sub sta $100e
    rts
    !byte 1,2,3
""")
    img.entry(0x1000, "entry")
    return img


def test_navigation(image):
    oracle = Oracle(
        executed={0x1000, 0x1009}, edges={(0x1000, 0x1009)}, accesses={(0x1009, True): {0x100F}}
    )
    listing = descend(image, oracle=oracle, names={0x1009: "store"})
    listing = replace(listing, notes={0x1009: ["<script> & $1000"]})
    page = "\n".join(html({"<one>": listing, "two": listing}))
    assert "<script>" not in page and "&lt;script&gt; &amp;" in page and "&lt;one&gt;" in page
    assert 'JSR <a href="#s0-1009">store</a>' in page
    assert 'observed write</small> ← <a href="#s1-1009">' in page
    assert 'id="s1-1000" class="run"' in page
    ids = re.findall('id="([^"]+)"', page)
    assert len(ids) == len(set(ids))
    assert set(re.findall('href="#([^"]+)"', page)) <= set(ids)
    graph = "\n".join(dot({"main": listing}, calls=True))
    assert graph.count('"s0-1000" -> "s0-1009"') == 2
    assert 'label="$1000",color="seagreen"' in graph
    assert 'label="$1005"' in graph
    cfg = "\n".join(dot({"main": listing}))
    assert '"s0-1003" -> "s0-1008"' in cfg
    assert '"s0-1003" -> "s0-1005"' in cfg


def test_outputs(image, tmp_path, capsys):
    path = tmp_path / "prog.prg"
    path.write_bytes(prg_bytes(image))
    args = ["dis", str(path), "--entry", "1000"]
    assert main(args + ["--html", "--no-bytes"]) == 0
    assert "<!doctype html>" in capsys.readouterr().out
    assert main(args + ["--dot", "cfg"]) == 0
    assert "digraph disassembly" in capsys.readouterr().out
    assert main(args + ["--source", "--html"]) == 1
