"""tools/bench.py: the sample, quantiles and the identical-listings comparison."""

import importlib.util
import json
from pathlib import Path

import pytest

import dejennings

_SPEC = importlib.util.spec_from_file_location(
    "bench", Path(__file__).parent.parent / "tools" / "bench.py"
)
bench = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(bench)


def _write(path, recs):
    path.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    return path


def _rec(name, s, text="t", source="s", dropped=()):
    return {"path": name, "s": s, "text": text, "source": source, "dropped": list(dropped)}


def test_sample_is_seeded_and_bounded(tmp_path):
    for i in range(7):
        (tmp_path / ("d%d" % (i % 2))).mkdir(exist_ok=True)
        (tmp_path / ("d%d" % (i % 2)) / ("t%d.sid" % i)).write_bytes(b"")
    (tmp_path / "x.prg").write_bytes(b"")
    a = bench.sample(tmp_path, 3, 1)
    assert a == bench.sample(tmp_path, 3, 1) == sorted(a)
    assert len(a) == 3 and all(p.suffix == ".sid" for p in a)
    assert len(bench.sample(tmp_path, 99, 1)) == 7


def test_quantiles_skip_unloaded():
    recs = [_rec(str(i), float(i)) for i in range(1, 101)] + [{"path": "x", "load": "bad"}]
    q = bench.quantiles(recs)
    assert q["max"] == 100.0 and q["total"] == 5050.0
    assert q["median"] == pytest.approx(50.5) and q["p99"] == pytest.approx(99.01)


@pytest.mark.parametrize("change", [{"text": "u"}, {"source": "v"}, {"dropped": [[1, 2]]}], ids=str)
def test_compare_flags_differing_listings(tmp_path, capsys, change):
    a = _write(tmp_path / "a.jsonl", [_rec("p", 1.0), _rec("q", 2.0), _rec("only_a", 3.0)])
    b = _write(tmp_path / "b.jsonl", [_rec("p", 0.5, **change), _rec("q", 0.1)])
    assert bench.compare(a, b) == ["p"]
    out = capsys.readouterr().out
    assert "tunes 2, listings differ 1" in out and "differs p" in out
    assert bench.main(["--compare", str(a), str(b)]) == 1
    assert bench.main(["--compare", str(a), str(a)]) == 0


def test_fingerprint_text_drops_only_unreachable_notes(asm):
    img, sym = asm("* = $1000\nstart clc\n bcc done\n !byte $02\ndone rts\n")
    img.entry(sym["start"], "entry")
    lst = dejennings.descend(img)
    assert lst.unreachable
    full = dejennings.text(lst).splitlines()
    bare = bench.fingerprint_text(lst).splitlines()
    differ = [(a, b) for a, b in zip(full, bare) if a != b]
    assert len(full) == len(bare) and len(differ) == 1
    assert "unreachable" in differ[0][0] and "unreachable" not in differ[0][1]
    assert differ[0][1] == differ[0][0].split("  ;")[0]
