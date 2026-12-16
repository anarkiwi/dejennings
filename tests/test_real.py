import random

import pytest
from conftest import CURATED, HVSC

import dejennings as dj


@pytest.mark.parametrize("name", sorted(CURATED))
def test_curated_tunes_round_trip(name):
    path = CURATED[name]
    if not path.exists():
        pytest.skip("gravity-inversion tune %s absent" % name)
    img = dj.load(path)
    lst = dj.descend(img)
    dj.roundtrip(lst)
    assert not lst.unresolved or name == "incoherent"
    assert all(e in lst.insns for e, w in img.entries.items() if w in ("init", "play"))
    dj.roundtrip(dj.linear(img))


def test_hvsc_sample_round_trips():
    root = HVSC / "C64Music" / "MUSICIANS" / "H" / "Hubbard_Rob"
    if not root.is_dir():
        pytest.skip("HVSC absent")
    tunes = sorted(root.glob("*.sid"))
    for path in random.Random(5).sample(tunes, 4):
        lst = dj.descend(dj.load(path))
        dj.roundtrip(lst)
