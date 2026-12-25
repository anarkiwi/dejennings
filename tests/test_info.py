"""How a listing's bytes divide into code, zeros and documented data."""

import dejennings as dj
from dejennings.info import profile, profile_text

CODE = b"\xad\x08\x10\x60"
DATA = b"\0\1\2\0" + b"\3\0\4" + b"\5\6\7"
NOTES = dj.Project(
    {
        "region": {
            "$1004": {"name": "table", "notes": "Read by row."},
            "$1008": {"name": "count"},
            "$100B": {"name": "tail", "evidence": "Seen."},
            "$2000": {"name": "buffer"},
        }
    }
)


def _listing():
    img = dj.load_bytes(CODE + DATA, base=0x1000)
    img.place(0x2000, bytes(5))
    return dj.descend(img, [0x1000])


def test_profile_divides_every_listed_byte():
    got = profile(_listing(), NOTES)
    spans = [(0x100B, 0x100E, 3, "tail"), (0x1008, 0x100B, 2, "count")]
    assert got == {"instructions": 4, "zero": 8, "noted": 2, "bare": 5, "spans": spans}
    got = profile(_listing(), NOTES, noted=("notes", "evidence"))
    assert (got["noted"], got["bare"], got["spans"]) == (5, 2, spans[1:])


def test_profile_of_a_range():
    """A span the range cuts keeps the name and notes of the entry it starts at."""
    got = profile(_listing(), NOTES, 0x1002, 0x100A)
    assert got["spans"] == [(0x1008, 0x100A, 1, "count")]
    assert [got[k] for k in ("instructions", "zero", "noted", "bare")] == [2, 3, 2, 1]
    got = profile(_listing(), NOTES, 0x1005, 0x1006)
    assert (got["noted"], got["bare"]) == (1, 0)


def test_profile_text():
    assert profile_text(profile(_listing(), NOTES), limit=1).splitlines() == [
        "     4 B  21.1%  instructions",
        "     8 B  42.1%  zero data",
        "     2 B  10.5%  data with notes",
        "     5 B  26.3%  data without notes",
        "  $100B-$100D     3 B  tail",
    ]
    empty = profile(_listing(), NOTES, 0x3000, 0x3001)
    assert profile_text(empty).split()[:3] == ["0", "B", "0.0%"]
