"""Masked byte-pattern search: ``??`` wildcards, ``{name}`` byte and ``{name:w}`` word captures."""

import re
from dataclasses import dataclass, field

import numpy as np

_TOKEN = re.compile(
    r"\s*(?:(?P<cap>\{(?P<name>[A-Za-z_]\w*)(?::(?P<kind>[bw]))?\})|(?P<any>\?\?)"
    r"|(?P<lit>[0-9A-Fa-f]{2}))"
)


class Pattern:  # pylint: disable=too-few-public-methods
    """A compiled pattern: ``literals`` ``((offset, value), ...)``, ``captures``
    ``((name, offset, width), ...)`` and ``length`` bytes."""

    __slots__ = ("spec", "length", "literals", "captures")

    def __init__(self, spec):
        self.spec = spec
        literals, captures, offset, pos = [], [], 0, 0
        text = spec.rstrip()
        while pos < len(text):
            m = _TOKEN.match(text, pos)
            if m is None:
                raise ValueError("bad pattern token at %r" % text[pos:].strip())
            pos = m.end()
            if m["cap"]:
                width = 2 if m["kind"] == "w" else 1
                captures.append((m["name"], offset, width))
                offset += width
            else:
                if m["lit"]:
                    literals.append((offset, int(m["lit"], 16)))
                offset += 1
        if not offset:
            raise ValueError("empty pattern")
        self.length = offset
        self.literals = tuple(literals)
        self.captures = tuple(captures)


@dataclass(frozen=True)
class Match:
    """A match at ``addr`` with its ``captures`` ``{name: value}``; ``buf`` is the scanned
    memory (not compared)."""

    addr: int
    captures: dict = field(default_factory=dict)
    buf: bytes | None = field(default=None, compare=False, repr=False)

    def u8(self, offset=0):
        """The byte at ``addr + offset``."""
        return self.buf[self.addr + offset]

    def u16(self, offset=0):
        """The little-endian word at ``addr + offset``."""
        a = self.addr + offset
        return self.buf[a] | self.buf[a + 1] << 8


def find(mem, pattern, lo=0, hi=0x10000):
    """Every :class:`Match` of ``pattern`` (a :class:`Pattern` or its spec) lying wholly in
    ``mem[lo:hi]``, ascending, overlapping."""
    pat = pattern if isinstance(pattern, Pattern) else Pattern(pattern)
    buf = mem.astype(np.uint8).tobytes() if isinstance(mem, np.ndarray) else bytes(mem)
    lo, hi = max(0, lo), min(len(buf), hi)
    if hi - lo < pat.length:
        return []
    arr = np.frombuffer(buf, np.uint8)
    windows = np.lib.stride_tricks.sliding_window_view(arr[lo:hi], pat.length)
    ok = np.ones(len(windows), bool)
    for off, val in pat.literals:
        ok &= windows[:, off] == val
    out = []
    for a in (np.flatnonzero(ok) + lo).tolist():
        caps = {}
        for name, off, width in pat.captures:
            caps[name] = buf[a + off] | (buf[a + off + 1] << 8 if width == 2 else 0)
        out.append(Match(a, caps, buf))
    return out
