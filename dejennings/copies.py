"""Copy provenance: the run view of an image whose run copied load-image blocks to their run
addresses, and the rendered spans that list each block at its run address."""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from deity_informant_analysis.masks import mask

__all__ = ["RunView", "run_view"]


def _runs(at):
    """Sorted ``[lo, hi)`` runs of the bool [65536] ``at``."""
    step = np.diff(np.concatenate(([0], at.astype(np.int8), [0])))
    return [(int(a), int(b)) for a, b in zip(np.flatnonzero(step == 1), np.flatnonzero(step == -1))]


@dataclass(frozen=True)
class RunView:
    """The ``placed`` and ``unplaced`` copies; ``runs`` bool [65536] of the placed run
    ranges."""

    placed: tuple = ()
    unplaced: tuple = ()
    runs: np.ndarray = field(default_factory=lambda: np.zeros(0x10000, bool))

    @property
    def origins(self):
        """``{dst: src}`` of the placed copies."""
        return {c.dst: c.src for c in self.placed}

    def spans(self, spans):
        """``spans`` without the placed copies' sources and run ranges, plus each run range as
        a span of its own."""
        if not self.placed:
            return spans
        out = (
            mask(spans, size=65536)
            & ~mask([(c.src, c.src + c.n) for c in self.placed], size=65536)
            & ~self.runs
        )
        return sorted(_runs(out) + [(c.dst, c.dst + c.n) for c in self.placed])


def _conflicts(copies, segments):
    """The copies whose run range meets a span left after taking the candidates' sources
    away from ``segments``, or another candidate's run range."""
    left = mask(segments, size=65536) & ~mask([(c.src, c.src + c.n) for c in copies], size=65536)
    count = np.zeros(0x10001, np.int64)
    for c in copies:
        count[c.dst] += 1
        count[c.dst + c.n] -= 1
    shared = np.cumsum(count)[:0x10000] > 1
    return {c for c in copies if (left | shared)[c.dst : c.dst + c.n].any()}


def run_view(m, segments, copies):
    """Apply ``copies`` to ``m`` in place from its load bytes and return the
    :class:`RunView`. ``segments`` are the loaded ``[lo, hi)`` (``None``: all memory, nothing
    rendered yet). A copy is not placed where its source is not loaded or its run range meets
    another rendered span or copy."""
    copies = tuple(dict.fromkeys(copies))
    loaded = mask(segments, size=65536) if segments is not None else np.ones(0x10000, bool)
    out = {c for c in copies if not loaded[c.src : c.src + c.n].all()}
    while True:
        more = _conflicts([c for c in copies if c not in out], segments or [])
        if not more:
            break
        out |= more
    placed = tuple(c for c in copies if c not in out)
    load = m.copy()
    runs = np.zeros(0x10000, bool)
    for c in placed:
        m[c.dst : c.dst + c.n] = load[c.src : c.src + c.n]
        runs[c.dst : c.dst + c.n] = True
    return RunView(placed, tuple(c for c in copies if c in out), runs)
