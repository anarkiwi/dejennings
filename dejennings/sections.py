"""Several listings of one program keyed by what they show: a run's stages (code generations),
the ROM code it ran and other address spaces (a drive's), with their text."""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from .c64 import DEFAULT_PORT
from .descend import descend, rom_listing
from .load import Image
from .model import Oracle
from .render import text

__all__ = ["Stage", "end_facts", "listings", "runs", "sections"]


@dataclass(frozen=True)
class Stage:
    """One stage of a run, cut at the first execution of a byte the run wrote: its
    ``index``, the memory ``mem`` (uint8 [65536]) and ``$01`` value ``port`` at the cut, the
    stage's ``oracle`` facts, the cut's ``pc`` (the run's first PC for stage 0) and ``cycle``,
    and the ``end`` cycle."""

    index: int
    mem: np.ndarray
    oracle: Oracle
    pc: int
    cycle: int = 0
    end: int | None = None
    port: int = DEFAULT_PORT
    extents: tuple = ()

    @classmethod
    def of(cls, stage, index):
        """The :class:`Stage` of a run stage given by attributes: ``pc``, ``cycle``, ``end``,
        ``facts`` (``starts``, ``edges``, ``fetches``, ``accesses``, ``entries``, a list or
        ``{pc: kind}``) and ``state`` (``ram``, ``port_data``, ``port_dir``), as awhbitahl's
        ``freerun.Stage``."""
        f, s = stage.facts, stage.state
        oracle = Oracle(
            executed=frozenset(int(a) for a in f.starts),
            edges=frozenset((int(p), int(q)) for p, q in f.edges),
            fetches={int(a): frozenset(int(v) for v in vs) for a, vs in dict(f.fetches).items()},
            accesses={
                (int(pc), bool(st)): frozenset(int(a) for a in at)
                for (pc, st), at in dict(f.accesses).items()
            },
            entries=frozenset(int(a) for a in f.entries),
            entry_kinds=(
                {int(a): str(k) for a, k in f.entries.items()}
                if hasattr(f.entries, "items")
                else {}
            ),
        )
        port = (int(s.port_data) | ~int(s.port_dir) & 7) & 0xFF
        end = getattr(stage, "end", None)
        return cls(
            index,
            np.asarray(s.ram, np.uint8),
            oracle,
            int(stage.pc),
            int(stage.cycle),
            None if end is None else int(end),
            port,
        )

    def image(self, base=None, written=None):
        """The stage's :class:`~dejennings.load.Image`: ``mem`` over ``base``'s segments (all
        the address space without one) and the ``written`` bytes, the cut's ``pc`` an entry ``stage``;
        stage 0 keeps ``base``'s entries and extents."""
        loaded = base.loaded() if base is not None and base.segments else np.ones(0x10000, bool)
        if written is not None:
            loaded = loaded | written
        img = Image(mem=np.array(self.mem, np.uint8), segments=runs(loaded), kind="stage")
        if base is not None:
            img.space = base.space
            if self.index == 0:
                img.entries, img.ports = dict(base.entries), dict(base.ports)
                img.extents, img.header = list(base.extents), dict(base.header)
        img.extents.extend(self.extents)
        img.entry(self.pc, "stage", self.port)
        img.header.update(stage=self.index, cycle=self.cycle, end=self.end)
        return img


def runs(mask):
    """The ``[lo, hi)`` runs of the true bytes of ``mask`` (bool [65536])."""
    step = np.diff(np.concatenate(([0], np.asarray(mask, np.int8), [0])))
    return list(zip(np.flatnonzero(step == 1).tolist(), np.flatnonzero(step == -1).tolist()))


def end_facts(stages):
    """The :class:`~dejennings.model.Oracle` of a run's end state from its ``stages``: each
    address's start, edges and accesses from the last stage that executed it, its fetched
    values from the last stage that fetched it; every stage's dynamic entries, each kind from the
    last stage naming it."""
    stages = [st if isinstance(st, Stage) else Stage.of(st, k) for k, st in enumerate(stages)]
    ran, fetched = {}, {}
    for k, st in enumerate(stages):
        ran.update(dict.fromkeys(st.oracle.executed, k))
        fetched.update(dict.fromkeys(st.oracle.fetches, k))
    return Oracle(
        executed=frozenset(ran),
        edges=frozenset(
            e for k, st in enumerate(stages) for e in st.oracle.edges if ran.get(e[0]) == k
        ),
        fetches={a: stages[k].oracle.fetches[a] for a, k in sorted(fetched.items())},
        accesses={
            key: at
            for k, st in enumerate(stages)
            for key, at in st.oracle.accesses.items()
            if ran.get(key[0]) == k
        },
        entries=frozenset(a for st in stages for a in st.oracle.entries),
        entry_kinds={a: k for st in stages for a, k in st.oracle.entry_kinds.items()},
    )


def listings(img, *, oracle=None, stages=(), roms=None, spaces=None, progress=False, **kw):
    """``{key: Listing}``: ``stageN`` per run stage (or the image's space with ``oracle``),
    each of ``spaces`` ``{key: (Image, Oracle or None)}``, and ``KEY.rom`` for the ROM code
    each ran, from ``roms`` ``{space: {base: bytes}}``; ``kw`` go to :func:`descend` for
    ``img`` (docs/api.md, *Sections*)."""
    roms = roms or {}
    done = []
    if stages:
        written = np.zeros(0x10000, bool)
        for k, st in enumerate(stages):
            st = st if isinstance(st, Stage) else Stage.of(st, k)
            lst = descend(
                st.image(img, written),
                oracle=st.oracle,
                roms=roms.get(img.space),
                progress=progress,
                **kw,
            )
            done.append(("stage%d" % st.index, lst))
            written |= st.oracle.written()
    else:
        lst = descend(img, oracle=oracle, roms=roms.get(img.space), progress=progress, **kw)
        done.append((img.space, lst))
    for key, (other, facts) in (spaces or {}).items():
        lst = descend(other, oracle=facts, roms=roms.get(other.space), progress=progress)
        done.append((key, lst))
    out = {}
    for key, lst in done:
        out[key] = lst
        if lst.rom and lst.space in roms:
            out[key + ".rom"] = rom_listing(lst, roms[lst.space], progress=progress)
    return out


def sections(lsts, render=text):
    """``render`` (default :func:`~dejennings.render.text`) of each of ``lsts`` ``{key:
    Listing}`` under a ``; ==== key (space) ====`` heading; one listing alone has none."""
    if len(lsts) == 1:
        return render(next(iter(lsts.values())))
    out = []
    for key, lst in lsts.items():
        out.append("; ==== %s (%s) ====\n" % (key, lst.space) + render(lst))
    return "\n".join(out)
