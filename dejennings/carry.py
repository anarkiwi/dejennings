"""What two builds of a program share: the instructions their opcode streams pair, and the
addresses paired instructions agree on."""

from __future__ import annotations

from collections import Counter, defaultdict
from difflib import SequenceMatcher

from .model import Listing

__all__ = ["agree", "carry"]


def _stream(code):
    if isinstance(code, Listing):
        code = ((pc, i.op) for pc, i in code.primary().items())
    return tuple(zip(*code)) or ((), ())


def carry(old, new, run=1):
    """``{old pc: new pc}`` of the instructions that one global alignment of the opcode streams
    pairs in runs of at least ``run``. Each side is a :class:`~dejennings.model.Listing` (its
    primary instructions) or ``(pc, opcode)`` pairs in stream order."""
    (at, a), (to, b) = _stream(old), _stream(new)
    out = {}
    for i, j, n in SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks():
        if n >= run:
            out.update(zip(at[i : i + n], to[j : j + n]))
    return out


def agree(pairs):
    """``{new: old}`` for the ``(old, new)`` that chose each other most often: each ``old`` votes
    for its commonest ``new`` (all of them on a tie), each ``new`` keeps its commonest voter."""
    votes, chosen = defaultdict(Counter), defaultdict(Counter)
    for old, new in pairs:
        votes[old][new] += 1
    for old, count in votes.items():
        most = max(count.values())
        for new in (new for new, n in count.items() if n == most):
            chosen[new][old] = most
    return {new: count.most_common(1)[0][0] for new, count in chosen.items()}
