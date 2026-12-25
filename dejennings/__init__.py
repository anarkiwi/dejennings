"""dejennings: a 6502/6510 disassembler for the C64: linear sweep and recursive descent,
byte classes, labels, cross references, text and ACME source that reassembles exactly."""

from .acme import RoundTripError, differences, roundtrip, source
from .carry import agree, carry
from .decode import decode, insn_text
from .descend import descend, rom_listing
from .explain import analyse, explain
from .graph import callers, data_spans, reachable, unnamed
from .patterns import Match, Pattern, find
from .linear import linear
from .load import Image, LoadError, load, load_bytes
from .model import Copy, Extent, Insn, Klass, Listing, Oracle, Row
from .project import Project
from .render import symbol_index, text
from .sections import Stage, end_facts, listings, sections
from .space import SPACES, verified_roms

__version__ = "0.12.0"

__all__ = [
    "Copy",
    "Extent",
    "Image",
    "Insn",
    "Klass",
    "Listing",
    "LoadError",
    "Match",
    "Oracle",
    "Pattern",
    "Project",
    "RoundTripError",
    "Row",
    "SPACES",
    "Stage",
    "agree",
    "analyse",
    "callers",
    "carry",
    "data_spans",
    "decode",
    "descend",
    "differences",
    "end_facts",
    "explain",
    "find",
    "insn_text",
    "linear",
    "listings",
    "load",
    "load_bytes",
    "reachable",
    "rom_listing",
    "roundtrip",
    "sections",
    "source",
    "symbol_index",
    "text",
    "unnamed",
    "verified_roms",
]
