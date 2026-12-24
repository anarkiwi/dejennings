"""dejennings: a 6502/6510 disassembler for the C64: linear sweep and recursive descent,
byte classes, labels, cross references, text and ACME source that reassembles exactly."""

from .acme import RoundTripError, roundtrip, source
from .decode import decode, insn_text
from .descend import descend, rom_listing
from .patterns import Match, Pattern, find
from .linear import linear
from .load import Image, LoadError, load, load_bytes
from .model import Copy, Extent, Insn, Klass, Listing, Oracle, Row
from .render import text
from .sections import Stage, end_facts, listings, sections
from .space import SPACES, verified_roms

__version__ = "0.8.1"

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
    "RoundTripError",
    "Row",
    "SPACES",
    "Stage",
    "decode",
    "descend",
    "end_facts",
    "find",
    "insn_text",
    "linear",
    "listings",
    "load",
    "load_bytes",
    "rom_listing",
    "roundtrip",
    "sections",
    "source",
    "text",
    "verified_roms",
]
