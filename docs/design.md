# Design

## Place in the stack

dejennings owns disassembly: an image (plus optional run facts, extents and symbols) turned into
instructions, byte classes, labels and cross references, rendered as text and as ACME source
with a proven round trip, and the disassembling CLI. It decides nothing about what code does:
successors, lengths, value sets, computed targets and unreachable branch sides are
cloudchaymber's; the C64's memory map, banking, register names and volatile window are
vagrant-moses'; the assembler is jennings'. It runs code only in `dejennings trace`, on
jennings' 6510. It never imports awhbitahl or darc-cyty: their facts and extents arrive as
`Oracle` and `Extent` plain data. awhbitahl's `coverage.listing.Listing` is meant to sit on top
of `descend` and `text`, keeping its coverage sidecar.

The descent driver is dejennings' (`descend.py`), built on cloudchaymber's per-instruction
primitives: `flow.graph.LEN`/`STOPS`/`successors`/`return_edges`/`instruction_bytes`,
`vsa.step`, `vsa.resolve.Tables`, `frontier.infeasible`.

| Module | Holds |
|---|---|
| `model` | `Oracle`, `Extent`, `Insn`, `Row`, `Klass`, `Listing` |
| `load` | `Image`; raw, PRG (+BASIC `SYS`), PSID/RSID, VICE snapshot, dump readers |
| `c64` | vagrant-moses glue: regions per port, names, vectors, PSID ports, I/O mask |
| `decode` | `decode`, `insn_text` (py65 text), `CANONICAL` (opcodes ACME re-encodes) |
| `linear` | `linear`, `sweep` |
| `descend` | the descent driver: walk, resolution, banking, vector installs, unreachable sides |
| `values` | value sets stored to the port and vectors, by `vsa.step` over straight-line code |
| `build` | primary decodes, byte classes, labels, rows |
| `labels` | the naming hook, symbol-file readers |
| `render`, `acme` | text; ACME source and `roundtrip` |
| `xref`, `info`, `trace`, `cli` | cross references, the summary, traced calls, the CLI |

## Consumer extensions and what replaces them

Every consumer built its own extension of a plain disassembler; each maps to one dejennings
feature. unitracker-* are out of scope.

| Consumer | Extension | dejennings feature |
|---|---|---|
| jennings | `disassembler.Disassembler.instruction_at` (py65 text, labels) | `insn_text(mem, pc, labels)`, parity-tested on all 256 opcodes |
| jennings | CLI `dis` (linear rows, `.byte` rows of 8/32 printable) | `dejennings dis --linear`; `linear()` + `text()` |
| jennings | `dis --source`, `--auto-labels`, `+2` for zp-valued words, `!byte` for non-canonical opcodes | `dejennings dis --source --check`; `source()`/`roundtrip()` |
| jennings | `xref` (read/write/rmw/jump/call/branch) | `dejennings xref`; `xref.xrefs()` (+ `pointer`, I/O register, oracle facts) |
| jennings | `find --dis`, `hex`, `info` | `dejennings find --dis`, `hex`, `info` |
| jennings | `run --trace` formatting | `dejennings trace`; `trace.run_calls()` |
| jennings | `image.read_labels` (ACME list, ld65, `name=`), `Image` spans | `labels.read_symbols()`; `load.Image` segments and overlays |
| awhbitahl | `coverage.listing.Listing.disassemble` (`_walk`, `_resolve`, executed forced starts, dynamic edges, IRQ entries, `tables`, `names`, `inside`, `ranges`) | `descend(mem, entries, oracle=, extents=, inside=, names=)`; `Listing.lines()`, `edges()`, `resolved`, `facts`; `text()` |
| awhbitahl | `tools/cover_sites.py` linear text of a RAM dump | `linear(mem, lo, hi)` + `text()` |
| awhbitahl | `facts.LENGTH` | `decode.LEN` (cloudchaymber `flow.graph.LEN`) |
| pysidtracker | `disasm.disassemble`, `entry_labels`, rows `(addr, raw, text)` | `linear(load(sid))`: INIT/PLAY labels from the header; `Listing.rows` |
| pysidtracker | `variants._decode`/`_disassembler` normalised instructions | `decode(m, pc).shape()`, `insn_text` |
| pysidtracker | `relocate.walk_code` (descent in `[lo, hi)`, forced `CLC;BCC`-style branches end paths) | `descend(..., inside=[(lo, hi)])`: forced sides proven unreachable by cloudchaymber, on by default |
| pysidtracker | `relocate_operands` relocation operands | `Listing.primary()` `Insn.size == 3` and `Insn.operand`; `Klass.OPERAND` |
| pysidtracker | `codescan` masked byte patterns | `dejennings find` (`??` wildcards); player signatures stay in pysidtracker |
| pysidtracker | `bytegrammar` byte-stream grammars | stays (data grammars); `Listing.klass` delimits code from data for it |
| pysidtracker | `paths.StaticCode` (static CFG, normalised forms, written operands as data) | `Listing.edges()`, `Insn.shape()`, `Klass.SMC_OPERAND` |
| pysidtracker | `pathfuzz` `OP_LEN`, data masks | `decode.LEN`; `Listing.klass & Klass.DATA` |
| pysidtracker | `mos6502.OP_LEN`, `disasm_len` | `decode.LEN` |
| gravity-inversion | `tools/disasm.py` (coverage run, `Listing`, `instruction_bytes`, one-way branches) | `descend(img, oracle=Oracle(certified facts))`, `Listing.code_bytes()`, `Listing.unreachable` |
| gravity-inversion | `copies.instructions` (regex over listing text) | `Listing.primary()`: structured `Insn` (pc, size, mnemonic, `operand_text`) |
| gravity-inversion | `ledger` (unrun code candidates, `Disassembler` on left-overs) | `Klass.UNRUN`, unclassed bytes, `linear` over left-over spans |
| gravity-inversion | `entries` (`JMP` slot tables beside init/play, vectors) | `load` SID `slot` entries; `Listing.vectors` |
| gravity-inversion | `relocate` (operand cells by `LEN`) | `Klass.OPERAND`, `Insn.operand` |
| deity-informant | `cgen.regions` / `cgen.facts` code bytes and successors | `Listing.code_bytes()` is the same `instruction_bytes`; DI lifts from facts and keeps cloudchaymber's primitives (it never imports dejennings) |
| deity-informant | `smc/space.py` (SMC feature space) | not disassembly; `Klass.SMC_OPCODE`/`SMC_OPERAND` and `Insn.forms` are its decoded inputs |
| sentinel-solver | `driver/disasm.py` `listing` (pc, text) over in-play RAM | `linear(ram, start, end)` rows + `insn_text` |
| stairclymer | `__main__` text of a found sequence | `insn_text` |
| vagrant-moses | `tools/mtrace.py` trace text | `insn_text(upper=True)`; `trace.run_calls` |
| pygoattracker | `scripts/gt1_disasm.py` | `dejennings dis TUNE.sid` |
| pygoattracker | `gt2match._step` decode (`jennings.opcodes.OPCODES`) | `decode(m, pc)` (`mn`, `mode`, `size`) |
| pygoattracker | `gt2asm._ENCODE` | encoding is assembly: `jennings.assembler.encoding`; `decode.CANONICAL` gives which opcodes ACME re-encodes |
| pygoattracker | `tests/_coverage.py`, `spec_coverage.py` (`Listing.lines[:, 1]`) | `descend(...).starts()` / `lines()` |
| pydefmon | `scripts/coverage_seeds.py` successors seeds | `descend(...).edges()`, `Klass.UNRUN` |
| pymusicassembler | `native.py` `walk_code`; tests' `successors`/`is_branch` | `descend(..., inside=...)`; `Insn.succ` |
| pysidwizard | `scripts/sw_disasm.py` (via `pysidtracker.disasm`) | `dejennings dis TUNE.sid`; `linear(load(path))` |
| C64 users | inputs: raw at a load address, PRG, PSID/RSID, VICE snapshot, dump, several segments | `load`, `--overlay` |
| C64 users | hardware register, CPU port, vector and KERNAL names | `c64` from `vagrant_moses.regnames`, `memmap`, `kernal.JUMP_TABLE` |
| C64 users | entries: BASIC `SYS`, PSID init/play, `JMP` slots, installed IRQ/NMI vectors | `load`, `Listing.vectors` (values by `vsa.step`) |
| C64 users | banking: RAM under ROM, I/O vs character ROM, ROM calls named not followed | `Listing.bank`, `external`, `bank_unknown`, `follow_rom` |
| C64 users | I/O accesses in xrefs, I/O never constant data | `Xref.io`, `dejennings xref --io`; `c64.io_mask()` |
| C64 users | zero-config first run, summary | `dejennings dis FILE`, `dejennings info FILE` |
| C64 users | progressive depth (facts, extents, symbols) | `--facts`, `--extents`, `--labels`/`-D`; the same `descend` call |

## Switching, one change per consumer

| Consumer | Change |
|---|---|
| jennings | delete `disassembler` and the `dis`/`xref`/`find`/`hex`/`info`/`run --trace` commands; docs point to `dejennings` |
| awhbitahl | `coverage.listing.Listing.disassemble` becomes `dejennings.descend(mem, entries, oracle=Oracle(from the coverage map), extents=tables, inside=, names=)` + `text()`, the `.jcov` sidecar from `Listing.lines()`/`edges()`; `cover_sites` uses `linear`; `facts.LENGTH` goes |
| pysidtracker | `disasm.disassemble` and `variants._disassembler` call `linear`/`insn_text`; `relocate.walk_code` calls `descend(inside=[(lo, hi)])`; `OP_LEN` becomes `LEN` |
| gravity-inversion | `tools/disasm.py` calls `descend` with an `Oracle` from certified facts; `copies.instructions` reads `Listing.primary()` |
| deity-informant | none: it keeps cloudchaymber's primitives (`cgen.facts.LEN` to `flow.graph.LEN` is a cloudchaymber change) |
| sentinel-solver | `driver/disasm.py` `listing` calls `linear` and `insn_text` |
| stairclymer | `__main__` calls `insn_text` |
| vagrant-moses | `tools/mtrace.py` calls `insn_text(upper=True)` (a dev/tool dependency, since dejennings depends on vagrant-moses) |
| pygoattracker | `gt1_disasm` calls `dejennings dis`; `gt2match` decodes with `decode`; coverage scripts use `descend(...).starts()` |
| pydefmon | `scripts/coverage_seeds.py` seeds from `descend(...).edges()` |
| pymusicassembler | `native.py` walks with `descend(inside=...)` |
| pysidwizard | `scripts/sw_disasm.py` calls `dejennings dis` |

## Gaps

cloudchaymber 0.12.0 primitives dejennings would use and that are missing:

- `frontier.infeasible` proves sides of executed branches only. Descent passes its decoded
  starts as `executed` and builds `stored` itself (decoded stores' operand addresses and
  indexed spans); a static form taking decoded starts would state that contract. Its
  `ranges.analyse` dominates descent time on large players; a flags-only analysis would make
  proving sides unreachable cheap.
- The straight-line value-set run (`vsa.resolve._run`, `_View`) is private; `values.replay`
  steps `vsa.step` itself.
- `flow.graph.successors` reads the opcode from the image; descent substitutes each fetched
  form into a private copy. An `op=` argument would avoid that.

vagrant-moses 0.32.0 data dejennings would use and that is missing:

- `kernal.JUMP_TABLE` names 14 of the KERNAL's 39 jump-table entries; there are no names of
  KERNAL or BASIC ROM routines, the BASIC ROM entries, or the RAM vectors as a name table
  (they are `memmap` constants).
- The volatile window is `cgen.VOLATILE`, in the C-generation module rather than `memmap`.
- No `region(addr, port)` query; dejennings derives per-page regions from `memmap.banking`.
- ROM images come only through `roms.fetch_rom` (network); `follow_rom` decodes whatever bytes
  the image holds at ROM addresses (an overlay).
