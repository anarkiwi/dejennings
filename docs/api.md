# API

```python
import dejennings as dj
```

## Loading

`dj.load(path, base=None, kind=None)` and `dj.load_bytes(data, base=None, kind=None)` return an
`Image`: `mem` (uint8 [65536]), `segments` (`[lo, hi)` loaded), `entries` (`{address: why}`),
`ports` (`{entry: $01 value}`), `kind`, `extents`, `header` and `space` (`c64`, or a drive
model `1541`, `1571`, `1581`: `dj.SPACES`).

| Input | How it is read | Entries |
|---|---|---|
| `PATH@ADDR`, `base=` | raw bytes at `ADDR` | `--entry` only |
| PRG | two-byte load address | a BASIC stub at `$0801`: its `SYS` target (`vagrant_moses.kernal.sys_addr`), the stub an extent `BASIC` |
| VICE snapshot (`.vsf`) | the `C64MEM` module's RAM and port (`header` `port`, `port_data`, `port_dir`), the `MAINCPU` PC and registers (`header` `a`, `x`, `y`, `sp`, `p`; an 8-byte clock first from module version 1.4, VICE 3.10's, 4 bytes before) | `pc` |
| 64 KiB dump | all memory at `$0000` | `--entry` only |

`Image.place(lo, data)` adds a segment (overlays; wraps at `$FFFF`); `Image.entry(addr, why,
port)` adds an entry. A container dejennings does not read builds its `Image` and entries as
plain data: a PSID/RSID is jennings-handler's (`jennings-handler dis`).

## Disassembling

`dj.linear(mem, lo=None, hi=None, *, starts=None, data=(), extents=(), names=None,
labeler=None)`: a sweep of `[lo, hi)` (default an `Image`'s segments); an instruction that would
end past `hi` is data; `starts` restricts where instructions may begin; `data` ranges and
extents stay data.

`dj.descend(mem, entries=(), *, oracle=None, extents=(), inside=None, resolve=True,
resolvers=(), prune=True, ports=None, follow_rom=False, names=None, labeler=None,
progress=False, space=None, roms=None, copies=(), split_rom=True, vectors=True)`: recursive descent
(docs/rules.md). `mem` is an `Image` or 64 KiB;
`entries` a list or `{address: why}` added to the image's; `inside` `[lo, hi)` bounds static
decoding (default: the loaded segments); `ports` `{entry: $01}` (default `$37`, `$34` for a
loaded entry under I/O); `resolvers` are callables
`(mem, insns, unresolved) -> {transfer: targets}` asked after the oracle and deity-informant-analysis.
`copies` are `Copy`s the run made (docs/rules.md, *Copies*); `space` overrides the image's
address space; `roms` `{base: bytes}` checks which executed starts ran from ROM, and
`split_rom=False` keeps them in the listing (docs/rules.md, *ROM under a run*); `vectors=False`
adds no installed vector's targets as entries (`Listing.vectors` still lists the installs).

`dejennings.descend.rom_listing(lst, roms, **kw)`: the listing of the ROM code `lst` ran
(`lst.rom`), decoded from `roms` `{base: bytes}` at the oracle's executed starts only.
`dj.verified_roms(space="c64")`: `{base: bytes}` of the C64's BASIC and KERNAL or a drive's
DOS ROM, SHA-256 verified by vagrant-moses (`roms.load_roms`, `roms.drive_rom`).

### Sections

`dj.listings(img, *, oracle=None, stages=(), roms=None, spaces=None, progress=False, **kw)`:
`{key: Listing}`, `kw` going to `descend` for `img`:

| Key | Listing |
|---|---|
| `c64` (the image's space) | `img` with `oracle`, when no stages are given |
| `stage0`, `stage1`, ... | one per run stage: the stage's memory and facts (docs/rules.md, *Stages*) |
| each key of `spaces` | `spaces` `{key: (Image, Oracle or None)}`: another address space, e.g. `drive8` a 1541's |
| `KEY.rom` | the ROM code listing `KEY` ran, from `roms` `{space: {base: bytes}}` |

`dj.Stage(index, mem, oracle, pc, cycle=0, end=None, port=$37)`: a stage cut at the first
execution of a byte the run wrote (stage 0 starts at the run's first PC). `Stage.of(stage,
index)` reads vagrant-moses' `freerun.Stage` by attribute (`pc`, `cycle`, `end`, `facts.starts`,
`edges`, `fetches`, `accesses`, `entries`, `state.ram`, `port_data`, `port_dir`) without
importing it; `listings` takes either. `Stage.image(base=None, written=None)` is its `Image`.

`dj.end_facts(stages)`: the `Oracle` of the run's end state, for one listing of the memory the
run ended with (`descend(end_image, oracle=dj.end_facts(stages))`; docs/rules.md, *Stages*).

`dj.sections(lsts, render=text)`: each listing rendered under `; ==== KEY (SPACE) ====` (none
for a single listing); `render=dj.source` gives one ACME source per section.

Both return a `Listing`, whatever was given: adding oracle facts, extents or symbols improves the
same call.

### Oracle

`dj.Oracle(executed, edges, fetches, accesses, entries, entry_kinds)`, every field optional: `executed`
instruction starts; `edges` `(pc, next)`; `fetches` `{address: values}` the runs fetched as code
(more than one opcode value is self-modification); `accesses` `{(pc, store): addresses}`;
`entries` dynamic entries (interrupts), `entry_kinds` `{pc: kind}` naming them (`irq`, `nmi`;
otherwise an entry is `dynamic`). The shapes of deity-informant-evidence's facts, as plain data. The CLI
reads it from JSON: `{"executed": [...], "edges": [[pc, next]], "fetches": {"addr": [values]},
"accesses": [[pc, store, [addresses]]], "entries": [...], "entry_kinds": {"pc": kind}}` (`dejennings.cli.oracle_from_json`).

`Oracle.to_json()` is the inverse, sorted and without empty fields; `Oracle.dumps(per_line=16)`
is it as JSON text of `per_line` values a line, equal for equal facts: a file to commit.

### Extent

`dj.Extent(start, end, stride=1, name=None, kind="bytes", high=None)`: `bytes` (rows of
`stride`), `words`, `code` (words that are code pointers: entries), `rts` (pointers minus one),
`vector`, `split` (low bytes at `start`, high bytes at `high`). Extent bytes are never decoded
statically. The CLI reads a JSON list of these fields. `Extent.split(names)` cuts it at each
address of `names` inside it (between words, where it holds words), so that every name gets a row.

### Copy

`dj.Copy(src, dst, n)`: the run copied the load-image bytes `[src, src+n)` unchanged to
`[dst, dst+n)`; both ranges lie in 64 KiB and `n` is at least 1 (`ValueError` otherwise).

## Listing

| Field | Meaning |
|---|---|
| `mem` | uint8 [65536] |
| `insns` | `{pc: Insn}` of every decoded start, ascending |
| `overlaps` | `{start: (owner, k)}`: starts inside the primary `owner` at offset `k` (`(-1, 0)` when their first byte is not in a primary) |
| `klass` | uint16 [65536] of `Klass` bits |
| `labels` | `{address: name}` of the addresses inside the spans that something names |
| `spans`, `rows` | the `[lo, hi)` rendered and their `Row`s (`insn`, `cut`, `data`, `extent`) |
| `entries` | `{address: why}`: given, header, slot, vector installs, oracle, table pointers |
| `resolved`, `facts` | `{transfer: targets}` of computed transfers; the `(transfer, target)` the oracle gave |
| `unresolved` | computed transfers without a target |
| `unreachable` | `{(branch, target): why}` sides deity-informant-analysis proves unreachable, left undecoded |
| `external` | `{pc: (target, why)}` transfers not followed: `rom`, `io`, `unloaded` |
| `bank`, `bank_unknown` | int16 [65536] port low bits per start (-1 unknown, -2 not code); starts reached with several banks |
| `vectors` | `{vector: targets}` interrupt vectors the code installs |
| `names` | symbol names used in operands |
| `origins` | `{dst: src}`: the spans that are placed copies, listed at their run address `dst` and loaded at `src` |
| `unplaced` | the `Copy`s not placed |
| `space` | the address space listed (`c64`, `1541`, ...) |
| `rom` | `{start: name}` executed starts that ran from ROM, left out (name `None` where vagrant-moses names none) |
| `oracle` | the `Oracle` descent was given |
| `notes` | `{address: [text]}` comments a front end puts on rows (`dataclasses.replace(lst, notes=...)`): on the row at that address in `text` and `source`, on its `entry` line in `info`; never bytes |

Methods: `starts()` (bool mask), `primary()`, `code_bytes()` (deity-informant-analysis
`instruction_bytes`, sized by fetched forms), `edges(calls=False, returns=False)`, `exits(entry)`,
`line_of(pc)`, `lines()` (`[[row, pc]]`), `counts()`, `load_address(addr)` (where the byte
listed at `addr` was loaded: elsewhere only in a copied span).

`edges()` is `{(pc, next)}`: each instruction's static successors (a `JSR` falls through to its
return site; both branch sides, a proven-unreachable side's target undecoded) and resolved
computed transfers. `calls=True` adds each `JSR` to its static target; `returns=True` adds each
`RTS` reached from a called routine to its callers' return sites (deity-informant-analysis
`flow.graph.return_edges`: a nested `JSR` continues at its return site). `exits(entry)` is the
sorted `RTS` pcs reached from `entry` the same way. `descend(prune=False)` keeps both sides of a
forced branch decoded.

`Insn`: `pc op mn mode size operand ref target succ forms illegal canonical via`, `end`,
`shape()`; `mode` is deity-informant-6502's, `succ` `flow.graph.successors`'.

`Klass`: `OPCODE OPERAND DATA SMC_OPCODE SMC_OPERAND UNRUN TABLE VECTOR OVERLAP IO ROM EXECUTED
LOADED`, `UNKNOWN` = 0.

## Labels

`names` `{address: name}` (symbols) win; then `labeler(address, why)`, `why` a frozenset of
`entry`, `init`, `play`, `sys`, `slot`, `irq`, `nmi`, `brk`, `pc`, `call`, `jump`, `branch`,
`resolved`, `table`, `smc`, `data`, `symbol`; `None` falls back to `default_labeler`
(`INIT`/`PLAY`/`SYS`/`SLOT_XXXX`/`IRQ_XXXX`, `smc_XXXX`, `DXXXX`, `LXXXX`). `dejennings.labels.read_symbols`
reads ACME symbol lists, ld65 `-Ln` and `name = $value` files. Hardware registers (with
mirrors as `NAME+$k`), the CPU port, vectors and KERNAL entries are named from vagrant-moses
under the bank at the instruction. A name stands for one address (docs/rules.md, *Names*):
`Listing.labels` and `Listing.names` hold the names as made unique.

## Output

- `dj.text(lst, bytes_column=True, comments_column=True, before=None, label_width=None)`:
  `ADDR  BYTES  LABEL: TEXT  ; notes`, upper-case hex. `before(row)` gives lines to put ahead of
  a `Row` (block comments, banners); a label longer than `label_width` gets a line of its own.
- `dj.symbol_index(lst, names=None)`: `$ADDR  KIND NAME` per name, by address (default: every
  label and symbol): `CODE`, `DATA`, and outside the spans `HW` (register, port, vector) or
  `KERN`, `BASIC`, `ROM` (a ROM routine).
- `dj.insn_text(mem, pc, labels=None, upper=False)`: py65's `instruction_at` text.
- `dj.Project.load(*paths)`: a program's annotations, and `dj.source(lst, project=notes, known=None)`:
  source documented with them; see [annotations.md](annotations.md).
- `dj.analyse(lst, project, entries=(), *, progress=False)` and `dj.explain(lst, project, names=None, found=None)`:
  what deity-informant-analysis's analyses add to those annotations, as `dj.source`'s `known`; see
  [annotations.md](annotations.md), *Derived facts*.
- `dj.source(lst, cpu="6510", notes=True, dialect="acme", prefix=None)` and `dj.roundtrip(lst, text=None, image=None, dialect="acme")`: ACME
  source, and its assembly by `jennings.acme.Acme` compared with every span (`RoundTripError`);
  a copied span is `* = $SRC` and a `!pseudopc $DST { }` block, compared at `SRC`. With `image`,
  the `Image` listed, every byte it loads must also be listed with its value.
- `dj.differences(got, want, spans=None)`: `[(address, got, want)]` where two `Image`s differ,
  `None` for a byte one does not load, in `spans` or in all either loads. An external
  assembler's PRG is `dj.load_bytes(prg, kind="prg")`.
- `dj.find(mem, pattern, lo=0, hi=0x10000)`: every `Match(addr, captures, buf)` of `pattern`
  wholly in `[lo, hi)`, ascending and overlapping. `dj.Pattern(spec)` compiles hex literals,
  `??`, `{name}` (a byte) and `{name:w}` (a little-endian word) to `length`, `literals`
  `((offset, value), ...)` and `captures` `((name, offset, width), ...)`; `Match.u8(k)` and
  `u16(k)` read at `addr + k`. `buf` is not compared.
- `dejennings.xref.xrefs(lst, oracle=None)`: `Xref(pc, kind, addr, io, fact)`.
- `dj.callers(lst)`: `{address: [Xref]}`, what leads or refers to each address: `xrefs`' kinds,
  `resolved` (a computed transfer), `fall` (the instruction that runs on into it) and `apparent`
  (a data byte that, read as a documented instruction, names it in a word or as a branch).
- `dj.reachable(lst, roots)`: the instruction starts reached from `roots` over successors, calls
  and resolved transfers, not over sides proven unreachable. `dejennings.graph.walk(succ, roots)`
  is the same walk over any `{node: [next]}`.
- `dj.data_spans(lst, names=())`: the `[lo, hi)` between instructions, cut at each address of
  `names`; `dj.unnamed(lst, names)`: those that start at none of `names`.
- `dejennings.info.summary(lst, img, oracle)` and `summary_text`.
- `dejennings.info.profile(lst, project, lo=0, hi=0x10000, *, noted=("notes",))`: how many of the
  listed bytes in `[lo, hi)` are `instructions`, `zero` data, and other data `noted` or `bare`: whether
  its entry has one of the fields `noted`; `spans` are the bare `(lo, hi, bytes, name)`, most
  bytes first. `profile_text(p, limit=20)` writes it with shares and the first `limit` spans.
- `dejennings.trace.run_calls(mem, calls, plays, budget, names, quiet)`: calls on jennings'
  6510 with each instruction's text.

`callers` and `reachable` count overlapping starts. For the rendered instructions alone, give
them `dataclasses.replace(lst, insns=lst.primary(), overlaps={})`.

## Moving names between builds

`dj.carry(old, new, run=1)`: `{old pc: new pc}` of the instructions one global alignment of the
two opcode streams pairs, in runs of at least `run`. A side is a `Listing` or `(pc, opcode)`
pairs in stream order, such as those of a listing in another format or for another machine.
`dj.agree(pairs)`: `{new: old}` for the `(old, new)` pairs that chose each other most often; over
the operands of paired instructions it places what no instruction starts at.

```python
code = dj.carry(one, two)
data = dj.agree((one.insns[p].ref, two.insns[q].ref) for p, q in code.items())
names = {a: old_names[b] for a, b in data.items() if b in old_names}
names |= {q: old_names[p] for p, q in code.items() if p in old_names}
```

## CLI

`dejennings dis|xref|find|info|hex|trace IMAGE [--base ADDR] [--kind K] [--overlay PATH@ADDR]
[--labels FILE] [-D NAME=ADDR] [--entry ADDR] [--facts JSON] [--extents JSON]
[--copy SRC:DST+N] [--space SPACE]`

`--copy` (repeatable, `SRC`, `DST` and `N` hex) gives descent a `Copy`. `--space` sets the
image's address space (`c64`, `1541`, `1571`, `1581`). With several listings (stages, other
spaces, ROM code) `dis`, `xref` and `info` print each under its `; ==== KEY (SPACE) ====`
heading, and `info --json` gives `{key: summary}`.

| Command | Does | jennings command it replaces |
|---|---|---|
| `dis [RANGE...] [--linear] [--source [--check]] [--no-bytes]` | listing or ACME source | `dis`, `dis --source`, `--auto-labels` |
| `xref [ADDR...] [--range LO:HI] [--io]` | references with I/O registers and facts | `xref` |
| `find PATTERN \| --text T [--dis]` | `dj.find` pattern (`??`, `{name}`, `{name:w}` captures printed `name=$VV`) or text | `find --dis` |
| `info [--json]` | the summary | `info` |
| `hex [RANGE...]` | hex dump | `hex` |
| `trace [--call ADDR[:A[:X[:Y]]]] [--init [A]] [--play N] [--quiet]` | runs calls on jennings, each instruction printed | `run --trace` |

Descent options: `--linear`, `--no-prune`, `--no-resolve`, `--follow-rom`, `--roms` (list
the executed ROM code from `dj.verified_roms`). Long jobs show tqdm
progress on a terminal.

`dejennings.cli.main(argv, loader=load, prog="dejennings", front=None)`: `loader(path, base,
kind)` gives IMAGE's `Image` and entries, raising `LoadError`. A container format's front end
(`jennings-handler`) passes its own and gets every command.

`front`, a `dejennings.cli.FrontEnd` subclass, hooks a front end into every command. Each hook may
raise `LoadError`, which is reported as a usage error:

| Hook | Does |
|---|---|
| `title`, `options(group)` | add the front end's options to every command, under `title` in its help |
| `load(args, loader, path, base, kind)` | IMAGE's `Image` (default `loader(path, base, kind)`); `args` holds every option |
| `facts(args, img)` | `(oracle, extents)`: an `Oracle` (or `None`) and `Extent`s, after `--overlay` and `--entry` are in `img`. Its extents add to `--extents`; its oracle and `--facts` exclude each other |
| `copies(args, img)` | a list of `Copy` the run made of `img` (default `[]`), added to `--copy`'s |
| `stages(args, img)` | the run's stages (`Stage`s or vagrant-moses `freerun.Stage`s; default `[]`): a listing per stage replaces the one listing |
| `spaces(args, img)` | `{key: (Image, Oracle or None)}` other address spaces to list (default `{}`) |
| `notes(args, img)` | `{address: [text]}` (default `{}`): `Listing.notes` of the image's space's listings |

## Call continuations and section metadata

For a callee editing a JSR frame, descent uses deity-informant-analysis's value-set step
with the call's two return bytes and unknown register and flag inputs. A loop
can scan a terminator, count down a length, or carry the pointer across a page.
An RTS resumes at the restored word plus one. When both bytes have been
consumed, a direct jump removes the continuation and a jump through a proven
zero-page pointer supplies its own destination.

The proof accepts private zero-page temporaries, PLA and PHA on logical stack
slots, and a contiguous prefix of visible immutable inline bytes per call.
A nested JSR pushes its own return bytes. Helpers can read the outer
payload through a shared pointer and restore control to the caller. When both
sides of a branch are possible, each follows its own registers, scratch
memory and stack. Descent retains every proven return site, including ordinary
fallthrough when a path returns without adjusting the frame. It commits
indirect targets only when all paths succeed. A cycle, an ambiguous backward
branch taken again without advancing the scan, stack underflow, explicit
stack-pointer operations, unbalanced frames or mutable input preserves
ordinary fallthrough. Independent entries and executed starts still seed
descent into inline bytes.

For an indirect jump, the unique incoming chain can establish a modified
operand or vector. Reads use the CPU mapping at each instruction and the
supplied ROM bytes. A bounded index is split before the load so each
selector supplies its own low and high bytes. An unknown bank or missing ROM
that leaves the target ambiguous gives no static destination. The oracle
can still provide executed targets.

A front end can supply `section_notes(args, img)`, keyed by listing name.
Each value replaces the default notes for that section, including an empty
mapping for a section with no annotations. `Stage.extents` holds the tuple
of data extents specific to that memory generation.

### Navigable listings

```sh
dejennings dis demo.prg --entry start --labels demo.dbg --html > demo.html
dejennings dis demo.prg --entry start --labels demo.dbg --dot cfg > flow.dot
dejennings dis demo.prg --entry start --labels demo.dbg --dot calls > calls.dot
dot -Tsvg calls.dot -o calls.svg
```

HTML contains the complete listing, an index of labels, outgoing references
and their callers, readers and writers. Follow links with the browser's Back
button returning to the previous site. A reference into the middle of a row
lands on the containing row. Each stage or bank has its own address index.
Run facts identify executed instructions, observed accesses and transfers.
No server, script or external assets are needed.

The instruction graph includes call targets and continuations. The call
graph follows intraprocedural successors from each entry and JSR target.
Edges carry the call site address. Shared code can belong to multiple
callers. Neither graph follows branch sides proven unreachable. Green edges
have execution evidence. Use `--facts` to supply an oracle.

`--labels` accepts Kick Assembler debug dumps, `.label` exports and ld65
`--dbgfile` output. ld65 scope names prefix nested labels with underscores.
Debug names with conflicting addresses and addresses outside the CPU space
are omitted. `dejennings.debug_symbols.read_names` retains aliases. A listing
uses the first valid identifier per address. The `FrontEnd.names(args, img)`
hook supplies default address names before `--labels` and `-D`.

`dejennings.debug_symbols.read_lines(path)` reads the line table of an ld65
`--dbgfile` and yields `(address, source path, line)` for each span of each
source line: the address is the span's segment start plus its offset, the path
is resolved against the debug file's directory. Lines that assembled no bytes
are skipped; a malformed table raises `ValueError`.

## Source dialects

```sh
dejennings dis game.prg --source --dialect 64tass > game.asm
64tass -C -o rebuilt.prg game.asm
dejennings dis game.prg --source --dialect kickass > game.asm
jennings-kickass game.asm        # or java -jar KickAss.jar game.asm
dejennings dis game.prg --source --dialect ca65 > game.s
ca65 -o game.o game.s
```

The Python equivalent is `dj.source(lst, dialect="64tass")`. The default
`acme` and `kickass` support `--check` and `dj.roundtrip(lst, dialect=)` through jennings. For
dialects other than `acme` export one listing at a time with disjoint load ranges. Names carry a `dj_` prefix to avoid
reserved words; `prefix=""` keeps them as given. Undocumented instructions are written as the
dialect's own mnemonics and absolute operands in the zero page with its size prefix. Opcodes an
assembler encodes otherwise (`JAM`, most `NOP`s, doubles of others) and wrapping branches are
bytes with a mnemonic comment.

64tass and Kick Assembler keep separate load and run addresses with
`.logical` and `.pseudopc`. ca65 uses `.org` for run addresses and emits
one contiguous CODE segment in load order with zero-filled gaps. Link it
as raw bytes with `ld65 -C image.cfg -o game.bin game.o` and this configuration.

```text
MEMORY { ALL: start=$0000, size=$10000; }
SEGMENTS { CODE: load=ALL; }
```

The first output byte belongs at the lowest load address. CI compares
each loaded span against the input under all four assemblers. For local
checks install 64tass and cc65, then run `pytest tests/test_dialects.py`; jennings
assembles the Kick Assembler source.
