# API

```python
import dejennings as dj
```

## Loading

`dj.load(path, base=None, kind=None)` and `dj.load_bytes(data, base=None, kind=None)` return an
`Image`: `mem` (uint8 [65536]), `segments` (`[lo, hi)` loaded), `entries` (`{address: why}`),
`ports` (`{entry: $01 value}`), `kind`, `extents` and `header`.

| Input | How it is read | Entries |
|---|---|---|
| `PATH@ADDR`, `base=` | raw bytes at `ADDR` | `--entry` only |
| PRG | two-byte load address | a BASIC stub at `$0801`: its `SYS` target (`vagrant_moses.kernal.sys_addr`), the stub an extent `BASIC` |
| VICE snapshot (`.vsf`) | the `C64MEM` module's RAM and port (`header` `port`, `port_data`, `port_dir`), the `MAINCPU` PC and registers (`header` `a`, `x`, `y`, `sp`, `p`) | `pc` |
| 64 KiB dump | all memory at `$0000` | `--entry` only |

`Image.place(lo, data)` adds a segment (overlays; wraps at `$FFFF`); `Image.entry(addr, why,
port)` adds an entry. A container dejennings does not read builds its `Image` and entries as
plain data: a PSID/RSID is pysidtracker's (`pysidtracker dis`).

## Disassembling

`dj.linear(mem, lo=None, hi=None, *, starts=None, data=(), extents=(), names=None,
labeler=None)`: a sweep of `[lo, hi)` (default an `Image`'s segments); an instruction that would
end past `hi` is data; `starts` restricts where instructions may begin; `data` ranges and
extents stay data.

`dj.descend(mem, entries=(), *, oracle=None, extents=(), inside=None, resolve=True,
resolvers=(), prune=True, ports=None, follow_rom=False, names=None, labeler=None,
progress=False, copies=())`: recursive descent (docs/rules.md). `mem` is an `Image` or 64 KiB;
`entries` a list or `{address: why}` added to the image's; `inside` `[lo, hi)` bounds static
decoding (default: the loaded segments); `ports` `{entry: $01}`; `resolvers` are callables
`(mem, insns, unresolved) -> {transfer: targets}` asked after the oracle and cloudchaymber;
`copies` are `Copy`s the run made (docs/rules.md, *Copies*).

Both return a `Listing`, whatever was given: adding oracle facts, extents or symbols improves the
same call.

### Oracle

`dj.Oracle(executed, edges, fetches, accesses, entries)`, every field optional: `executed`
instruction starts; `edges` `(pc, next)`; `fetches` `{address: values}` the runs fetched as code
(more than one opcode value is self-modification); `accesses` `{(pc, store): addresses}`;
`entries` dynamic entries (interrupts). The shapes of awhbitahl's facts, as plain data. The CLI
reads it from JSON: `{"executed": [...], "edges": [[pc, next]], "fetches": {"addr": [values]},
"accesses": [[pc, store, [addresses]]], "entries": [...]}` (`dejennings.cli.oracle_from_json`).

### Extent

`dj.Extent(start, end, stride=1, name=None, kind="bytes", high=None)`: `bytes` (rows of
`stride`), `words`, `code` (words that are code pointers: entries), `rts` (pointers minus one),
`vector`, `split` (low bytes at `start`, high bytes at `high`). Extent bytes are never decoded
statically. The CLI reads a JSON list of these fields.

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
| `unreachable` | `{(branch, target): why}` sides cloudchaymber proves unreachable, left undecoded |
| `external` | `{pc: (target, why)}` transfers not followed: `rom`, `io`, `unloaded` |
| `bank`, `bank_unknown` | int16 [65536] port low bits per start (-1 unknown, -2 not code); starts reached with several banks |
| `vectors` | `{vector: targets}` interrupt vectors the code installs |
| `names` | symbol names used in operands |
| `origins` | `{dst: src}`: the spans that are placed copies, listed at their run address `dst` and loaded at `src` |
| `unplaced` | the `Copy`s not placed |

Methods: `starts()` (bool mask), `primary()`, `code_bytes()` (cloudchaymber
`instruction_bytes`, sized by fetched forms), `edges()`, `line_of(pc)`, `lines()` (`[[row,
pc]]`), `counts()`.

`Insn`: `pc op mn mode size operand ref target succ forms illegal canonical via`, `end`,
`shape()`; `mode` is cloudchaymber's, `succ` `flow.graph.successors`'.

`Klass`: `OPCODE OPERAND DATA SMC_OPCODE SMC_OPERAND UNRUN TABLE VECTOR OVERLAP IO ROM EXECUTED
LOADED`, `UNKNOWN` = 0.

## Labels

`names` `{address: name}` (symbols) win; then `labeler(address, why)`, `why` a frozenset of
`entry`, `init`, `play`, `sys`, `slot`, `irq`, `nmi`, `brk`, `pc`, `call`, `jump`, `branch`,
`resolved`, `table`, `smc`, `data`, `symbol`; `None` falls back to `default_labeler`
(`INIT`/`PLAY`/`SYS`/`IRQ_XXXX`, `smc_XXXX`, `DXXXX`, `LXXXX`). `dejennings.labels.read_symbols`
reads ACME symbol lists, ld65 `-Ln` and `name = $value` files. Hardware registers (with
mirrors as `NAME+$k`), the CPU port, vectors and KERNAL entries are named from vagrant-moses
under the bank at the instruction.

## Output

- `dj.text(lst, bytes_column=True, comments_column=True)`: `ADDR  BYTES  LABEL: TEXT  ; notes`,
  upper-case hex.
- `dj.insn_text(mem, pc, labels=None, upper=False)`: py65's `instruction_at` text.
- `dj.source(lst, cpu="6510", notes=True)` and `dj.roundtrip(lst, text=None)`: ACME source, and
  its assembly by `jennings.acme.Acme` compared with every span (`RoundTripError`); a copied span
  is `* = $SRC` and a `!pseudopc $DST { }` block, compared at `SRC`.
- `dejennings.xref.xrefs(lst, oracle=None)`: `Xref(pc, kind, addr, io, fact)`.
- `dejennings.info.summary(lst, img, oracle)` and `summary_text`.
- `dejennings.trace.run_calls(mem, calls, plays, budget, names, quiet)`: calls on jennings'
  6510 with each instruction's text.

## CLI

`dejennings dis|xref|find|info|hex|trace IMAGE [--base ADDR] [--kind K] [--overlay PATH@ADDR]
[--labels FILE] [-D NAME=ADDR] [--entry ADDR] [--facts JSON] [--extents JSON]
[--copy SRC:DST+N]`

`--copy` (repeatable, `SRC`, `DST` and `N` hex) gives descent a `Copy`.

| Command | Does | jennings command it replaces |
|---|---|---|
| `dis [RANGE...] [--linear] [--source [--check]] [--no-bytes]` | listing or ACME source | `dis`, `dis --source`, `--auto-labels` |
| `xref [ADDR...] [--range LO:HI] [--io]` | references with I/O registers and facts | `xref` |
| `find PATTERN \| --text T [--dis]` | byte pattern (`??` wildcards) or text | `find --dis` |
| `info [--json]` | the summary | `info` |
| `hex [RANGE...]` | hex dump | `hex` |
| `trace [--call ADDR[:A[:X[:Y]]]] [--init [A]] [--play N] [--quiet]` | runs calls on jennings, each instruction printed | `run --trace` |

Descent options: `--linear`, `--no-prune`, `--no-resolve`, `--follow-rom`. Long jobs show tqdm
progress on a terminal.

`dejennings.cli.main(argv, loader=load, prog="dejennings", front=None)`: `loader(path, base,
kind)` gives IMAGE's `Image` and entries, raising `LoadError`. A container format's front end
(`pysidtracker dis`) passes its own and gets every command.

`front`, a `dejennings.cli.FrontEnd` subclass, hooks a front end into every command. Each hook may
raise `LoadError`, which is reported as a usage error:

| Hook | Does |
|---|---|
| `title`, `options(group)` | add the front end's options to every command, under `title` in its help |
| `load(args, loader, path, base, kind)` | IMAGE's `Image` (default `loader(path, base, kind)`); `args` holds every option |
| `facts(args, img)` | `(oracle, extents)`: an `Oracle` (or `None`) and `Extent`s, after `--overlay` and `--entry` are in `img`. Its extents add to `--extents`; its oracle and `--facts` exclude each other |
| `copies(args, img)` | a list of `Copy` the run made of `img` (default `[]`), added to `--copy`'s |
