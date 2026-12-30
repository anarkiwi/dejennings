# Rules

How dejennings decides what is code, what it is called and how it is written out.

## Decoding

- Lengths, stops and successors are deity-informant-analysis's (`flow.graph.LEN`, `STOPS`, `successors`).
  `BRK`, `RTI`, `RTS`, `JMP (ind)` and `JAM` have no static successor; `JMP abs` goes to its
  target; a `JSR` to its callee and its return site. Decoding wraps at `$FFFF`.
- Illegal opcodes decode as their mnemonics.
- Where the oracle fetched more than one opcode at an address, the instruction carries every
  form (`Insn.forms`) and its successors are the union over them.

## Descent

- Roots: the given entries, the image's (header, `SYS`, `JMP` slots, snapshot PC), the
  oracle's executed starts and entries, the pointers of `code`/`rts`/`vector`/`split`
  extents, and the interrupt vectors the code installs.
- Executed starts are decoded wherever they are. Other starts are decoded only inside `inside`
  (default the loaded segments), outside extents, and where the bank maps RAM.
- A transfer whose operand bytes a store writes (the oracle's stores, or a decoded store to the
  operand's exact address) is computed: its image target is not followed.
  A decoded store writes the chips, not the RAM under them, where every port value reaching it
  maps I/O at its operand; where the port is unknown it may write either.
- Computed transfers (`JMP (ind)`, RTS/RTI dispatch, patched operands) take the oracle's edges
  first; then `deity_informant_analysis.vsa.resolve.Tables` over constant memory (the loaded image minus
  the I/O window and written bytes), keeping only targets that decode a documented opcode other
  than `BRK`, are not written, are not a table byte and are loaded; then the `resolvers`.
  A transfer with no target is listed in `unresolved`, never guessed. A plain `RTS`/`RTI` is a
  return, not a computed transfer.
- Unreachable sides (`prune`, on by default): `deity_informant_analysis.frontier.unreachable` over the decoded
  code, with the
  oracle's stores and every decoded store's possible targets (an indexed store's 256 bytes) as
  variable memory and nothing else held fixed. The sides it proves no path takes are left
  undecoded and reported in `unreachable`, with deity-informant-analysis's reason. Executed sides are never
  candidates.

## Banking and the C64

- The CPU port's low three bits select what `$A000-$BFFF`, `$D000-$DFFF` and `$E000-$FFFF`
  read (`vagrant_moses.memmap.banking`). Each start carries the set of port values reaching
  it: entries take the port they are given (otherwise `$37`, or `$34` for an entry whose loaded
  byte lies under I/O), a store to `$01` sets the values
  deity-informant-analysis's value-set step gives over the straight-line code before it (any value when
  unknown or on a store to `$00`), calls return through `flow.graph.return_edges`.
- A transfer into ROM under its bank is external (`rom`), named from the KERNAL jump table and
  not followed unless `follow_rom` (which decodes the image's bytes there: overlay the ROM to
  decode it). Into I/O it is external (`io`). Into memory not loaded it is `unloaded`. Where
  the bank is several values that map differently, a loaded target is decoded and listed in
  `bank_unknown`.
- The I/O window (`vagrant_moses.memmap.VOLATILE`) is never constant memory for resolution.
- Stores of known values to `$0314/$0315`, `$0316/$0317`, `$0318/$0319`, `$FFFA-$FFFF` install
  vectors: their targets become entries (`irq`, `brk`, `nmi`, `reset`).
- Operands name chip registers (`vagrant_moses.regnames`, mirrors as `NAME+$k`), the CPU port,
  vectors and KERNAL entries, under the bank at the instruction; xrefs carry the register of
  every I/O access.

## Address spaces

- A listing is of one address space (`Image.space`, `Listing.space`): the C64's, or a 1541's,
  1571's or 1581's. A drive's I/O is the windows of its chips in `vagrant_moses.regnames.DRIVES`
  (mirrors included), its ROM the DOS ROM's place in `vagrant_moses.roms.DRIVE_ROMS`, the rest
  RAM. No port banks a drive, its job queue is not a port, and it has no RAM vectors.
- Drive operands name VIA, WD1770 and CIA registers and the DOS job queue (`JOBk`,
  `TRACKk`/`SECTORk`, `BUFk`) from `regnames.lookup(addr, drive=)`.

## ROM under a run

- An executed start ran from ROM when it is in a ROM range of its space, no store of the run
  writes it, and the image does not explain it: unloaded there, or its byte is not an opcode
  fetched there. With `roms` given, the ROM's byte must be one fetched there.
- ROM starts are left out of the listing, named in `Listing.rom` (the KERNAL jump table, then
  vagrant-moses' `KERNAL_ROUTINES` and `BASIC_ROUTINES`), and transfers into them are external
  (`rom`).
- From verified ROM bytes, the ROM code is a listing of its own (`KEY.rom`): the executed starts
  decoded from the ROM, nothing decoded statically past them, its spans the instructions.

## Stages

- A run cut at each first execution of a byte it wrote gives stages; each stage is listed from
  its own memory at the cut and its own facts, never a union of generations at one address.
- A stage's spans are the image's segments and the bytes earlier stages wrote (all 64 KiB
  without an image); its cut PC is an entry (`stage`, label `STAGE`) under the stage's `$01`.
  Stage 0 keeps the image's entries and extents. A stage's entries the run names (`irq`, `nmi`)
  keep that kind, the cut PC's included.
- The end state is one listing of the memory the run ended with: each address is decoded with
  the facts of the last stage that executed it (its fetched values from the last stage that
  fetched it), so an earlier generation's forms at that address are left out; every stage's
  executed starts stay code.

## Overlapping starts

One decode is primary: executed starts first, then ascending addresses, each claiming bytes no
earlier primary holds. Every other start is kept in `insns` and `overlaps`; its label is an
equate `name = primary + k` in source and a comment on the primary's row in text. A start whose
first byte no primary holds renders as data with its label.

## Copies

- A `Copy(src, dst, n)` is a block the run copied unchanged from its load address `src` to its
  run address `dst`. Descent sees the run view: the load bytes `[src, src+n)` at `[dst, dst+n)`.
- The block is listed once, at its run address: `[dst, dst+n)` is a span of its own and
  `[src, src+n)` is not rendered. `dst` is an entry only if something else makes it one.
- A copy whose source is not loaded, or whose run range meets another rendered span or another
  copy's run range, is not placed: it is listed in `unplaced` and its source stays listed at
  `src`.
- Text marks the first row of a copied span `loaded at $SRC`; source assembles it at `src` in a
  `!pseudopc $DST` block, and `roundtrip` compares the bytes at `src` with the run view at `dst`.

## Names

- An identifier stands for one address over the labels inside the spans and the names outside
  them. The given names outside the spans are taken first, then those inside, then extents' and
  automatic labels, each group by ascending address; a later claim takes the suffix `_XXXX`, its
  address.
- An operand whose hardware name or `NAME+$k` has an identifier the listing gives another address
  is written in hex.

## Rows

- An instruction row for each primary start that ends inside its span; one that its span cuts
  (at `$FFFF` or a segment end) is a `cut` row of its bytes.
- Extent rows: one per `stride` bytes (`bytes`) or per word, ending early at an instruction: code
  that ran inside a table is listed as code, and the rest of its row as data.
- Data rows: up to 8 bytes, or 32 printable ones, split at labels, extents, instructions and
  changes between printable and other bytes.

## ACME source

- `!cpu 6510`, a `* = $XXXX` per span, label definitions on their own lines.
- An opcode ACME would encode differently (`jennings.acme.canonical`), and a branch whose
  target lies across `$FFFF`, is `!byte` with the instruction as a comment.
- A symbol operand below `$100` carries ACME's size suffix (`+1` zero page, `+2` absolute); an
  absolute hex operand below `$100` keeps four digits.
- Every name used and not placed is an equate: labels inside an instruction as `owner + k`,
  other labels and hardware names as their address.
- `roundtrip` assembles with `jennings.acme.Acme` and compares every span with the image.
