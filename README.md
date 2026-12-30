# dejennings

A 6502/6510 disassembler for C64 programs: linear sweep and recursive descent from the entries a
file declares and from run facts, byte classes (code, operand, data, self-modified, unrun,
tables, I/O), CPU-port banking, hardware and KERNAL names, cross references, and text or ACME
source that jennings' assembler turns back into the same bytes.

It sits above deity-informant-6502 (instructions),
deity-informant-analysis (instruction flow, value sets, resolution and unreachable branch sides),
jennings (the ACME assembler) and vagrant-moses (the C64 memory map), as described in
deity-informant's [docs/stack.md](https://github.com/anarkiwi/deity-informant/blob/main/docs/stack.md).
Run facts and memory extents enter as plain data.

## Quick start

```
pip install dejennings
dejennings info game.prg          # segments, entries, code/data bytes, I/O, SMC, vectors, unresolved
dejennings dis game.prg           # annotated listing from the BASIC SYS line
dejennings dis game.prg --source --check > game.a   # ACME source, round trip proven
dejennings dis game.prg --source --dialect 64tass > game.asm   # also ca65 and kickass
dejennings xref game.prg --io     # which code touches which chip register
dejennings dis dump.bin@0801 --entry 080d --facts facts.json --extents tables.json --labels syms.txt
dejennings dis run.bin --facts facts.json --roms   # executed KERNAL/BASIC listed from verified ROMs
dejennings dis drive.bin@0500 --space 1541 --entry 0500   # drive code with VIA and job-queue names
dejennings dis game.prg --copy 0900:c000+200 --source --check   # a copied block as !pseudopc
```

`dj.listings` gives one listing per run stage, per address space and for the ROM code a run
executed (docs/api.md, *Sections*).

A PSID/RSID goes through jennings-handler (`jennings-handler dis tune.sid ...`), which reads the
header, builds the image and its entries, and runs these commands.

```python
import dejennings as dj

img = dj.load("game.prg")                      # PRG, VICE snapshot, dump, PATH@ADDR
lst = dj.descend(img)                          # entries, banking, resolution, unreachable sides by default
print(dj.text(lst))
notes = dj.Project.load("notes.toml")           # names, roles, records and text of the program
print(dj.source(lst, dialect="kickass", project=notes))  # documented source
dj.roundtrip(lst)                              # raises unless the ACME source reassembles exactly
lst = dj.descend(img, oracle=dj.Oracle(executed=..., edges=...), extents=[dj.Extent(...)])
```

## Documentation

- [docs/api.md](docs/api.md): the Python API, its types and the CLI.
- [docs/annotations.md](docs/annotations.md): names, notes, records and checks of a program as TOML.
- [docs/rules.md](docs/rules.md): how descent, banking, overlaps, data rows and ACME source are decided.
- [docs/design.md](docs/design.md): place in the stack, what each consumer's own disassembler
  maps to, and the gaps in deity-informant-analysis and vagrant-moses.

## Development

```
pip install -e '.[dev]'
./check.sh
```

`check.sh` runs black, pylint, pysayme in behaviour mode and the tests with coverage; CI runs it
in `docker/Dockerfile` for Python 3.12 and 3.13. Real-image tests read the gravity-inversion
tunes (`DEJENNINGS_GI`) and HVSC (`DEJENNINGS_HVSC`) when present and skip otherwise; no tune
bytes are part of this repository.
