# dejennings

A 6502/6510 disassembler for C64 programs: linear sweep and recursive descent from the entries a
file declares and from run facts, byte classes (code, operand, data, self-modified, unrun,
tables, I/O), CPU-port banking, hardware and KERNAL names, cross references, and text or ACME
source that jennings' assembler turns back into the same bytes.

It sits above cloudchaymber (instruction flow, value sets, resolution and unreachable branch sides),
jennings (the ACME assembler) and vagrant-moses (the C64 memory map), as described in
deity-informant's [docs/stack.md](https://github.com/anarkiwi/deity-informant/blob/main/docs/stack.md).
Run facts and memory extents enter as plain data.

## Quick start

```
pip install dejennings
dejennings info tune.sid          # segments, entries, code/data bytes, I/O, SMC, vectors, unresolved
dejennings dis game.prg           # annotated listing from the BASIC SYS line
dejennings dis tune.sid --source --check > tune.a   # ACME source, round trip proven
dejennings xref tune.sid --io     # which code touches which chip register
dejennings dis dump.bin@0801 --entry 080d --facts facts.json --extents tables.json --labels syms.txt
```

```python
import dejennings as dj

img = dj.load("tune.sid")                      # PRG, PSID/RSID, VICE snapshot, dump, PATH@ADDR
lst = dj.descend(img)                          # entries, banking, resolution, unreachable sides by default
print(dj.text(lst))
dj.roundtrip(lst)                              # raises unless the ACME source reassembles exactly
lst = dj.descend(img, oracle=dj.Oracle(executed=..., edges=...), extents=[dj.Extent(...)])
```

## Documentation

- [docs/api.md](docs/api.md): the Python API, its types and the CLI.
- [docs/rules.md](docs/rules.md): how descent, banking, overlaps, data rows and ACME source are decided.
- [docs/design.md](docs/design.md): place in the stack, what each consumer's own disassembler
  maps to, and the gaps in cloudchaymber and vagrant-moses.
- [docs/hvsc.md](docs/hvsc.md): `tools/hvsc_roundtrip.py`, the seeded HVSC round trip.

## Development

```
pip install -e '.[dev]'
./check.sh
```

`check.sh` runs black, pylint, pysayme in behaviour mode and the tests with coverage; CI runs it
in `docker/Dockerfile` for Python 3.12 and 3.13. Real-image tests read the gravity-inversion
tunes (`DEJENNINGS_GI`) and HVSC (`DEJENNINGS_HVSC`) when present and skip otherwise; no tune
bytes are part of this repository.
