# Annotations

`dj.Project.load(*paths)` reads what is known about a program from TOML files, split as suits;
a value given twice is an error. Addresses are `"$XXXX"` strings, every table is optional.

```toml
[function."$1000"]
name = "start"
role = "Shows the screen until done."
notes = "Any length, any number of paragraphs."
register_inputs = { A = "mode" }
inline_comments = { "$1003" = "ahead of this instruction" }

[region."$2000"]
name = "mode"
role = "What to show."
values = { "$01" = "edit", "$02" = "play" }
value_names = { "$01" = "EDIT", "$02" = "PLAY" }
```

## Tables

| Table | Holds |
|---|---|
| `[function."$A"]`, `[region."$A"]` | an entry: `name`, `role`, `callers`, `inputs`, `outputs`, `registers_clobbered`, `variables_changed`, `values`, `notes` (shown), and `values_kind` (`exhaustive`, `flagset` of single bits, `open`), `value_names`, `inline_comments`, `register_inputs`, `bank = "ram"` for code under the I/O area; a region replaces a function at its address |
| `[refuted."$A"]` | a dropped entry: `former_name`, `ruling` |
| `[names]`, `[entry]` | `"$A" = "name"`, over every other name but segments and state |
| `[text."$A"]` | `string`, `encoding` (`none` or `screen`), `reps` |
| `[byte_runs."$A"]` | `runs` of `{ byte, count }` or `{ bytes, reps }` |
| `[imm."$PC"]` | `name` of the constant an immediate operand holds |
| `[branch."$PC"]` | `condition` in words |
| `[smc_dispatch."$PC"]`, `[smc_branch."$PC"]`, `[smc_opcode."$PC"]` | a patched instruction: `patch_sources`, `targets` of `{ addr, name, context }`, `description`, `candidate_opcodes`, `current_mnem`, `inconclusive` |
| `[struct.NAME]` | `size`, `fields` of `{ offset, name, size, comment, bit_layout }`; a bit field is `{ bit = 7 }` or `{ bits = "3..0" }` with `name`, `meaning` |
| `[[segment]]` | `start`, `end_excl`, `name`, `element_size`, `comment`, `struct`, `container = { name, size, element_count }`, or `instances`: names of records laid over other bytes one after another |
| `[[state]]` | `addr`, `name` |

## Checks

`project.check(lst=None, names=None)` lists what is wrong: the shape of the entries, one address
per name, prose that states a value a variable cannot hold or cites in hex what has a name; and
with a listing the declared bytes, the addresses of instructions, the caller counts and data
without an entry. A project adds its own rules:

```toml
[check]
private = ["evidence"]                      # further fields, never shown
[check.fields]                              # patterns whole fields match
name = '[a-z_]+'

[[ban]]                                     # patterns shown prose never contains
why = "speculation"
pattern = '(?i)\bperhaps\b'
fields = ["role"]                           # default: every shown field
```

`project.renamed(text)` is an annotation file with the hex its prose cites replaced by names.

## As data

| Method | Gives |
|---|---|
| `entries`, `segments`, `structs`, `table(name)` | the tables by address or name |
| `names(known=())` | `{address: name}`; `known` names, such as registers', win over the entries' |
| `extents()` | the segments as `Extent`s, for `descend(extents=)` |
| `prose(fields)` | `(address, field, text)` |
| `inline()`, `register_inputs()`, `value_names()`, `patches(table)`, `literals()`, `constants(mem)` | the facts of those tables by address |
| `holds(variable, value, mask=0xFFFF)` | whether the declared values allow `value` |

```python
notes = dj.Project.load("annotations.toml", "memory.toml")
lst = dj.descend(img, notes.table("entry"), extents=notes.extents(), names=notes.names())
problems = notes.check(lst)
```
