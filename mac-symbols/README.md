# Mac-symbol rename proposals for eqgame.exe

The Intel Mac EverQuest client was shipped with its C++ symbols. An IDA database of it is in
[kevrgithub/eqmac](https://github.com/kevrgithub/eqmac) (`ida/EverQuest.idb`), cloned at
`../../kevr-eqmac`. `tools/` matches its functions to eqgame.exe and proposes the real names.
These are **proposals to review**. Nothing here has been applied to `eqgame.exe_takp_function_list.txt`.

## Files

| File | What |
|---|---|
| `renames.tsv` | Functions in our index whose name differs from the matched Mac symbol. Sorted high → medium confidence. `notes` flags: `class differs` (check it), `name already on X` (our list uses that name at another address; one of the two is wrong). |
| `new_functions.tsv` | Virtual methods that are reachable only through a vtable, so Ghidra never created them (not in `decomp/`). Named by their vtable slot. |
| `disagreements.tsv` | Our current name *is* a real Mac symbol but the matcher pairs the address with a different one. Usually a matcher error. A few look like real mislabels in our list (e.g. `EQ_Character::Race` @004bbd39 shares 20+ strings with `KunarkClass`). |

## How the matching works

1. **Seeds**: about 1,000 of our names are already exact, unique Mac symbols. These are taken as known pairs.
2. **Anchors**: rare features shared by exactly one function on each side: string literals,
   immediate constants (eqstr ids, opcodes) and float constants, weighted by rarity. The pair must be each
   other's best match and clearly beat the runner-up.
3. **Call-graph propagation**: callees of matched pairs are aligned in call order, and callers are compared.
   Candidates are scored on size, library-call profile, already-matched callees/callers and shared features.
4. **Vtables**: PC vtables (from `mov [reg], vtbl` in constructors) are paired with Mac `__ZTV*` symbols
   and their slots aligned. GCC's extra destructor slot is collapsed.

Measured precision (cross-validated: seeded with half the known names, scored on the other half):
anchors ~96%, propagation ~95%, vtable slots ~91%. In `renames.tsv`, `high` ≈ 97% and `medium` ≈ 94%.
The Mac binary is a later build (about 2006+, GCC) than eqgame.exe (Oct 2002, MSVC). Some functions were split,
merged or inlined differently, so some proposals are close relatives rather than the same function.

## Rebuild

```bash
tools/run.sh          # ~20 s; needs ../../kevr-eqmac, objdump, python3 (no pip packages)
```
Intermediate files (rebuilt `mac.bin` image, disassembly, features) go to `tools/work/` (git-ignored).
