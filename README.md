# tic6x-tool

Static analysis, decode auditing, and IDA Pro / Ghidra recovery tooling for 32-bit little-endian TI C6000 (C66x, C674x, C64x+) ELF binaries.

## Overview

`tic6x-tool` operates on stripped `EM_TI_C6000` ELF32 binaries and recovers control-flow structures that standard disassemblers miss on VLIW DSP code:

- Executable section auditing: verifies fetch-packet headers (`.fphead`), execute-packet parallel bits (`||` / `||^`), instruction widths (16-bit compact and 32-bit), optional `cl6x` ALU round-trips, and optional IDALib cross-checks.
- Entry and call recovery: direct `CALLP`/`B`/`BNOP` call sites with delayed `B3` link tracking (including split `MVK`/`MVKH` links), linker trampolines (`register_jump`), interrupt vector tables, `.cinit` compression handlers and initialized pointers, `B14` (`__TI_STATIC_BASE`) data page, and tail wrappers.
- Switch table recovery: indexed and scaled `LDW`/branch switches with unsigned bounds checks, plus narrow-selector split switches.
- Function body traversal: delay-slot-aware control-flow walking, `SPLOOP`/`SPLOOPD`/`SPLOOPW`/`SPKERNEL`/`SPKERNELR`/`SPMASK`/`SPMASKR` schedule recovery, constant-folded indirect calls, ROM `.cinit` handler dispatch proofs, callback tables, stack/tail contexts, and guarded pointer stores.
- Backend-neutral export for IDA Pro and Ghidra: emits a JSON recovery plan (`tic6x-tool/recovery-plan/v1`) and drives headless IDA (`ida-apply` / `ida-verify`) or Ghidra (`ghidra-apply` / `ghidra-verify`).

## Installation

Python 3.10+ and `pyelftools` are required:

```sh
pip install -e .
```

### Disassembler backends

`tic6x-tool` supports two pluggable disassembler backends via `--backend auto|dis6x|c6xdis`:

1. `dis6x`: TI C6000 Code Generation Tools disassembler (`TI_DIS6X` env var, `--dis6x`, or `dis6x` on `PATH`).
2. `c6xdis`: open-source standalone disassembler from [tic6x-emu](https://github.com/jason-liu-4980/tic6x-emu) (`TIC6X_DIS` env var, `--c6xdis`, or `c6xdis` on `PATH`). Target ISA (`c66x`, `c674x`, `c64x+`) is read automatically from `SHT_C6000_ATTRIBUTES` `Tag_ISA` unless overridden with `--isa`.

With `--backend auto`, `dis6x` is used when available and `c6xdis` is used as fallback.

## CLI usage

```sh
# 1. Audit fetch packets, headers, and execute-packet parallel bits
tic6x-tool audit firmware.strip.elf -o decode.json --strict

# 2. Recover call targets, trampolines, switches, B14, and .cinit metadata
tic6x-tool candidates firmware.strip.elf -o candidates.json

# 3. Traverse function bodies, SPLOOP schedules, and indirect call/dispatch flows
tic6x-tool bodies firmware.strip.elf candidates.json -o bodies.json

# 4. Score stripped recovery against a symbolized ELF (and optional TI link XML)
tic6x-tool benchmark firmware.strip.elf candidates.json firmware.elf --bodies bodies.json --xml firmware.xml -o bench.json

# 5. Export a backend-neutral recovery plan for IDA Pro or Ghidra
tic6x-tool export-plan candidates.json --bodies bodies.json -o plan.json
```

Pass `--backend c6xdis --c6xdis /path/to/c6xdis` to any disassembly command (`audit`, `candidates`, `bodies`) to run without proprietary TI tools.

### IDA Pro backend (IDALib)

```sh
# Cross-check recovered candidates and bodies on a temporary copy
tic6x-tool ida-verify firmware.strip.elf candidates.json --bodies bodies.json --ida-dir /path/to/ida

# Apply functions, labels, indirect/switch xrefs, and comments to an ELF or .i64
tic6x-tool ida-apply firmware.strip.elf plan.json --ida-dir /path/to/ida
```

### Ghidra backend (analyzeHeadless / GUI script)

Upstream Ghidra does not ship an official C66x SLEIGH processor module, so Ghidra support is split cleanly between static analysis in `tic6x-tool` and import/verification inside Ghidra:

```sh
# Import functions, labels, indirect/switch xrefs, and SPLOOP/B14/.cinit comments
tic6x-tool ghidra-apply firmware.strip.elf plan.json \
    --ghidra-dir /path/to/ghidra --project-dir ./ghidra_proj --project-name dsp

# Verify ELF SHA-256 and mapped/decoded entries in a temporary headless project
tic6x-tool ghidra-verify firmware.strip.elf candidates.json --bodies bodies.json \
    --ghidra-dir /path/to/ghidra
```

If you have a third-party C6000 SLEIGH language installed in Ghidra, pass `--processor <LANGUAGE_ID>` (and optionally `--analyze`). The post-script at `tic6x_tool/backends/ghidra_script.py` works under both PyGhidra and Jython and can also be invoked directly from Ghidra's Script Manager or `analyzeHeadless`.

## Repository layout

```text
tic6x_tool/
  cli.py                 Unified CLI entry point (`tic6x-tool`)
  disasm/                Pluggable backends (`dis6x`, `c6xdis`), decode audit, operand checks
  analysis/              Candidate recovery, function-body walker, SPLOOP, switch, ROM & callback proofs
  backends/              Recovery plan builder (`plan.py`), IDA (`ida_verify.py`, `ida_apply.py`),
                         Ghidra (`ghidra_script.py`, `ghidra_headless.py`)
tests/                   Unit tests and C66x assembly/C fixture sources (`tests/fixtures/`)
```

## Tests

```sh
python3 -m unittest discover -s tests -v
```

To compile the C66x test fixtures with TI CGT:

```sh
tests/fixtures/build.sh /path/to/ti-cgt-c6000 ./out
```

## License

MIT. See [LICENSE](LICENSE).
