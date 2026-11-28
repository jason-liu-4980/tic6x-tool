# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Open-source disassembler backend powered by tic6x-emu's `c6xdis`."""
from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional, Tuple, Union

from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

from tic6x_tool.disasm.base import DisassemblerBackend, detect_elf_isa

# Matches a line emitted by `c6xdis` (tic6x-emu/tools/c6xdis.c):
#   0080005c  e040000c          <fetch packet header 0xe040000c>
#   00800018  06900fdb  || or .L2 0,b4,b13
#   00800044      9606  || mv .L1X b12,a4
_C6XDIS_LINE = re.compile(
    r"^\s*([0-9a-f]+)\s+([0-9a-f]{4,8})\s+(.*)$",
    re.IGNORECASE,
)
_FPHEAD_RE = re.compile(r"^<fetch packet header 0x([0-9a-f]+)>$", re.IGNORECASE)
_UNK_RE = re.compile(r"^UNK\s+<undefined instruction 0x([0-9a-f]+)>$", re.IGNORECASE)
_INSN_RE = re.compile(
    r"^(\|\|\s*)?(\[[^\]]+\]\s*)?([a-z][a-z0-9]*)(?:\s+(\.[a-z0-9]+))?(?:\s+(.*))?$",
    re.IGNORECASE,
)

# Element sizes for converting byte-offset parens `(N)` to scaled brackets `[N/scale]`
_MEM_ELEM_SIZE = {
    "LDB": 1, "LDBU": 1, "STB": 1,
    "LDH": 2, "LDHU": 2, "STH": 2,
    "LDW": 4, "STW": 4, "LL": 4, "SL": 4, "CMTL": 4,
    "LDDW": 8, "STDW": 8,
}
# Unaligned LDNW/STNW/LDNDW/STNDW keep `(N)` for unscaled byte offsets vs `[N]` for scaled!
_MEM_PAREN = re.compile(r"(\*(?:\+\+|--|\+|-)?[AB]\d+(?:\+\+|--)?)\((\d+)\)", re.IGNORECASE)

_DSZ_NAMES = {
    0: "W, BU",
    1: "W, B",
    2: "W, HU",
    3: "W, H",
    4: "DW, BU",
    5: "DW, B",
    6: "DW, HU",
    7: "DW, H",
}


def _format_fphead(word: int) -> str:
    prot = "p" if (word >> 20) & 1 else "n"
    rs = "h" if (word >> 19) & 1 else "l"
    dsz = _DSZ_NAMES[(word >> 16) & 7]
    br = "br" if (word >> 15) & 1 else "nobr"
    sat = "sat" if (word >> 14) & 1 else "nosat"
    layout = f"{(word >> 21) & 0x7F:07b}b"
    return f"{prot}, {rs}, {dsz}, {br}, {sat}, {layout}"


def _format_predicate(pred: str) -> str:
    s = "".join(pred.split()).upper()
    if not s:
        return ""
    inner = s.strip("[]")
    if inner.startswith("!"):
        return f"[{inner}]"
    return f"[ {inner}]"


def _normalize_operands(mnem: str, ops: str) -> Tuple[str, str]:
    """Normalize binutils/c6xdis instruction text into canonical TI dis6x form."""
    # Strip trailing " || nop 5" emitted by binutils decoder for PROT packets
    if " || nop 5" in ops:
        ops = ops.replace(" || nop 5", "")

    # Uppercase register / symbol tokens while preserving 0x hex prefix
    parts = [p.strip() for p in ops.split(",")] if ops.strip() else []

    # Canonical TI aliases
    if mnem == "MVKL":
        mnem = "MVK"
    elif mnem == "MVKLH":
        mnem = "MVKH"
    elif mnem == "OR" and len(parts) == 3 and parts[0] in ("0", "0x0"):
        mnem = "MV"
        parts = [parts[1], parts[2]]
    elif mnem == "SUB" and len(parts) == 3 and parts[0].upper() == parts[1].upper():
        # Only rewrite 32-bit SUB rx,rx,rx -> ZERO rx (keep pair forms distinct)
        if parts[0].upper() == parts[2].upper() and ":" not in parts[0]:
            mnem = "ZERO"
            parts = [parts[2]]

    norm_parts: List[str] = []
    elem_sz = _MEM_ELEM_SIZE.get(mnem)
    for idx, p in enumerate(parts):
        # Format MVK/MVKH integer immediates as 0x... (signed 32-bit for negative MVK)
        if mnem in ("MVK", "MVKH") and idx == 0:
            try:
                val = int(p, 0)
                if mnem == "MVK" and val < 0:
                    norm_parts.append(f"0x{val & 0xFFFFFFFF:08x}")
                elif mnem == "MVKH":
                    norm_parts.append(f"0x{val & 0xFFFFFFFF:x}")
                else:
                    norm_parts.append(f"0x{val:x}" if val >= 10 else str(val))
                continue
            except ValueError:
                pass

        # Convert scaled byte-offset `(bytes)` to `[elements]` for aligned load/store
        if elem_sz is not None and "(" in p:
            def _scale(m: re.Match[str]) -> str:
                nbytes = int(m.group(2), 10)
                if nbytes % elem_sz == 0:
                    return f"{m.group(1).upper()}[{nbytes // elem_sz}]"
                return f"{m.group(1).upper()}({nbytes})"

            p = _MEM_PAREN.sub(_scale, p)

        # Preserve hex literals in lowercase 0x..., uppercase registers/units
        if p.lower().startswith("0x") or p.lower().startswith("-0x"):
            norm_parts.append(p.lower())
        else:
            norm_parts.append(p.upper())

    # Binutils prints `nop 1` for 32-bit NOP; TI dis6x prints `NOP` (keep count > 1)
    if mnem == "NOP" and norm_parts == ["1"]:
        norm_parts = []

    return mnem, ",".join(norm_parts)


def _base_unit(unit: str) -> str:
    """Map '.D1T2' -> 'D1', '.L2X' -> 'L2', '.S1' -> 'S1'."""
    u = unit.lstrip(".").upper()
    if len(u) >= 2 and u[0] in "LSDM" and u[1] in "12":
        return u[:2]
    return ""


class C6xdisBackend(DisassemblerBackend):
    """Disassembles C6000 ELFs with `tic6x-emu`'s standalone `c6xdis` binary."""

    name = "c6xdis"

    def __init__(self, executable: Union[str, Path] = "c6xdis", *, isa: Optional[str] = None) -> None:
        self.executable = str(executable)
        self.isa = isa

    def disassemble(self, elf_path: Path, *, isa: Optional[str] = None) -> str:
        with elf_path.open("rb") as stream:
            elf = ELFFile(stream)
            if elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_TI_C6000":
                raise ValueError("expected a 32-bit little-endian TI C6000 ELF")
            target_isa = (isa or self.isa or detect_elf_isa(elf)).lower()
            if target_isa == "c64xp":
                target_isa = "c64x+"
            exec_secs = [
                (sec.name, sec["sh_addr"], sec.data())
                for sec in elf.iter_sections()
                if (sec["sh_flags"] & SH_FLAGS.SHF_EXECINSTR) and sec["sh_type"] == "SHT_PROGBITS"
            ]

        if not exec_secs:
            raise ValueError("ELF has no file-backed executable sections")

        out_lines: List[str] = []
        with tempfile.TemporaryDirectory(prefix="tic6x-c6xdis-") as tmpdir:
            for idx, (sec_name, base_addr, raw) in enumerate(exec_secs):
                if not raw:
                    continue
                out_lines.append(f'.sect "{sec_name}"')
                bin_path = Path(tmpdir) / f"sec_{idx}.bin"
                bin_path.write_bytes(raw)
                proc = subprocess.run(
                    [self.executable, "--isa", target_isa, str(bin_path), f"0x{base_addr:x}"],
                    capture_output=True,
                    text=True,
                )
                # c6xdis returns 0 on 100% decode, 2 if any unknown word exists
                if proc.returncode not in (0, 2):
                    raise RuntimeError(
                        f"c6xdis failed (rc={proc.returncode}) on {sec_name}: {proc.stderr.strip()}"
                    )
                out_lines.extend(self._convert_section(proc.stdout))

        return "\n".join(out_lines) + "\n"

    @staticmethod
    def _convert_section(raw_text: str) -> List[str]:
        # First pass: parse rows into execute packets so SPMASK can annotate `||^`
        parsed: List[Tuple[str, str, str, str, str, str, str]] = []
        for line in raw_text.splitlines():
            m = _C6XDIS_LINE.match(line)
            if not m:
                continue
            addr_s, hex_s, rest = m.group(1), m.group(2), m.group(3).strip()
            mh = _FPHEAD_RE.match(rest)
            if mh:
                word = int(mh.group(1), 16)
                parsed.append((addr_s, hex_s.zfill(8), "", "", ".fphead", "", _format_fphead(word)))
                continue
            mu = _UNK_RE.match(rest)
            if mu:
                val = int(mu.group(1), 16)
                kind = ".word" if len(hex_s) > 4 else ".short"
                parsed.append((addr_s, hex_s, "", "", kind, "", f"0x{val:x}"))
                continue
            mi = _INSN_RE.match(rest)
            if not mi:
                continue
            par_raw, pred_raw, mnem_raw, unit_raw, ops_raw = mi.groups()
            par = "||" if par_raw else ""
            pred = _format_predicate(pred_raw or "")
            mnem = mnem_raw.upper()
            unit = (unit_raw or "").upper()
            mnem, ops = _normalize_operands(mnem, ops_raw or "")
            parsed.append((addr_s, hex_s, par, pred, mnem, unit, ops))

        # Second pass: detect SPMASK / SPMASKR unit lists per execute packet to set `||^`
        formatted: List[str] = []
        i = 0
        n = len(parsed)
        while i < n:
            if parsed[i][4].startswith("."):
                a, h, _, _, mn, _, op = parsed[i]
                formatted.append(f"{a}   {h:>8s}           {mn:13s} {op}".rstrip())
                i += 1
                continue
            j = i + 1
            while j < n and parsed[j][2] == "||" and not parsed[j][4].startswith("."):
                j += 1
            pkt = parsed[i:j]
            masked_units = set()
            for row in pkt:
                if row[4] in ("SPMASK", "SPMASKR") and row[6]:
                    for tok in row[6].split(","):
                        tok = tok.strip().upper().lstrip(".")
                        if tok:
                            masked_units.add(tok)
            for idx_in_pkt, (a, h, par, pred, mn, unit, op) in enumerate(pkt):
                if idx_in_pkt > 0 and masked_units and _base_unit(unit) in masked_units:
                    par = "||^"
                mn_u = f"{mn}{unit}"
                par_s = f"{par:3s}" if par else "   "
                pred_s = f"{pred:6s}" if pred else "      "
                if op:
                    formatted.append(f"{a}   {h:>8s} {par_s} {pred_s} {mn_u:14s} {op}")
                else:
                    formatted.append(f"{a}   {h:>8s} {par_s} {pred_s} {mn_u}")
            i = j
        return formatted
