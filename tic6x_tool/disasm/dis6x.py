# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""TI CGT dis6x disassembler backend."""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Optional, Union

from tic6x_tool.disasm.base import DisassemblerBackend, detect_elf_isa

_ISA_TO_MV = {
    "c66x": "-mv6600",
    "c674x": "-mv6740",
    "c64x+": "-mv64+",
    "c64xp": "-mv64+",
}


class Dis6xBackend(DisassemblerBackend):
    """Disassembles C6000 ELFs with TI's `dis6x` utility."""

    name = "dis6x"

    def __init__(self, executable: Union[str, Path] = "dis6x", *, isa: Optional[str] = None) -> None:
        self.executable = str(executable)
        self.isa = isa

    def disassemble(self, elf_path: Path, *, isa: Optional[str] = None) -> str:
        target_isa = (isa or self.isa or detect_elf_isa(elf_path)).lower()
        mv_flag = _ISA_TO_MV.get(target_isa, "-mv6600")
        output = subprocess.check_output(
            [self.executable, "-qq", mv_flag, str(elf_path)],
            text=True,
        )
        if "Unknown C6x Si version" in output:
            raise ValueError(f"dis6x cannot identify the core for {elf_path}")
        return output
