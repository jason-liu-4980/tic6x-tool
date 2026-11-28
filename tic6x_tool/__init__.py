# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Static analysis toolkit for TI C6000 (C66x / C674x / C64x+) ELF binaries."""
from tic6x_tool.disasm import (
    C6xdisBackend,
    Dis6xBackend,
    DisassemblerBackend,
    detect_elf_isa,
    disassemble_elf,
    resolve_backend,
)

__all__ = [
    "C6xdisBackend",
    "Dis6xBackend",
    "DisassemblerBackend",
    "detect_elf_isa",
    "disassemble_elf",
    "resolve_backend",
]
