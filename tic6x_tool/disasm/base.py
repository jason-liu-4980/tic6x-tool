# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Pluggable disassembler backend interface and ELF ISA attribute helpers."""
from __future__ import annotations

import os
import shutil
import struct
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional, Union

from elftools.elf.elffile import ELFFile


def detect_elf_isa(elf_or_path: Union[ELFFile, Path]) -> str:
    """Return 'c66x', 'c674x', or 'c64x+' from SHT_C6000_ATTRIBUTES Tag_ISA (default 'c66x')."""
    if isinstance(elf_or_path, Path):
        with elf_or_path.open("rb") as stream:
            return detect_elf_isa(ELFFile(stream))

    def _uleb(buf: bytes, pos: int) -> tuple[int, int]:
        val = shift = 0
        while pos < len(buf):
            b = buf[pos]
            pos += 1
            val |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        return val, pos

    for sec in elf_or_path.iter_sections():
        if sec.header["sh_type"] != 0x70000003:  # SHT_C6000_ATTRIBUTES
            continue
        blob = sec.data()
        if len(blob) < 6 or blob[0] != ord("A"):
            continue
        pos = 1
        while pos + 4 <= len(blob):
            sec_len = struct.unpack_from("<I", blob, pos)[0]
            if sec_len < 5 or pos + sec_len > len(blob):
                break
            sub_end = pos + sec_len
            nul = blob.find(b"\x00", pos + 4, sub_end)
            if nul < 0:
                break
            vendor = blob[pos + 4 : nul]
            p = nul + 1
            if vendor == b"c6xabi":
                while p + 5 <= sub_end:
                    tag = blob[p]
                    sub_len = struct.unpack_from("<I", blob, p + 1)[0]
                    if sub_len < 5 or p + sub_len > sub_end:
                        break
                    if tag == 1:  # Tag_File
                        q, q_end = p + 5, p + sub_len
                        while q < q_end:
                            atag, q = _uleb(blob, q)
                            if atag == 4:  # Tag_ISA
                                val, q = _uleb(blob, q)
                                if val == 9:
                                    return "c66x"
                                if val in (3, 4, 8):
                                    return "c674x"
                                if val in (1, 6, 7):
                                    return "c64x+"
                                return "c66x"
                            if atag in (5, 7):
                                end_s = blob.find(b"\x00", q, q_end)
                                q = q_end if end_s < 0 else end_s + 1
                            else:
                                _, q = _uleb(blob, q)
                    p += sub_len
            pos = sub_end
    return "c66x"


class DisassemblerBackend(ABC):
    """Produces a TI-style disassembly listing for executable sections of a C6000 ELF."""

    name: str = "base"

    @abstractmethod
    def disassemble(self, elf_path: Path, *, isa: Optional[str] = None) -> str:
        """Return canonical disassembly text matching tic6x_tool.analysis.candidates.INSTRUCTION."""


def resolve_backend(
    backend: Union[None, str, Path, DisassemblerBackend] = None,
    *,
    dis6x: Optional[Union[str, Path]] = None,
    c6xdis: Optional[Union[str, Path]] = None,
    isa: Optional[str] = None,
) -> DisassemblerBackend:
    """Resolve a disassembler backend by instance, name ('auto'|'dis6x'|'c6xdis'), or binary path."""
    from tic6x_tool.disasm.c6xdis import C6xdisBackend
    from tic6x_tool.disasm.dis6x import Dis6xBackend

    if isinstance(backend, DisassemblerBackend):
        return backend

    if isinstance(backend, Path):
        if backend.name == "c6xdis":
            return C6xdisBackend(backend, isa=isa)
        return Dis6xBackend(backend, isa=isa)

    mode = (backend or "auto").strip().lower()
    if mode == "dis6x":
        return Dis6xBackend(dis6x or os.environ.get("TI_DIS6X", "dis6x"), isa=isa)
    if mode == "c6xdis":
        return C6xdisBackend(c6xdis or os.environ.get("TIC6X_DIS", "c6xdis"), isa=isa)
    if mode != "auto":
        # Treat an explicit executable path or binary name cleanly
        candidate = Path(backend) if backend else Path("dis6x")
        if candidate.name == "c6xdis":
            return C6xdisBackend(candidate, isa=isa)
        return Dis6xBackend(candidate, isa=isa)

    # Auto-selection: explicit binary argument > dis6x on PATH/env > c6xdis on PATH/env
    if dis6x:
        return Dis6xBackend(dis6x, isa=isa)
    if c6xdis:
        return C6xdisBackend(c6xdis, isa=isa)

    env_dis6x = os.environ.get("TI_DIS6X")
    if env_dis6x and Path(env_dis6x).exists():
        return Dis6xBackend(env_dis6x, isa=isa)
    if shutil.which("dis6x"):
        return Dis6xBackend("dis6x", isa=isa)

    env_c6xdis = os.environ.get("TIC6X_DIS")
    if env_c6xdis and Path(env_c6xdis).exists():
        return C6xdisBackend(env_c6xdis, isa=isa)
    if shutil.which("c6xdis"):
        return C6xdisBackend("c6xdis", isa=isa)

    raise FileNotFoundError(
        "No C6000 disassembler found. Install TI dis6x (or set TI_DIS6X / --dis6x) "
        "or build tic6x-emu's c6xdis (or set TIC6X_DIS / --c6xdis)."
    )


def disassemble_elf(
    elf_path: Path,
    backend: Union[None, str, Path, DisassemblerBackend] = None,
    *,
    dis6x: Optional[Union[str, Path]] = None,
    c6xdis: Optional[Union[str, Path]] = None,
    isa: Optional[str] = None,
) -> str:
    """Disassemble an ELF file using the resolved backend."""
    impl = resolve_backend(backend, dis6x=dis6x, c6xdis=c6xdis, isa=isa)
    return impl.disassemble(Path(elf_path), isa=isa)
