# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Ghidra headless driver wrapping analyzeHeadless + ghidra_script.py."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional


def find_analyze_headless(ghidra_dir: Optional[Path] = None) -> Path:
    """Locate Ghidra's analyzeHeadless executable."""
    if ghidra_dir is not None:
        cand = ghidra_dir / "support" / "analyzeHeadless"
        if cand.exists():
            return cand
        cand_bat = ghidra_dir / "support" / "analyzeHeadless.bat"
        if cand_bat.exists():
            return cand_bat
        raise FileNotFoundError(f"analyzeHeadless not found under {ghidra_dir / 'support'}")

    env_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if env_dir:
        return find_analyze_headless(Path(env_dir))

    which = shutil.which("analyzeHeadless")
    if which:
        return Path(which)

    raise FileNotFoundError(
        "Ghidra analyzeHeadless not found. Pass --ghidra-dir or set GHIDRA_INSTALL_DIR."
    )


def run_ghidra_headless(
    mode: str,
    elf_path: Path,
    plan_path: Path,
    *,
    ghidra_dir: Optional[Path] = None,
    project_dir: Optional[Path] = None,
    project_name: str = "tic6x_project",
    processor: Optional[str] = None,
    overwrite: bool = True,
    no_analysis: bool = True,
    output_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Run ghidra_script.py (`apply` or `verify`) against a Ghidra project."""
    if mode not in ("apply", "verify"):
        raise ValueError(f"Unknown Ghidra mode {mode!r} (expected 'apply' or 'verify')")

    headless = find_analyze_headless(ghidra_dir)
    script_dir = Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="tic6x-ghidra-") as tmpdir:
        tmp = Path(tmpdir)
        use_proj_dir = project_dir.resolve() if project_dir is not None else (tmp / "proj")
        use_proj_dir.mkdir(parents=True, exist_ok=True)
        out_json = output_path.resolve() if output_path is not None else (tmp / "result.json")

        cmd = [
            str(headless),
            str(use_proj_dir),
            project_name,
            "-import", str(elf_path.resolve()),
            "-scriptPath", str(script_dir),
            "-postScript", "ghidra_script.py", mode, str(plan_path.resolve()), str(out_json),
        ]
        if overwrite:
            cmd.append("-overwrite")
        if no_analysis:
            cmd.append("-noanalysis")
        if processor:
            cmd.extend(["-processor", processor])
        if project_dir is None:
            cmd.append("-deleteProject")

        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(
                f"Ghidra analyzeHeadless failed (rc={proc.returncode}):\n"
                f"CMD: {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        if not out_json.exists():
            raise RuntimeError(
                f"ghidra_script.py did not produce {out_json}:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        return json.loads(out_json.read_text(encoding="utf-8"))
