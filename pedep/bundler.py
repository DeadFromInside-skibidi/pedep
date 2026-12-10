"""
pedep.bundler — Portable Application Bundler
============================================
Collects the target executable/DLL plus all required non-OS (and optional
redistributable) DLLs into a self-contained directory or ZIP archive, then
re-verifies the output in isolated mode (ignoring ``PATH``).
"""

from __future__ import annotations

import os
import shutil
import zipfile
from dataclasses import dataclass, field
from typing import List, Optional, Sequence

from .resolver import DependencyReport, analyze_dependencies, verify_binary


@dataclass
class BundleResult:
    output_dir: str
    entry_binary: str
    copied_files: List[str] = field(default_factory=list)
    zip_path: Optional[str] = None
    verify_report: Optional[DependencyReport] = None

    @property
    def ok(self) -> bool:
        return self.verify_report is not None and self.verify_report.ok


def bundle_binary(
    target_path: str,
    output_dir: str,
    search_dirs: Sequence[str] = (),
    include_redist: bool = True,
    use_path: bool = True,
    use_system: bool = True,
    zip_output: Optional[str] = None,
    extra_files: Sequence[str] = (),
) -> BundleResult:
    """
    Bundle *target_path* and its required DLLs into *output_dir*.
    Re-verifies the resulting directory without consulting host ``PATH``.
    """
    abs_target = os.path.abspath(target_path)
    out_dir = os.path.abspath(output_dir)
    os.makedirs(out_dir, exist_ok=True)

    report = analyze_dependencies(
        abs_target,
        search_dirs=search_dirs,
        use_path=use_path,
        use_system=use_system,
        verify_symbols=True,
    )
    if not report.ok:
        errs = "; ".join(i.message for i in report.issues if i.severity == "error")
        raise RuntimeError(f"Cannot bundle {os.path.basename(abs_target)}: {errs}")

    copied: List[str] = []
    entry_dest = os.path.join(out_dir, os.path.basename(abs_target))
    if os.path.abspath(abs_target) != os.path.abspath(entry_dest):
        shutil.copy2(abs_target, entry_dest)
    copied.append(entry_dest)

    for mod in report.bundle_candidates(include_redist=include_redist):
        if mod.path is None:
            continue
        dest = os.path.join(out_dir, os.path.basename(mod.path))
        if os.path.abspath(mod.path) != os.path.abspath(dest):
            shutil.copy2(mod.path, dest)
        copied.append(dest)

    for ef in extra_files:
        if os.path.isfile(ef):
            dest = os.path.join(out_dir, os.path.basename(ef))
            if os.path.abspath(ef) != os.path.abspath(dest):
                shutil.copy2(ef, dest)
            copied.append(dest)

    # Verify in isolation: do not let host PATH mask missing DLLs!
    verify_rep = verify_binary(entry_dest, search_dirs=(), use_path=False, use_system=use_system)

    zip_path: Optional[str] = None
    if zip_output:
        zip_path = os.path.abspath(zip_output)
        os.makedirs(os.path.dirname(zip_path) or ".", exist_ok=True)
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root_walk, _dirs, files in os.walk(out_dir):
                for fn in sorted(files):
                    full = os.path.join(root_walk, fn)
                    rel = os.path.relpath(full, out_dir)
                    zf.write(full, rel)

    return BundleResult(
        output_dir=out_dir,
        entry_binary=entry_dest,
        copied_files=copied,
        zip_path=zip_path,
        verify_report=verify_rep,
    )
