"""
pedep.bundler — Portable Application Bundler
============================================
Collects the target executable/DLL plus all required non-OS (and optional
redistributable) DLLs into a self-contained directory or ZIP archive, then
re-verifies the output in isolated mode (ignoring ``PATH``) and reads the
archive back to prove every byte was written.

Byte-for-byte read-back: each copied file's SHA-256 is compared with its
source, and the ZIP is re-opened, CRC-checked (``testzip``) and hashed entry by
entry. A bundle that fails read-back is reported, not silently shipped.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import zipfile
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from .resolver import DependencyReport, analyze_dependencies, verify_binary

# Fixed ZIP timestamp so two bundles of the same input are byte-identical.
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class BundleResult:
    output_dir: str
    entry_binary: str
    copied_files: List[str] = field(default_factory=list)
    zip_path: Optional[str] = None
    verify_report: Optional[DependencyReport] = None
    skipped_files: List[Tuple[str, str]] = field(default_factory=list)  # (name, why)
    problems: List[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return (
            self.verify_report is not None
            and self.verify_report.ok
            and not self.problems
        )

    def to_dict(self) -> Dict[str, object]:
        return {
            "output_dir": self.output_dir,
            "entry_binary": self.entry_binary,
            "ok": self.ok,
            "copied_files": [os.path.basename(p) for p in self.copied_files],
            "skipped_files": [{"name": n, "reason": r} for n, r in self.skipped_files],
            "zip_path": self.zip_path,
            "problems": list(self.problems),
            "issues": [i.to_dict() for i in (self.verify_report.issues if self.verify_report else [])],
        }


def _copy_into(src: str, dest: str, copied: List[str], problems: List[str]) -> None:
    dest_dir = os.path.dirname(dest)
    if dest_dir:
        os.makedirs(dest_dir, exist_ok=True)
    try:
        shutil.copy2(src, dest)
    except OSError as exc:
        problems.append(f"cannot copy {src} -> {dest}: {exc}")
        return
    if sha256_file(src) != sha256_file(dest):
        problems.append(f"read-back mismatch after copying {src}")
    copied.append(dest)


def _write_zip(out_dir: str, zip_path: str, problems: List[str]) -> None:
    """Write a deterministic ZIP and verify it by reading it back."""
    entries: List[str] = []
    for root_walk, dirs, files in os.walk(out_dir):
        dirs.sort()
        for fn in sorted(files):
            rel = os.path.relpath(os.path.join(root_walk, fn), out_dir).replace(os.sep, "/")
            entries.append(rel)
    entries.sort()

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in entries:
            full = os.path.join(out_dir, rel.replace("/", os.sep))
            info = zipfile.ZipInfo(rel, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o644 & 0xFFFF) << 16
            with open(full, "rb") as fh:
                zf.writestr(info, fh.read())

    # Read-back verification: CRC check plus per-entry SHA-256 comparison.
    with zipfile.ZipFile(zip_path) as zf:
        bad = zf.testzip()
        if bad is not None:
            problems.append(f"zip CRC check failed for entry {bad}")
        names = set(zf.namelist())
        for rel in entries:
            if rel not in names:
                problems.append(f"zip read-back is missing entry {rel}")
                continue
            disk = os.path.join(out_dir, rel.replace("/", os.sep))
            got = hashlib.sha256(zf.read(rel)).hexdigest()
            if got != sha256_file(disk):
                problems.append(f"zip read-back hash mismatch for {rel}")


def bundle_binary(
    target_path: str,
    output_dir: str,
    search_dirs: Sequence[str] = (),
    include_redist: bool = True,
    use_path: bool = True,
    use_system: bool = True,
    zip_output: Optional[str] = None,
    extra_files: Sequence[str] = (),
    allow_issues: bool = False,
    report: Optional[DependencyReport] = None,
) -> BundleResult:
    """
    Bundle *target_path* and its required DLLs into *output_dir*.

    Raises ``RuntimeError`` when verification finds an error and
    *allow_issues* is false — a bundle that cannot start on a clean machine is
    not a release artifact. With *allow_issues* the errors are returned in
    ``BundleResult.verify_report`` instead.

    Re-verifies the resulting directory without consulting host ``PATH`` and
    reads every written file (and the ZIP) back.
    """
    abs_target = os.path.abspath(target_path)
    out_dir = os.path.abspath(output_dir)
    os.makedirs(out_dir, exist_ok=True)

    dep_report = report or analyze_dependencies(
        abs_target,
        search_dirs=search_dirs,
        use_path=use_path,
        use_system=use_system,
        verify_symbols=True,
    )
    if not dep_report.ok and not allow_issues:
        errs = "; ".join(i.message for i in dep_report.errors)
        raise RuntimeError(f"Cannot bundle {os.path.basename(abs_target)}: {errs}")

    copied: List[str] = []
    problems: List[str] = []
    skipped: List[Tuple[str, str]] = []

    entry_dest = os.path.join(out_dir, os.path.basename(abs_target))
    if os.path.abspath(abs_target) != os.path.abspath(entry_dest):
        _copy_into(abs_target, entry_dest, copied, problems)
    else:
        copied.append(entry_dest)

    taken: Dict[str, str] = {os.path.basename(abs_target).lower(): abs_target}
    for mod in dep_report.bundle_candidates(include_redist=include_redist):
        if mod.path is None:
            continue
        base = os.path.basename(mod.path)
        low = base.lower()
        if os.path.abspath(mod.path) == os.path.abspath(entry_dest):
            continue
        if low in taken:
            if os.path.normcase(os.path.abspath(taken[low])) != os.path.normcase(os.path.abspath(mod.path)):
                problems.append(
                    f"two different files would be bundled as {base}: "
                    f"{taken[low]} and {mod.path} (rename one of them)"
                )
            continue
        taken[low] = mod.path
        _copy_into(mod.path, os.path.join(out_dir, base), copied, problems)

    for name in dep_report.modules_of("system", "api_set"):
        skipped.append((name.name, name.kind))

    for ef in extra_files:
        if not os.path.exists(ef):
            problems.append(f"extra file not found: {ef}")
            continue
        if os.path.isdir(ef):
            for walk_root, _dirs, files in os.walk(ef):
                for fn in sorted(files):
                    full = os.path.join(walk_root, fn)
                    rel = os.path.join(os.path.basename(os.path.normpath(ef)), os.path.relpath(full, ef))
                    _copy_into(full, os.path.join(out_dir, rel), copied, problems)
        else:
            _copy_into(ef, os.path.join(out_dir, os.path.basename(ef)), copied, problems)

    # Verify in isolation: do not let host PATH mask missing DLLs.
    verify_rep = verify_binary(entry_dest, search_dirs=(), use_path=False, use_system=use_system)

    zip_path: Optional[str] = None
    if zip_output:
        zip_path = os.path.abspath(zip_output)
        os.makedirs(os.path.dirname(zip_path) or ".", exist_ok=True)
        _write_zip(out_dir, zip_path, problems)

    return BundleResult(
        output_dir=out_dir,
        entry_binary=entry_dest,
        copied_files=copied,
        zip_path=zip_path,
        verify_report=verify_rep,
        skipped_files=skipped,
        problems=problems,
    )
