"""
pedep.inspector — Unified Inspect & Verify Helpers
==================================================
One entry point for the CLI, the GUI and CI scripts:

* :func:`inspect_target` — describe any PE image (or a ``.apiset`` schema DLL).
* :func:`verify_target` — run the full dependency check and return
  ``{"ok": bool, "problems": [...]}`` suitable for ``--json`` output.
* :func:`render_tree` — indented dependency tree for humans.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional, Sequence

from .apiset import ApiSetResolver
from .pe import PeError, parse_pe
from .resolver import DependencyReport, analyze_dependencies, verify_binary


def detect_kind(path: str) -> str:
    """Classify a file as ``'apiset-schema'``, ``'exe'``, ``'dll'``, ``'driver'`` or ``'unknown'``."""
    if not os.path.isfile(path):
        return "unknown"
    try:
        pe = parse_pe(path)
    except (OSError, PeError):
        return "unknown"
    if pe.section_bytes(".apiset"):
        return "apiset-schema"
    return pe.kind


def inspect_target(path: str, apiset: Optional[ApiSetResolver] = None) -> Dict[str, Any]:
    """Describe one PE image: headers, sections, imports, exports and manifest."""
    pe = parse_pe(path)
    out: Dict[str, Any] = {
        "path": pe.path,
        "kind": detect_kind(path),
        "arch": pe.arch,
        "machine": f"0x{pe.machine:04X}",
        "format": "PE32+" if pe.is_64bit else "PE32",
        "subsystem": pe.subsystem_name,
        "is_dotnet": pe.is_dotnet,
        "image_base": pe.image_base,
        "entry_point_rva": pe.entry_point_rva,
        "size_of_image": pe.size_of_image,
        "file_size": pe.file_size,
        "timestamp": pe.timestamp,
        "sections": [
            {
                "name": s.name,
                "virtual_address": s.virtual_address,
                "virtual_size": s.virtual_size,
                "raw_offset": s.raw_offset,
                "raw_size": s.raw_size,
            }
            for s in pe.sections
        ],
        "imports": [
            {
                "dll": i.dll_name,
                "symbols": list(i.symbols),
                "ordinals": list(i.ordinals),
                "delay_load": i.delay_load,
            }
            for i in pe.imports
        ],
        "exports": [
            {"name": e.name, "ordinal": e.ordinal, "forwarder": e.forwarder}
            for e in pe.exports
        ],
        "export_count": len(pe.exports),
        "forwarder_count": sum(1 for e in pe.exports if e.is_forwarder),
        "manifest": {
            "present": bool(pe.manifest_xml),
            "id": pe.manifest_id,
            "dependencies": [
                {"name": d.name, "version": d.version, "architecture": d.architecture}
                for d in pe.manifest_deps
            ],
        },
    }
    schema = pe.section_bytes(".apiset")
    if schema:
        resolver = ApiSetResolver()
        if resolver.mapping:
            out["apiset"] = {
                "schema_version": resolver.schema_version,
                "contracts": len(resolver.mapping),
                "sample": resolver.contracts()[:10],
            }
        else:
            out["apiset"] = {"schema_version": None, "contracts": 0, "sample": []}
    return out


def verify_target(
    path: str,
    search_dirs: Sequence[str] = (),
    use_path: bool = True,
    use_system: bool = True,
) -> Dict[str, Any]:
    """Verify one image and return a JSON-ready ``{"ok", "problems", ...}`` dict."""
    report: DependencyReport = verify_binary(
        path,
        search_dirs=search_dirs,
        use_path=use_path,
        use_system=use_system,
    )
    problems = [f"[{i.code}] {i.message}" for i in report.errors]
    return {
        "path": os.path.abspath(path),
        "arch": report.root.arch,
        "kind": report.root.kind,
        "ok": report.ok,
        "apiset_source": report.apiset_source,
        "problems": problems,
        "warnings": [f"[{i.code}] {i.message}" for i in report.warnings],
        "modules": {k: v.to_dict() for k, v in sorted(report.modules.items())},
        "report": report,
    }


def render_tree(report: DependencyReport) -> List[str]:
    """Indented ``root -> child`` tree built from the BFS edge list."""
    children: Dict[str, List[str]] = {}
    for src, dst, _delay in report.edges:
        children.setdefault(src, [])
        if dst not in children[src]:
            children[src].append(dst)
    root_key = report.root.path
    root_key = os.path.basename(root_key).lower()
    lines: List[str] = []
    seen: set[str] = set()

    def walk(key: str, depth: int) -> None:
        if depth > 16:
            return
        for child in sorted(children.get(key, [])):
            mod = report.modules.get(child)
            kind = mod.kind if mod else "?"
            tag = ""
            if mod and mod.delay_only:
                tag = " (delay)"
            lines.append(f"{'  ' * depth}{child} [{kind}]{tag}")
            if child in seen:
                lines.append(f"{'  ' * (depth + 1)}... (already shown)")
                continue
            seen.add(child)
            walk(child, depth + 1)

    lines.append(os.path.basename(report.root.path))
    seen.add(root_key)
    walk(root_key, 1)
    return lines
