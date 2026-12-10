"""
pedep.resolver — Transitive DLL Dependency Graph & ABI Verifier
================================================================
Walks PE import & delay-load tables, resolves Windows API-Sets, locates
matching-architecture DLLs along standard Windows search order, and verifies
every imported symbol and ordinal (including forwarded exports).
"""

from __future__ import annotations

import os
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .apiset import ApiSetResolver, classify_dll
from .pe import MACHINE_NAMES, PeError, PeFile, parse_pe


@dataclass
class ResolvedModule:
    name: str
    kind: str  # 'root' | 'app' | 'redist' | 'system' | 'api_set' | 'missing' | 'arch_mismatch'
    path: Optional[str] = None
    arch: str = ""
    delay_only: bool = False
    resolved_via: str = ""  # e.g. 'app_dir', 'search_dir', 'PATH', 'System32', 'apiset'
    api_hosts: List[str] = field(default_factory=list)
    pe: Optional[PeFile] = None


@dataclass
class AbiIssue:
    severity: str  # 'error' | 'warning'
    code: str
    message: str
    source: str = ""
    target: str = ""


@dataclass
class DependencyReport:
    root: PeFile
    modules: Dict[str, ResolvedModule] = field(default_factory=dict)
    edges: List[Tuple[str, str, bool]] = field(default_factory=list)  # (src_key, dst_key, delay_load)
    issues: List[AbiIssue] = field(default_factory=list)
    apiset_source: str = ""

    @property
    def ok(self) -> bool:
        return not any(i.severity == "error" for i in self.issues)

    def bundle_candidates(self, include_redist: bool = False) -> List[ResolvedModule]:
        want = {"app", "redist"} if include_redist else {"app"}
        return sorted(
            (m for m in self.modules.values() if m.kind in want and m.path is not None),
            key=lambda m: m.name.lower(),
        )


def _system_dirs_for_machine(machine: int) -> List[str]:
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    dirs: List[str] = []
    if machine == 0x014C:
        wow = os.path.join(sys_root, "SysWOW64")
        if os.path.isdir(wow):
            dirs.append(wow)
    sys32 = os.path.join(sys_root, "System32")
    if os.path.isdir(sys32):
        dirs.append(sys32)
    return dirs


def _search_candidates(
    dll_name: str,
    machine: int,
    search_dirs: Sequence[str],
    use_path: bool,
    use_system: bool,
) -> Tuple[Optional[Tuple[str, PeFile, str]], List[Tuple[str, str]]]:
    """
    Search for *dll_name* matching *machine*.
    Returns ((path, PeFile, how), mismatched_candidates[(path, arch)]).
    """
    locs: List[Tuple[str, str]] = []
    seen_dirs: Set[str] = set()

    def add_dir(d: str, label: str) -> None:
        if not d:
            return
        norm = os.path.normcase(os.path.abspath(d))
        if norm not in seen_dirs and os.path.isdir(norm):
            seen_dirs.add(norm)
            locs.append((norm, label))

    for idx, d in enumerate(search_dirs):
        add_dir(d, "app_dir" if idx == 0 else "search_dir")
    if use_path:
        for p in os.environ.get("PATH", "").split(os.pathsep):
            add_dir(p, "PATH")
    if use_system:
        for d in _system_dirs_for_machine(machine):
            add_dir(d, os.path.basename(d))

    mismatches: List[Tuple[str, str]] = []
    for folder, label in locs:
        cand = os.path.join(folder, dll_name)
        if not os.path.isfile(cand):
            # Case-insensitive fallback on Linux/macOS host
            try:
                low = dll_name.lower()
                for entry in os.listdir(folder):
                    if entry.lower() == low:
                        cand = os.path.join(folder, entry)
                        break
            except OSError:
                continue
        if not os.path.isfile(cand):
            continue
        try:
            pe = parse_pe(cand)
        except (OSError, PeError):
            continue
        if pe.machine == machine:
            return (cand, pe, label), mismatches
        mismatches.append((cand, pe.arch))
    return None, mismatches


def _check_symbol_export(
    pe: PeFile,
    symbol: Optional[str],
    ordinal: Optional[int],
    apiset: ApiSetResolver,
    search_dirs: Sequence[str],
    use_path: bool,
    use_system: bool,
    pe_cache: Dict[str, Optional[PeFile]],
    depth: int = 0,
) -> bool:
    """Verify *symbol* or *ordinal* exists on *pe*, following forwarded exports."""
    if depth > 12:
        return True
    exp = pe.export_by_name.get(symbol) if symbol is not None else pe.export_by_ordinal.get(ordinal or -1)
    if exp is None:
        return False
    if not exp.forwarder or "." not in exp.forwarder:
        return True
    fwd_dll, fwd_sym = exp.forwarder.split(".", 1)
    if not fwd_dll.lower().endswith(".dll"):
        fwd_dll += ".dll"
    targets = apiset.resolve(fwd_dll) if apiset.is_virtual(fwd_dll) else [fwd_dll]
    for tgt in targets:
        key = tgt.lower()
        if key not in pe_cache:
            hit, _ = _search_candidates(tgt, pe.machine, search_dirs, use_path=use_path, use_system=use_system)
            pe_cache[key] = hit[1] if hit else None
        tpe = pe_cache[key]
        if tpe is None:
            # Cannot verify forwarded host if OS DLL isn't available (e.g. running off-Windows).
            return True
        if fwd_sym.startswith("#") and fwd_sym[1:].isdigit():
            if _check_symbol_export(tpe, None, int(fwd_sym[1:]), apiset, search_dirs, use_path, use_system, pe_cache, depth + 1):
                return True
        elif _check_symbol_export(tpe, fwd_sym, None, apiset, search_dirs, use_path, use_system, pe_cache, depth + 1):
            return True
    return False


def analyze_dependencies(
    target_path: str,
    search_dirs: Sequence[str] = (),
    use_path: bool = True,
    use_system: bool = True,
    verify_symbols: bool = True,
    apiset: Optional[ApiSetResolver] = None,
) -> DependencyReport:
    """Build the transitive DLL dependency graph and verify ABI/exports."""
    abs_target = os.path.abspath(target_path)
    root = parse_pe(abs_target)
    apiset = apiset or ApiSetResolver()
    all_search = [os.path.dirname(abs_target), *search_dirs]
    report = DependencyReport(root=root, apiset_source=apiset.source)

    root_key = os.path.basename(abs_target).lower()
    report.modules[root_key] = ResolvedModule(
        name=os.path.basename(abs_target),
        kind="root",
        path=abs_target,
        arch=root.arch,
        resolved_via="root",
        pe=root,
    )

    pe_cache: Dict[str, Optional[PeFile]] = {root_key: root}
    queue: deque[Tuple[str, PeFile]] = deque([(root_key, root)])
    visited: Set[str] = {root_key}
    edge_seen: Set[Tuple[str, str, bool]] = set()
    hard_required: Set[str] = set()

    while queue:
        src_key, src_pe = queue.popleft()
        for imp in src_pe.imports:
            dll = imp.dll_name
            dkey = dll.lower()
            if not imp.delay_load:
                hard_required.add(dkey)
            edge = (src_key, dkey, imp.delay_load)
            if edge not in edge_seen:
                edge_seen.add(edge)
                report.edges.append(edge)

            cls = classify_dll(dll, apiset)
            mod = report.modules.get(dkey)
            if mod is None:
                if cls == "api_set":
                    hosts = apiset.resolve(dll)
                    mod = ResolvedModule(
                        name=dll,
                        kind="api_set",
                        arch=src_pe.arch,
                        delay_only=imp.delay_load,
                        resolved_via="apiset",
                        api_hosts=hosts,
                    )
                    # Try loading primary host DLL for symbol checks if available.
                    if hosts:
                        hit, _ = _search_candidates(hosts[0], src_pe.machine, all_search, use_path=use_path, use_system=use_system)
                        if hit:
                            mod.path = hit[0]
                            mod.pe = hit[1]
                            pe_cache[hosts[0].lower()] = hit[1]
                    report.modules[dkey] = mod
                else:
                    hit, mismatches = _search_candidates(
                        dll, src_pe.machine, all_search, use_path=use_path, use_system=use_system
                    )
                    if hit is not None:
                        cpath, cpe, how = hit
                        # If a system/redist DLL was placed next to the app, classify it cleanly.
                        final_kind = cls
                        if cls in ("system", "redist") and how in ("app_dir", "search_dir"):
                            final_kind = "redist" if cls == "redist" else "app"
                        mod = ResolvedModule(
                            name=dll,
                            kind=final_kind,
                            path=cpath,
                            arch=cpe.arch,
                            delay_only=imp.delay_load,
                            resolved_via=how,
                            pe=cpe,
                        )
                        pe_cache[dkey] = cpe
                        report.modules[dkey] = mod
                        if final_kind in ("app", "redist") and dkey not in visited:
                            visited.add(dkey)
                            queue.append((dkey, cpe))
                    elif mismatches:
                        m_path, m_arch = mismatches[0]
                        mod = ResolvedModule(
                            name=dll,
                            kind="arch_mismatch",
                            path=m_path,
                            arch=m_arch,
                            delay_only=imp.delay_load,
                        )
                        report.modules[dkey] = mod
                        report.issues.append(
                            AbiIssue(
                                severity="warning" if imp.delay_load else "error",
                                code="ARCH_MISMATCH",
                                message=f"{src_key} requires {dll} ({src_pe.arch}), but only {m_arch} was found at {m_path}",
                                source=src_key,
                                target=dll,
                            )
                        )
                    else:
                        mod = ResolvedModule(
                            name=dll,
                            kind="missing",
                            delay_only=imp.delay_load,
                        )
                        report.modules[dkey] = mod
                        sev = "warning" if (imp.delay_load or cls == "system") else "error"
                        report.issues.append(
                            AbiIssue(
                                severity=sev,
                                code="MISSING_DELAY_DLL" if imp.delay_load else "MISSING_DLL",
                                message=f"{src_key} imports missing {'delay-load ' if imp.delay_load else ''}DLL: {dll}",
                                source=src_key,
                                target=dll,
                            )
                        )
            else:
                if not imp.delay_load:
                    mod.delay_only = False

            if verify_symbols and mod.pe is not None:
                for sym in imp.symbols:
                    if not _check_symbol_export(
                        mod.pe, sym, None, apiset, all_search, use_path, use_system, pe_cache
                    ):
                        report.issues.append(
                            AbiIssue(
                                severity="warning" if imp.delay_load else "error",
                                code="MISSING_SYMBOL",
                                message=f"{src_key} imports {dll}!{sym}, which is not exported by {mod.path}",
                                source=src_key,
                                target=f"{dll}!{sym}",
                            )
                        )
                for ord_num in imp.ordinals:
                    if not _check_symbol_export(
                        mod.pe, None, ord_num, apiset, all_search, use_path, use_system, pe_cache
                    ):
                        report.issues.append(
                            AbiIssue(
                                severity="warning" if imp.delay_load else "error",
                                code="MISSING_ORDINAL",
                                message=f"{src_key} imports {dll}!#{ord_num}, which is not exported by {mod.path}",
                                source=src_key,
                                target=f"{dll}!#{ord_num}",
                            )
                        )

        # Warn on redistributable DLLs that only exist on PATH (not bundled in app dir)
        for dep in src_pe.manifest_deps:
            if dep.name.startswith("Microsoft.Windows.Common-Controls"):
                continue
            if dep.name.startswith("Microsoft.VC"):
                report.issues.append(
                    AbiIssue(
                        severity="warning",
                        code="SXS_MANIFEST_DEP",
                        message=f"{src_key} embedded manifest requires WinSxS assembly {dep.name} ({dep.version})",
                        source=src_key,
                        target=dep.name,
                    )
                )

    for m in report.modules.values():
        if m.kind == "redist" and m.resolved_via not in ("app_dir", "search_dir") and not m.delay_only:
            report.issues.append(
                AbiIssue(
                    severity="warning",
                    code="UNBUNDLED_REDIST",
                    message=f"{m.name} is loaded from {m.resolved_via} ({m.path}); target PCs without the redistributable may fail to start",
                    source=root_key,
                    target=m.name,
                )
            )
        if m.kind == "missing" and m.name.lower() in hard_required and any(
            i.target == m.name and i.code == "MISSING_DLL" for i in report.issues
        ):
            pass

    return report


def verify_binary(
    target_path: str,
    search_dirs: Sequence[str] = (),
    use_path: bool = True,
    use_system: bool = True,
) -> DependencyReport:
    return analyze_dependencies(
        target_path,
        search_dirs=search_dirs,
        use_path=use_path,
        use_system=use_system,
        verify_symbols=True,
    )
