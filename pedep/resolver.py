"""
pedep.resolver — Transitive DLL Dependency Graph & ABI Verifier
================================================================
Walks PE import & delay-load tables, resolves Windows API-Sets, locates
matching-architecture DLLs along the Windows search order, and verifies every
imported symbol and ordinal (including forwarded exports).

Lookup order per DLL (Windows ``LoadLibrary`` precedence, minus the
system-directory shortcut that would hide app-local DLLs):

1. directory of the target image
2. every ``-L`` search directory, in the order given
3. ``PATH`` entries (skipped with ``--no-path``)
4. ``SysWOW64`` (x86 targets only) and ``System32`` (skipped with ``--no-system``)

A candidate with the wrong machine type is remembered and reported as
``ARCH_MISMATCH`` when no matching-architecture DLL exists anywhere.
"""

from __future__ import annotations

import os
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Sequence, Set, Tuple

from .apiset import CRITICAL_SYSTEM_DLLS, ApiSetResolver, classify_dll
from .pe import PeError, PeFile, parse_pe

KIND_ORDER = ("root", "app", "redist", "api_set", "system", "arch_mismatch", "missing")


@dataclass
class ResolvedModule:
    name: str
    kind: str  # 'root' | 'app' | 'redist' | 'system' | 'api_set' | 'missing' | 'arch_mismatch'
    path: Optional[str] = None
    arch: str = ""
    delay_only: bool = False
    resolved_via: str = ""  # 'root', 'app_dir', 'search_dir', 'PATH', 'System32', 'apiset'
    api_hosts: List[str] = field(default_factory=list)
    pe: Optional[PeFile] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "path": self.path,
            "arch": self.arch,
            "delay_only": self.delay_only,
            "resolved_via": self.resolved_via,
            "api_hosts": list(self.api_hosts),
        }


@dataclass
class AbiIssue:
    severity: str  # 'error' | 'warning'
    code: str
    message: str
    source: str = ""
    target: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "source": self.source,
            "target": self.target,
        }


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

    @property
    def errors(self) -> List[AbiIssue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> List[AbiIssue]:
        return [i for i in self.issues if i.severity == "warning"]

    def modules_of(self, *kinds: str) -> List[ResolvedModule]:
        want = set(kinds)
        return sorted(
            (m for m in self.modules.values() if m.kind in want),
            key=lambda m: m.name.lower(),
        )

    def bundle_candidates(self, include_redist: bool = False) -> List[ResolvedModule]:
        want = {"app", "redist"} if include_redist else {"app"}
        return [m for m in self.modules_of(*want) if m.path is not None]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root": self.root.path,
            "arch": self.root.arch,
            "ok": self.ok,
            "apiset_source": self.apiset_source,
            "modules": {k: v.to_dict() for k, v in sorted(self.modules.items())},
            "edges": [{"from": s, "to": d, "delay": dl} for s, d, dl in self.edges],
            "issues": [i.to_dict() for i in self.issues],
        }


def _add_issue(report: DependencyReport, issue: AbiIssue) -> None:
    """Append an issue unless an identical (code, target, source) one already exists."""
    for existing in report.issues:
        if (existing.code, existing.target, existing.source) == (issue.code, issue.target, issue.source):
            if issue.severity == "error":
                existing.severity = "error"
            return
    report.issues.append(issue)


def _system_dirs_for_machine(machine: int) -> List[str]:
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    dirs: List[str] = []
    if machine == 0x014C:  # x86 target: 32-bit DLLs live in SysWOW64 on 64-bit Windows
        wow = os.path.join(sys_root, "SysWOW64")
        if os.path.isdir(wow):
            dirs.append(wow)
    sys32 = os.path.join(sys_root, "System32")
    if os.path.isdir(sys32):
        dirs.append(sys32)
    return dirs


def _list_dir(folder: str, cache: Dict[str, List[str]]) -> List[str]:
    if folder not in cache:
        try:
            cache[folder] = os.listdir(folder)
        except OSError:
            cache[folder] = []
    return cache[folder]


def _search_candidates(
    dll_name: str,
    machine: int,
    search_dirs: Sequence[str],
    use_path: bool,
    use_system: bool,
    cache: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[Tuple[str, PeFile, str]], List[Tuple[str, str]]]:
    """
    Search for *dll_name* matching *machine*.
    Returns ``((path, PeFile, how), mismatched_candidates[(path, arch)])``.
    """
    cache = cache if cache is not None else {}
    pe_cache: Dict[str, PeFile] = cache.setdefault("pe", {})
    listing: Dict[str, List[str]] = cache.setdefault("listing", {})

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
    low = dll_name.lower()
    for folder, label in locs:
        cand = os.path.join(folder, dll_name)
        if not os.path.isfile(cand):
            # Windows is case-insensitive; Linux/macOS hosts are not.
            cand = ""
            for entry in _list_dir(folder, listing):
                if entry.lower() == low:
                    full = os.path.join(folder, entry)
                    if os.path.isfile(full):
                        cand = full
                    break
        if not cand:
            continue
        try:
            pe = pe_cache.get(cand)
            if pe is None:
                pe = parse_pe(cand)
                pe_cache[cand] = pe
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
    cache: Optional[Dict[str, Any]] = None,
    depth: int = 0,
) -> Tuple[bool, str]:
    """Verify *symbol* / *ordinal* exists on *pe*, following forwarded exports.

    Returns ``(found, reason)`` where *reason* is empty on success or names the
    export/forwarder that could not be resolved.
    """
    if depth > 12:
        return True, ""
    exp = pe.export_by_name.get(symbol) if symbol is not None else pe.export_by_ordinal.get(ordinal or -1)
    label = symbol if symbol is not None else f"#{ordinal}"
    if exp is None:
        return False, f"{pe.path} has no export {label}"
    if not exp.forwarder or "." not in exp.forwarder:
        return True, ""
    fwd_dll, fwd_sym = exp.forwarder.split(".", 1)
    if not fwd_dll.lower().endswith(".dll"):
        fwd_dll += ".dll"
    targets = apiset.resolve(fwd_dll) if apiset.is_virtual(fwd_dll) else [fwd_dll]
    if not targets:
        return True, ""  # cannot resolve the forwarder target host; not an error
    for tgt in targets:
        key = tgt.lower()
        if key not in pe_cache:
            hit, _ = _search_candidates(
                tgt, pe.machine, search_dirs, use_path=use_path, use_system=use_system, cache=cache
            )
            pe_cache[key] = hit[1] if hit else None
        tpe = pe_cache[key]
        if tpe is None:
            # Host DLL absent (e.g. analysing off-Windows): cannot disprove it.
            return True, ""
        if fwd_sym.startswith("#") and fwd_sym[1:].isdigit():
            ok, _ = _check_symbol_export(
                tpe, None, int(fwd_sym[1:]), apiset, search_dirs, use_path, use_system, pe_cache, cache, depth + 1
            )
        else:
            ok, _ = _check_symbol_export(
                tpe, fwd_sym, None, apiset, search_dirs, use_path, use_system, pe_cache, cache, depth + 1
            )
        if ok:
            return True, ""
    return False, f"{exp.forwarder} does not resolve ({label} not exported by {fwd_dll})"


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
    cache: Dict[str, Any] = {}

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
    queue: Deque[Tuple[str, PeFile]] = deque([(root_key, root)])
    visited: Set[str] = {root_key}
    edge_seen: Set[Tuple[str, str, bool]] = set()
    hard_required: Set[str] = set()

    def resolve_module(dll: str, src_key: str, src_pe: PeFile, imp) -> ResolvedModule:
        dkey = dll.lower()
        cls = classify_dll(dll, apiset)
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
            if hosts:
                hit, _ = _search_candidates(
                    hosts[0], src_pe.machine, all_search, use_path=use_path, use_system=use_system, cache=cache
                )
                if hit:
                    mod.path = hit[0]
                    mod.pe = hit[1]
                    pe_cache[hosts[0].lower()] = hit[1]
            elif not imp.delay_load:
                _add_issue(
                    report,
                    AbiIssue(
                        severity="warning",
                        code="UNRESOLVED_APISET",
                        message=(
                            f"{src_key} imports API-Set contract {dll}, but neither the live "
                            f"apisetschema.dll nor the built-in table maps it to a host DLL"
                        ),
                        source=src_key,
                        target=dll,
                    ),
                )
            return mod

        hit, mismatches = _search_candidates(
            dll, src_pe.machine, all_search, use_path=use_path, use_system=use_system, cache=cache
        )
        if hit is not None:
            cpath, cpe, how = hit
            final_kind = cls
            # App-local *redistributable* DLLs (VCRUNTIME140.dll, libstdc++-6.dll, …)
            # are the correct way to ship them, so only system DLLs are suspicious.
            if cls == "system" and how in ("app_dir", "search_dir"):
                app_local = dll.lower() in CRITICAL_SYSTEM_DLLS
                final_kind = "system" if app_local else "app"
                _add_issue(
                    report,
                    AbiIssue(
                        severity="warning",
                        code="SYSTEM_DLL_APP_LOCAL",
                        message=(
                            f"{cpath} ships an app-local copy of the Windows system DLL {dll}; "
                            "Windows may load its own System32 copy instead (KnownDLLs)"
                        ),
                        source=src_key,
                        target=dll,
                    ),
                )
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
            if final_kind in ("app", "redist") and dkey not in visited:
                visited.add(dkey)
                queue.append((dkey, cpe))
            return mod

        if mismatches:
            m_path, m_arch = mismatches[0]
            _add_issue(
                report,
                AbiIssue(
                    severity="warning" if imp.delay_load else "error",
                    code="ARCH_MISMATCH",
                    message=f"{src_key} requires {dll} ({src_pe.arch}), but only {m_arch} was found at {m_path}",
                    source=src_key,
                    target=dll,
                ),
            )
            return ResolvedModule(
                name=dll,
                kind="arch_mismatch",
                path=m_path,
                arch=m_arch,
                delay_only=imp.delay_load,
            )

        sev = "warning" if (imp.delay_load or cls == "system") else "error"
        _add_issue(
            report,
            AbiIssue(
                severity=sev,
                code="MISSING_DELAY_DLL" if imp.delay_load else "MISSING_DLL",
                message=f"{src_key} imports missing {'delay-load ' if imp.delay_load else ''}DLL: {dll}",
                source=src_key,
                target=dll,
            ),
        )
        return ResolvedModule(name=dll, kind="missing", delay_only=imp.delay_load)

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

            mod = report.modules.get(dkey)
            if mod is None:
                mod = resolve_module(dll, src_key, src_pe, imp)
                report.modules[dkey] = mod
            elif not imp.delay_load and mod.delay_only:
                mod.delay_only = False

            if not verify_symbols or mod.pe is None:
                continue
            for sym in imp.symbols:
                ok, reason = _check_symbol_export(
                    mod.pe, sym, None, apiset, all_search, use_path, use_system, pe_cache, cache
                )
                if not ok:
                    _add_issue(
                        report,
                        AbiIssue(
                            severity="warning" if imp.delay_load else "error",
                            code="MISSING_SYMBOL",
                            message=f"{src_key} imports {dll}!{sym}, which is not exported by {mod.path} ({reason})",
                            source=src_key,
                            target=f"{dll}!{sym}",
                        ),
                    )
            for ord_num in imp.ordinals:
                ok, reason = _check_symbol_export(
                    mod.pe, None, ord_num, apiset, all_search, use_path, use_system, pe_cache, cache
                )
                if not ok:
                    _add_issue(
                        report,
                        AbiIssue(
                            severity="warning" if imp.delay_load else "error",
                            code="MISSING_ORDINAL",
                            message=f"{src_key} imports {dll}!#{ord_num}, which is not exported by {mod.path}",
                            source=src_key,
                            target=f"{dll}!#{ord_num}",
                        ),
                    )

        for dep in src_pe.manifest_deps:
            if dep.name.startswith("Microsoft.Windows.Common-Controls"):
                continue
            if dep.name.startswith("Microsoft.VC"):
                _add_issue(
                    report,
                    AbiIssue(
                        severity="warning",
                        code="SXS_MANIFEST_DEP",
                        message=f"{src_key} embedded manifest requires WinSxS assembly {dep.name} ({dep.version})",
                        source=src_key,
                        target=dep.name,
                    ),
                )

    # A DLL first seen through a delay-load import is only a warning; if another
    # module imports it normally the missing DLL is a hard startup failure.
    for issue in report.issues:
        if issue.code == "MISSING_DELAY_DLL" and issue.target.lower() in hard_required:
            issue.code = "MISSING_DLL"
            issue.severity = "error"
            issue.message = issue.message.replace(" missing delay-load DLL:", " missing DLL:")
        elif issue.code == "MISSING_DLL" and issue.target.lower() in hard_required:
            issue.severity = "error"

    # One issue per (code, target): N modules importing the same broken DLL is
    # one problem for the user, not N, and any hard import makes it an error.
    merged: Dict[Tuple[str, str], AbiIssue] = {}
    for issue in report.issues:
        key = (issue.code, issue.target)
        prev = merged.get(key)
        if prev is None:
            merged[key] = issue
            continue
        if issue.severity == "error":
            prev.severity = "error"
        if issue.source and issue.source not in prev.source.split(", "):
            prev.source = f"{prev.source}, {issue.source}" if prev.source else issue.source
    report.issues = list(merged.values())

    for m in report.modules.values():
        if m.kind == "redist" and m.resolved_via not in ("app_dir", "search_dir") and not m.delay_only:
            _add_issue(
                report,
                AbiIssue(
                    severity="warning",
                    code="UNBUNDLED_REDIST",
                    message=(
                        f"{m.name} is loaded from {m.resolved_via} ({m.path}); "
                        "target PCs without the redistributable may fail to start"
                    ),
                    source=root_key,
                    target=m.name,
                ),
            )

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
