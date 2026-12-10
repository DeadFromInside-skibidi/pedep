"""
pedep.__main__ — Command-Line Interface
=======================================
    pedep inspect app.exe             show PE headers, imports, exports & manifest
    pedep verify app.exe              check transitive DLLs, archs & exports (exit 1 on error)
    pedep bundle app.exe -o dist/     copy required non-OS DLLs & verify standalone bundle
    pedep graph app.exe [--json]      print dependency tree
    pedep apiset api-ms-win-...       resolve Windows API-Set contract to host DLLs
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from . import __version__
from .apiset import ApiSetResolver
from .bundler import bundle_binary
from .pe import PeError, parse_pe
from .resolver import analyze_dependencies, verify_binary


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def _cmd_inspect(args: argparse.Namespace) -> int:
    pe = parse_pe(args.binary)
    print(f"File:       {pe.path}")
    print(f"Type:       {'DLL' if pe.is_dll else 'EXE'} ({pe.arch}, {'PE32+' if pe.is_64bit else 'PE32'})")
    print(f"Subsystem:  {pe.subsystem_name}")
    print(f"ImageBase:  0x{pe.image_base:X}, EntryPoint RVA: 0x{pe.entry_point_rva:X}")
    print(f".NET/CLR:   {'yes' if pe.is_dotnet else 'no'}")
    print(f"Sections:   {', '.join(s.name for s in pe.sections)}")
    print(f"Imports ({len(pe.imports)}):")
    for imp in pe.imports:
        tag = " [delay]" if imp.delay_load else ""
        print(f"  {imp.dll_name:<34} {len(imp.symbols)} names, {len(imp.ordinals)} ordinals{tag}")
    print(f"Exports:    {len(pe.exports)}")
    if pe.manifest_deps:
        print("Manifest dependencies:")
        for d in pe.manifest_deps:
            print(f"  {d.name} ({d.version} {d.architecture})")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    rep = verify_binary(
        args.binary,
        search_dirs=args.search_dir,
        use_path=not args.no_path,
        use_system=not args.no_system,
    )
    print(f"Target: {rep.root.path} ({rep.root.arch})")
    print(f"API-Set schema: {rep.apiset_source}")
    for mod in sorted(rep.modules.values(), key=lambda m: (m.kind, m.name.lower())):
        if mod.kind == "root":
            continue
        loc = mod.path or (", ".join(mod.api_hosts) if mod.api_hosts else "not found")
        print(f"  [{mod.kind:<13}] {mod.name:<34} -> {loc}")
    if rep.issues:
        print("\nDiagnostics:")
        for iss in rep.issues:
            sym = "✗" if iss.severity == "error" else "⚠"
            print(f"  {sym} [{iss.code}] {iss.message}")
    else:
        print("\n✓ All DLL dependencies, architectures, and exported symbols verified")
    return 0 if rep.ok else 1


def _cmd_bundle(args: argparse.Namespace) -> int:
    res = bundle_binary(
        args.binary,
        output_dir=args.output,
        search_dirs=args.search_dir,
        include_redist=not args.no_redist,
        use_path=not args.no_path,
        zip_output=args.zip,
    )
    print(f"✓ Bundled {len(res.copied_files)} file(s) -> {res.output_dir}")
    for p in res.copied_files:
        print(f"  + {os.path.basename(p)}")
    if res.zip_path:
        print(f"  Archive: {res.zip_path}")
    if res.verify_report and not res.verify_report.ok:
        for iss in res.verify_report.issues:
            print(f"  ✗ {iss.message}", file=sys.stderr)
        return 1
    print("✓ Isolated bundle verification passed (no host PATH needed)")
    return 0


def _cmd_graph(args: argparse.Namespace) -> int:
    rep = analyze_dependencies(
        args.binary,
        search_dirs=args.search_dir,
        use_path=not args.no_path,
        verify_symbols=False,
    )
    if args.json:
        payload = {
            "root": rep.root.path,
            "arch": rep.root.arch,
            "modules": {
                k: {
                    "name": v.name,
                    "kind": v.kind,
                    "arch": v.arch,
                    "path": v.path,
                    "resolved_via": v.resolved_via,
                    "api_hosts": v.api_hosts,
                }
                for k, v in rep.modules.items()
            },
            "edges": [{"from": s, "to": d, "delay": dl} for s, d, dl in rep.edges],
        }
        print(json.dumps(payload, indent=2))
        return 0
    for s, d, dl in rep.edges:
        m = rep.modules[d]
        tag = " (delay)" if dl else ""
        print(f"{s} -> {d} [{m.kind}]{tag}")
    return 0


def _cmd_apiset(args: argparse.Namespace) -> int:
    resolver = ApiSetResolver()
    print(f"Schema source: {resolver.source}")
    hosts = resolver.resolve(args.dll)
    if hosts:
        print(f"{args.dll} -> {', '.join(hosts)}")
        return 0
    print(f"No mapping found for {args.dll}")
    return 1


def main(argv: List[str] | None = None) -> None:
    _utf8_console()
    parser = argparse.ArgumentParser(prog="pedep", description="Pure-Python Windows PE/DLL analyzer, ABI verifier & portable bundler")
    parser.add_argument("--version", action="version", version=f"pedep {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="inspect PE headers, imports, exports & manifest")
    p_ins.add_argument("binary")
    p_ins.set_defaults(func=_cmd_inspect)

    p_ver = sub.add_parser("verify", help="verify transitive DLLs, architectures & symbol exports")
    p_ver.add_argument("binary")
    p_ver.add_argument("-L", "--search-dir", action="append", default=[], help="extra DLL search directory")
    p_ver.add_argument("--no-path", action="store_true", help="ignore PATH during DLL lookup")
    p_ver.add_argument("--no-system", action="store_true", help="ignore Windows System32/SysWOW64")
    p_ver.set_defaults(func=_cmd_verify)

    p_bun = sub.add_parser("bundle", help="bundle non-OS DLLs alongside binary into a portable directory")
    p_bun.add_argument("binary")
    p_bun.add_argument("-o", "--output", required=True, help="output directory")
    p_bun.add_argument("-L", "--search-dir", action="append", default=[], help="extra DLL search directory")
    p_bun.add_argument("--no-redist", action="store_true", help="do not bundle vcruntime/msvcp/MinGW DLLs")
    p_bun.add_argument("--no-path", action="store_true", help="ignore PATH when searching DLLs")
    p_bun.add_argument("--zip", metavar="PATH", help="also create a portable .zip archive")
    p_bun.set_defaults(func=_cmd_bundle)

    p_grp = sub.add_parser("graph", help="print DLL dependency edges")
    p_grp.add_argument("binary")
    p_grp.add_argument("-L", "--search-dir", action="append", default=[], help="extra DLL search directory")
    p_grp.add_argument("--no-path", action="store_true")
    p_grp.add_argument("--json", action="store_true", help="emit JSON")
    p_grp.set_defaults(func=_cmd_graph)

    p_api = sub.add_parser("apiset", help="resolve a Windows api-ms-win-* contract")
    p_api.add_argument("dll")
    p_api.set_defaults(func=_cmd_apiset)

    args = parser.parse_args(argv)
    try:
        rc = args.func(args)
    except (OSError, PeError, RuntimeError) as exc:
        print(f"✗ {exc}", file=sys.stderr)
        sys.exit(1)
    sys.exit(rc)


if __name__ == "__main__":
    main()
