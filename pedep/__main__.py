"""
pedep.__main__ — Command-Line Interface
=======================================
    pedep inspect app.exe [--json]        PE headers, imports, exports & manifest
    pedep verify app.exe [-L dir]         transitive DLLs, archs & exports (exit 1 on error)
    pedep bundle app.exe -o dist/         copy required non-OS DLLs & verify the bundle
    pedep graph app.exe [--json|--tree]   print dependency edges or tree
    pedep apiset api-ms-win-... [--list]  resolve a Windows API-Set contract
    pedep gui                             open the desktop GUI
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence

from . import __version__
from .apiset import ApiSetResolver
from .bundler import bundle_binary
from .inspector import inspect_target, render_tree, verify_target
from .pe import PeError
from .resolver import analyze_dependencies, verify_binary

ERROR_PREFIX = "ERROR: "


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, default=str))


# --------------------------------------------------------------------------
# inspect
# --------------------------------------------------------------------------
def _cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_target(args.binary)
    if args.json:
        _print_json(info)
        return 0
    print(f"File:       {info['path']}")
    print(f"Type:       {info['kind'].upper()} ({info['arch']}, {info['format']})")
    print(f"Subsystem:  {info['subsystem']}")
    print(f"ImageBase:  0x{info['image_base']:X}, EntryPoint RVA: 0x{info['entry_point_rva']:X}")
    print(f"File size:  {info['file_size']} bytes, image size: {info['size_of_image']} bytes")
    print(f".NET/CLR:   {'yes' if info['is_dotnet'] else 'no'}")
    print(f"Sections:   {', '.join(s['name'] for s in info['sections'])}")
    print(f"Imports ({len(info['imports'])}):")
    for imp in info["imports"]:
        tag = " [delay]" if imp["delay_load"] else ""
        print(f"  {imp['dll']:<34} {len(imp['symbols'])} names, {len(imp['ordinals'])} ordinals{tag}")
    print(f"Exports:    {info['export_count']} ({info['forwarder_count']} forwarded)")
    if info["manifest"]["dependencies"]:
        print(f"Manifest dependencies (resource id {info['manifest']['id']}):")
        for d in info["manifest"]["dependencies"]:
            print(f"  {d['name']} ({d['version']} {d['architecture']})")
    if "apiset" in info:
        print(f"API-Set:    {info['apiset']['contracts']} contract(s)")
    return 0


# --------------------------------------------------------------------------
# verify
# --------------------------------------------------------------------------
def _cmd_verify(args: argparse.Namespace) -> int:
    results: List[Dict[str, Any]] = []
    reports = []
    for target in args.binaries:
        res = verify_target(
            target,
            search_dirs=args.search_dir,
            use_path=not args.no_path,
            use_system=not args.no_system,
        )
        reports.append(res)
        results.append({k: v for k, v in res.items() if k != "report"})

    if args.json:
        _print_json(results if len(results) > 1 else results[0])
        return 0 if all(r["ok"] for r in results) else 1

    for res in reports:
        report = res["report"]
        print(f"Target: {report.root.path} ({report.root.arch})")
        print(f"API-Set schema: {report.apiset_source}")
        for mod in sorted(report.modules.values(), key=lambda m: (m.kind, m.name.lower())):
            if mod.kind == "root":
                continue
            loc = mod.path or (", ".join(mod.api_hosts) if mod.api_hosts else "not found")
            print(f"  [{mod.kind:<13}] {mod.name:<34} -> {loc}")
        if report.issues:
            print("\nDiagnostics:")
            for iss in report.issues:
                sym = "x" if iss.severity == "error" else "!"
                print(f"  {sym} [{iss.code}] {iss.message}")
        else:
            print("\nOK: all DLL dependencies, architectures and exported symbols verified")
        print()
    return 0 if all(r["ok"] for r in results) else 1


# --------------------------------------------------------------------------
# bundle
# --------------------------------------------------------------------------
def _cmd_bundle(args: argparse.Namespace) -> int:
    res = bundle_binary(
        args.binary,
        output_dir=args.output,
        search_dirs=args.search_dir,
        include_redist=not args.no_redist,
        use_path=not args.no_path,
        use_system=not args.no_system,
        zip_output=args.zip,
        extra_files=args.extra or (),
        allow_issues=args.force,
    )
    if args.json:
        _print_json(res.to_dict())
        return 0 if res.ok else 1

    print(f"Bundled {len(res.copied_files)} file(s) -> {res.output_dir}")
    for p in res.copied_files:
        print(f"  + {os.path.relpath(p, res.output_dir)}")
    if res.zip_path:
        print(f"  Archive: {res.zip_path} (read back and CRC-checked)")
    if res.skipped_files:
        print(f"  Skipped {len(res.skipped_files)} OS/API-Set DLL(s) (never bundle these)")
    if res.verify_report and not res.verify_report.ok:
        for iss in res.verify_report.errors:
            print(f"  x {iss.message}", file=sys.stderr)
    elif res.verify_report:
        print("OK: isolated bundle verification passed (no host PATH needed)")
    for problem in res.problems:
        print(f"  x {problem}", file=sys.stderr)
    return 0 if res.ok else 1


# --------------------------------------------------------------------------
# graph
# --------------------------------------------------------------------------
def _cmd_graph(args: argparse.Namespace) -> int:
    rep = analyze_dependencies(
        args.binary,
        search_dirs=args.search_dir,
        use_path=not args.no_path,
        verify_symbols=False,
    )
    if args.json:
        _print_json(rep.to_dict())
        return 0
    if args.tree:
        for line in render_tree(rep):
            print(line)
        return 0
    for s, d, dl in rep.edges:
        m = rep.modules[d]
        tag = " (delay)" if dl else ""
        print(f"{s} -> {d} [{m.kind}]{tag}")
    return 0


# --------------------------------------------------------------------------
# apiset
# --------------------------------------------------------------------------
def _cmd_apiset(args: argparse.Namespace) -> int:
    resolver = ApiSetResolver()
    if args.list:
        if args.json:
            _print_json({"source": resolver.source, "contracts": resolver.contracts()})
            return 0
        print(f"Schema source: {resolver.source}")
        for name in resolver.contracts():
            print(f"  {name:<52} -> {', '.join(resolver.mapping[name])}")
        return 0
    hosts = resolver.resolve(args.dll) if args.dll else []
    if args.json:
        _print_json({
            "source": resolver.source,
            "schema_version": resolver.schema_version,
            "dll": args.dll,
            "hosts": hosts,
            "warnings": resolver.warnings,
        })
        return 0 if hosts else 1
    print(f"Schema source: {resolver.source}")
    for warning in resolver.warnings:
        print(f"  ! {warning}")
    if hosts:
        print(f"{args.dll} -> {', '.join(hosts)}")
        return 0
    print(f"No mapping found for {args.dll}")
    return 1


# --------------------------------------------------------------------------
# gui
# --------------------------------------------------------------------------
def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    launch_gui()
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------
def _add_search_args(p: argparse.ArgumentParser, system: bool = True) -> None:
    p.add_argument("-L", "--search-dir", action="append", default=[], metavar="DIR",
                   help="extra DLL search directory (repeatable)")
    p.add_argument("--no-path", action="store_true", help="ignore PATH during DLL lookup")
    if system:
        p.add_argument("--no-system", action="store_true", help="ignore Windows System32/SysWOW64")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pedep",
        description="Pure-Python Windows PE/DLL analyzer, ABI verifier & portable bundler",
        epilog="Exit codes: 0 = healthy, 1 = problem found or error.",
    )
    parser.add_argument("--version", action="version", version=f"pedep {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="inspect PE headers, imports, exports & manifest")
    p_ins.add_argument("binary")
    p_ins.add_argument("--json", action="store_true", help="emit JSON")
    p_ins.set_defaults(func=_cmd_inspect)

    p_ver = sub.add_parser("verify", help="verify transitive DLLs, architectures & symbol exports")
    p_ver.add_argument("binaries", nargs="+", metavar="binary")
    _add_search_args(p_ver)
    p_ver.add_argument("--json", action="store_true", help="emit JSON")
    p_ver.set_defaults(func=_cmd_verify)

    p_bun = sub.add_parser("bundle", help="bundle non-OS DLLs alongside binary into a portable directory")
    p_bun.add_argument("binary")
    p_bun.add_argument("-o", "--output", required=True, help="output directory")
    _add_search_args(p_bun)
    p_bun.add_argument("--no-redist", action="store_true", help="do not bundle vcruntime/msvcp/MinGW DLLs")
    p_bun.add_argument("--zip", metavar="PATH", help="also create a portable .zip archive")
    p_bun.add_argument("--extra", action="append", metavar="PATH",
                       help="extra file or directory to ship (repeatable)")
    p_bun.add_argument("--force", action="store_true",
                       help="bundle even when verification reports an error")
    p_bun.add_argument("--json", action="store_true", help="emit JSON")
    p_bun.set_defaults(func=_cmd_bundle)

    p_grp = sub.add_parser("graph", help="print DLL dependency edges or tree")
    p_grp.add_argument("binary")
    _add_search_args(p_grp, system=False)
    p_grp.add_argument("--tree", action="store_true", help="print an indented tree instead of edges")
    p_grp.add_argument("--json", action="store_true", help="emit JSON")
    p_grp.set_defaults(func=_cmd_graph)

    p_api = sub.add_parser("apiset", help="resolve a Windows api-ms-win-* contract")
    p_api.add_argument("dll", nargs="?", help="contract name, e.g. api-ms-win-crt-runtime-l1-1-0.dll")
    p_api.add_argument("--list", action="store_true", help="list every contract in the live schema")
    p_api.add_argument("--json", action="store_true", help="emit JSON")
    p_api.set_defaults(func=_cmd_apiset)

    p_gui = sub.add_parser("gui", help="open the desktop GUI")
    p_gui.set_defaults(func=_cmd_gui)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    _utf8_console()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "apiset" and not args.dll and not args.list:
        parser.error("apiset needs a contract name or --list")
    try:
        rc = args.func(args)
    except FileNotFoundError as exc:
        print(f"{ERROR_PREFIX}file not found: {exc.filename or exc}", file=sys.stderr)
        return 1
    except (OSError, PeError, RuntimeError, ValueError) as exc:
        print(f"{ERROR_PREFIX}{exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 130
    return rc


if __name__ == "__main__":
    sys.exit(main())
