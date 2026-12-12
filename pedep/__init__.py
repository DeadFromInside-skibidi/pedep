"""
pedep — Pure-Python Windows PE/DLL Analyzer, ABI Verifier & Portable Bundler
===========================================================================

Static ``ldd`` for Windows binaries that also resolves live ``api-ms-win-*``
API-Set contracts, verifies forwarded exports/ordinals, and builds a verified
portable bundle.
"""

__version__ = "0.2.0"

from .apiset import ApiSetResolver, classify_dll, parse_apiset_section
from .bundler import BundleResult, bundle_binary
from .inspector import detect_kind, inspect_target, render_tree, verify_target
from .pe import ExportSymbol, ImportEntry, PeError, PeFile, inspect_pe, parse_pe, parse_pe_bytes
from .resolver import AbiIssue, DependencyReport, ResolvedModule, analyze_dependencies, verify_binary

__all__ = [
    "__version__",
    "PeError",
    "PeFile",
    "ImportEntry",
    "ExportSymbol",
    "parse_pe",
    "parse_pe_bytes",
    "inspect_pe",
    "ApiSetResolver",
    "classify_dll",
    "parse_apiset_section",
    "DependencyReport",
    "ResolvedModule",
    "AbiIssue",
    "analyze_dependencies",
    "verify_binary",
    "BundleResult",
    "bundle_binary",
    "detect_kind",
    "inspect_target",
    "verify_target",
    "render_tree",
]
