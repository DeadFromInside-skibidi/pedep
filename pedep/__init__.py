"""
pedep — Pure-Python Windows PE/DLL Analyzer, ABI Verifier & Portable Bundler
===========================================================================
"""

__version__ = "0.1.0"

from .pe import PeError, PeFile, parse_pe
from .resolver import DependencyReport, analyze_dependencies, verify_binary
from .bundler import BundleResult, bundle_binary

__all__ = [
    "PeError",
    "PeFile",
    "parse_pe",
    "DependencyReport",
    "analyze_dependencies",
    "verify_binary",
    "BundleResult",
    "bundle_binary",
]
