# Changelog

## 0.1.0

Initial public open-source release.

### Added
- Pure-Python PE32 / PE32+ parser (`pedep.pe`) covering DOS/COFF/Optional headers, sections, `.NET/CLR` headers, normal & delay-load imports, exports, forwarded exports, and embedded `RT_MANIFEST` XML dependencies.
- Live Windows API-Set resolver (`pedep.apiset`) supporting `.apiset` v2, v4, and v6 schemas from `apisetschema.dll`, plus cross-platform fallback mappings for Linux/macOS analysis.
- Transitive dependency resolver & ABI verifier (`pedep.resolver`) detecting missing DLLs, `x86`/`x64`/`ARM64` mismatches, missing function names/ordinals across forwarder chains, and unbundled MSVC/MinGW redistributables.
- Portable app bundler (`pedep.bundler`) copying non-OS DLLs alongside binaries, excluding Windows system DLLs, optionally emitting `.zip` archives, and re-verifying in isolated mode (`--no-path`).
- CLI entrypoint `pedep` (`inspect`, `verify`, `bundle`, `graph`, `apiset`) and CI/unit test suite (`tests/test_pedep.py`).
