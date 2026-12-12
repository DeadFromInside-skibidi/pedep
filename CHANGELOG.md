# Changelog

## 0.2.0

Correctness, safety and inspection pass. Behaviour changes are listed first.

### Changed
- `bundle` now **refuses to write a bundle** whose isolated verification fails (missing DLL, arch mismatch, missing export) and prints the reasons — a bundle that cannot start on a clean machine is not a release artifact. Use `--force` (API: `allow_issues=True`) to bundle anyway; the result then reports `ok == False` with `problems`.
- `verify` accepts multiple targets, exits `1` if any target fails, and offers `--json`.
- Bundles are **reproducible**: ZIP entries are sorted with a fixed timestamp, so two bundles of the same input are byte-identical (covered by a test).
- Bundles are **read back**: every copied file is SHA-256 compared with its source, and the ZIP is re-opened, CRC-checked and hashed entry by entry. A mismatch is reported as a problem instead of shipping silently.
- `VCRUNTIME140.dll`-style app-local redistributables are no longer misreported as Windows system DLLs; only real system DLLs get the new `SYSTEM_DLL_APP_LOCAL` warning, and KnownDLLs (`kernel32`, `ntdll`, `ucrtbase`, …) are never bundled even when a copy sits next to the app.
- `graph` gained `--tree` (indented tree) and now honours `--no-path`.
- CLI errors are printed as `ERROR: …` with exit code `1`; a missing file names the file.

### Fixed
- **Import parsing ignored `SizeOfImportDirectory`**: the descriptor loop condition was always true (`idx * 20 + 20 <= max(size, …)`), so trailing bytes in `.rdata` could be read as import descriptors. The loop now stops at the declared size (and falls back to the zero terminator only when the size field is 0).
- **`rva_to_offset` could map the zero-filled tail of a section onto the next section's bytes.** It now returns `None` when `rva - VirtualAddress >= SizeOfRawData`, and checks headers before sections.
- **Truncated images were parsed silently**: a section whose `PointerToRawData + SizeOfRawData` runs past EOF, a short optional header, or a missing section table now raises `PeError` naming the offset and the file length instead of `struct.error`/`IndexError` or a short kernel/export table.
- `.NET`/CLR detection, `SizeOfImage`, `CheckSum`, `is_exe` and `kind` (`exe`/`dll`/`driver`) are parsed and reported.
- **Manifest resource walk** now validates every directory entry and offset, collects all `RT_MANIFEST` leaves, and prefers `CREATEPROCESS_MANIFEST_RESOURCE_ID` (1) over the DLL isolation id (2) instead of taking whichever leaf came first. UTF-16LE (BOM and non-BOM) manifests decode correctly.
- **API-Set schema**: alias value entries (`Flags & 1`) are followed to the alias contract instead of being reported as a host DLL with a garbage name; string fields are validated (range, UTF-16, printable) so a corrupt schema yields fewer contracts, never junk names; `ApiSetResolver.warnings`/`schema_version` now report why a schema failed to load, and the family fallback table covers core/security/service/shell/appmodel/gdi/power/mm contracts.
- `msvcp_win.dll` (a Windows component) is no longer classified as a bundleable redistributable — system classification now wins over redist prefixes.
- **Duplicate diagnostics collapsed**: N DLLs importing the same missing DLL produce one issue, and a DLL first seen through a delay-load import is escalated to a hard error when another module imports it normally.
- Symbol/forwarder failures now name the forwarder chain that did not resolve instead of only the importing module.

### Added
- `pedep inspect --json` and `inspect_pe()` summaries.
- `pedep apiset --list [--json]` to dump every contract in the live schema.
- `pedep bundle --extra PATH` to ship extra files/folders (e.g. a `plugins/` tree) and `--no-system`.
- `pedep.inspector`: `detect_kind()`, `inspect_target()`, `verify_target()` and `render_tree()` — one API for CLI, GUI and CI.
- `pedep gui` / `pedep-gui`: Tkinter desktop app (Inspect, Verify, Bundle, API-Set tabs) that runs work on a worker thread.
- Tests grew from 3 to 19: truncated images, RVA mapping, import-directory bounds, UTF-16 manifest, API-Set aliases and corrupt schemas, classifier precedence, issue de-duplication and delay→hard escalation, report JSON/tree, reproducible ZIP, `--force`, inspector kinds, CLI JSON/exit codes.

### Notes
- Dynamic `LoadLibrary("plugin.dll")` strings and COM/registration-free activation are still out of scope (static import tables only).
- The `.apiset` v4 entry layout follows the same field order as v6; it is exercised only through synthetic sections here, so treat v4 as best-effort.

## 0.1.0

Initial public open-source release.

### Added
- Pure-Python PE32 / PE32+ parser (`pedep.pe`) covering DOS/COFF/Optional headers, sections, `.NET/CLR` headers, normal & delay-load imports, exports, forwarded exports, and embedded `RT_MANIFEST` XML dependencies.
- Live Windows API-Set resolver (`pedep.apiset`) supporting `.apiset` v2, v4, and v6 schemas from `apisetschema.dll`, plus cross-platform fallback mappings for Linux/macOS analysis.
- Transitive dependency resolver & ABI verifier (`pedep.resolver`) detecting missing DLLs, `x86`/`x64`/`ARM64` mismatches, missing function names/ordinals across forwarder chains, and unbundled MSVC/MinGW redistributables.
- Portable app bundler (`pedep.bundler`) copying non-OS DLLs alongside binaries, excluding Windows system DLLs, optionally emitting `.zip` archives, and re-verifying in isolated mode (`--no-path`).
- CLI entrypoint `pedep` (`inspect`, `verify`, `bundle`, `graph`, `apiset`) and CI/unit test suite (`tests/test_pedep.py`).
