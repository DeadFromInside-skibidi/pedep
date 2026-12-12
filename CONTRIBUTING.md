# Contributing to PEDep

Thanks for helping improve **PEDep**! Every change should keep static PE/DLL dependency verification fast, accurate, deterministic, and pure-Python stdlib.

---

## Local Development Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/pedep
cd pedep
python -m venv .venv
.venv\Scripts\activate
pip install -e .
python -m unittest discover -s tests -v
```

The test suite runs completely offline using synthetic PE32/PE32+ images and, on Windows hosts, also inspects host binaries (`sys.executable` and native `.pyd` extensions).

---

## CLI Smoke Check

```powershell
pedep inspect path\to\binary.exe
pedep verify path\to\binary.exe
pedep apiset api-ms-win-crt-runtime-l1-1-0.dll
pedep bundle path\to\binary.exe -o dist_test
```

---

## Codebase Map

| Module | Responsibility |
|---|---|
| `pedep/pe.py` | Pure-Python PE32/PE32+ header, section, IAT, delay-load, EAT, forwarder & `RT_MANIFEST` parser |
| `pedep/apiset.py` | Windows `apisetschema.dll` (`.apiset` v2/v4/v6) parser, cross-OS fallback table & OS/redist classifier |
| `pedep/resolver.py` | BFS transitive DLL closure, Windows DLL search order & exported symbol/ordinal verifier |
| `pedep/bundler.py` | Isolated portable bundle directory & reproducible `.zip` builder with post-bundle `--no-path` verification and byte-level read-back |
| `pedep/inspector.py` | `detect_kind`, `inspect_target`, `verify_target`, `render_tree` shared by CLI, GUI and CI |
| `pedep/gui.py` | Tkinter desktop app (Inspect / Verify / Bundle / API-Set) |
| `pedep/__main__.py` | `pedep` CLI (`inspect`, `verify`, `bundle`, `graph`, `apiset`, `gui`) |

---

## Guidelines

- **Zero runtime dependencies:** Keep `pedep` purely on Python 3.10+ standard library modules (Tkinter ships with CPython).
- **Add tests:** Any bug fix in PE/API-Set parsing or ABI resolution should include a synthetic PE test case in `tests/test_pedep.py`.
- **Bounds-check every read:** A malformed or truncated image must raise `PeError` with the offset and file size. Never let `struct.error` / `IndexError` escape, and never return a short list silently.
- **Spec offsets come from the header:** When you touch a PE, `RT_MANIFEST` or `.apiset` structure, cite the field order from `winnt.h` / the PE/COFF spec / `API_SET_SCHEMA_*` in a comment. Do not trust a writer/parser pair that agrees only with itself.
- **Do not bundle Windows:** Anything in `SYSTEM_DLLS` (and especially `CRITICAL_SYSTEM_DLLS`) must never be copied into a bundle. App-local *redistributables* (`VCRUNTIME140.dll`, `libstdc++-6.dll`) are fine.
- **Deterministic output:** Bundles must be byte-identical for identical input (fixed ZIP timestamps, sorted entries), and every written byte must be read back and hashed.
- **Fail loudly, not silently:** If a check cannot be performed (off-Windows, missing host DLL), say so in a warning and document it — do not report a false pass as a verified success.
- **Line endings:** Keep `.py`, `.toml`, `.yml`, `.md` files with LF (`\n`) per `.gitattributes`.
