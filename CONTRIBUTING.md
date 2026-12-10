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
| `pedep/bundler.py` | Isolated portable bundle directory & `.zip` builder with post-bundle `--no-path` verification |
| `pedep/__main__.py` | `pedep` CLI (`inspect`, `verify`, `bundle`, `graph`, `apiset`) |

---

## Guidelines

- **Zero runtime dependencies:** Keep `pedep` purely on Python 3.10+ standard library modules.
- **Add tests:** Any bug fix in PE/API-Set parsing or ABI resolution should include a synthetic PE test case in `tests/test_pedep.py`.
- **Line endings:** Keep `.py`, `.toml`, `.yml`, `.md` files with LF (`\n`) per `.gitattributes`.
