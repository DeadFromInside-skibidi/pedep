<div align="center">

# 🔍 PEDep

### Pure-Python Windows PE/DLL Dependency Analyzer, ABI Verifier & Portable App Bundler

*Static `ldd` + live Windows API-Set resolver + forwarded export & ordinal ABI checker + isolated `.exe`/`.pyd` bundler*

[![CI](https://github.com/DeadFromInside-skibidi/pedep/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/pedep/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Windows Internals](https://img.shields.io/badge/Domain-Windows%20PE%20%2F%20DLL-0078D6?logo=windows&logoColor=white)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why PEDep?](#-why-pedep) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [CLI & API](#-cli-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

Think of an `.exe` or `.pyd` file like a chef's recipe that relies on shared kitchen tools stored in outside drawers (**`.dll` files**). On your own computer, half of those drawers (`MinGW`, `vcpkg`, compiler folders) are sitting right next to your stove — so your app runs smoothly. The moment you zip your `.exe` and send it to a friend or clean Windows PC, it crashes because those hidden DLL drawers aren't on *their* machine, or they picked up a 32-bit tool for a 64-bit kitchen (`0xc000007b`).

**PEDep** reads your binary's exact internal shopping list (without even executing it), checks every hidden DLL chain recursively, separates core Windows system files from app/compiler DLLs, verifies every imported function name or `#ordinal` actually exists, and packs a clean self-contained folder or `.zip` tested in isolation.

> [!TIP]
> Because **PEDep** parses PE32/PE32+ binary bytes purely in Python stdlib, you can inspect Windows `.exe`/`.dll`/`.pyd` dependency graphs even from **Linux or macOS** CI runners.

---

## 💡 Why PEDep?

| Classic Tooling | PEDep |
|---|---|
| Dependency Walker hangs or chokes on modern `api-ms-win-core-*` API-Set virtual DLLs | Parses `C:\Windows\System32\apisetschema.dll` (`.apiset` v2 / v4 / v6) directly, with built-in Linux/macOS fallback maps |
| Manual `dumpbin /dependents` only shows shallow one-hop DLL names | Walks full transitive closure (normal IAT + delay-load imports + `RT_MANIFEST` SxS deps) |
| Silent `vcruntime` / `libstdc++` / ABI errors discovered only by end users | Verifies `x86` / `x64` / `ARM64` matching, named imports, `#ordinal` exports, and forwarded export targets (`KERNEL32.Sleep → KERNELBASE.Sleep`) |
| Guesswork when creating a portable `.zip` | Excludes Windows OS DLLs (`kernel32.dll`, `ucrtbase.dll`), bundles app + redist DLLs, and re-verifies with `--no-path` |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    IN["target.exe / ext.pyd"] --> PE["pedep.pe<br/>DOS/PE32+ Headers, IAT,<br/>Delay-Load, EAT, Manifest"]
    PE --> API["pedep.apiset<br/>Live apisetschema.dll v2/v4/v6<br/>&amp; OS/Redist Classifier"]
    API --> RES["pedep.resolver<br/>BFS DLL Closure, Arch Match,<br/>Symbol &amp; Forwarded Ordinal Check"]
    RES -->|pedep verify| RPT["Diagnostics &amp; Exit Code 0/1"]
    RES -->|pedep graph| JSON["Edge List / JSON Graph"]
    RES -->|pedep bundle| BUN["pedep.bundler<br/>Copy App/Redist DLLs + .zip<br/>&amp; Isolated --no-path Re-Verify"]
```

| Module | Responsibility |
|---|---|
| `pedep/pe.py` | Pure-Python PE32 / PE32+ parser: sections, normal & delay-load imports, exports, forwarded strings, CLR/.NET header, `RT_MANIFEST` XML |
| `pedep/apiset.py` | `.apiset` section parser (`v2`/`v4`/`v6`) for Windows `apisetschema.dll`, cross-OS fallback table, `SYSTEM_DLLS` & `REDIST_PREFIXES` rules |
| `pedep/resolver.py` | Breadth-first transitive DLL resolver enforcing Windows search order, machine-type matching, and symbol/ordinal export checks |
| `pedep/bundler.py` | Copies non-OS & redistributable DLLs alongside binary, builds optional `.zip`, and re-verifies in isolated `--no-path` mode |
| `pedep/__main__.py` | CLI entrypoint (`inspect`, `verify`, `bundle`, `graph`, `apiset`) |

---

## ⚙️ Core Logic Explained

1. **RVA-to-File-Offset Section Mapping (`pedep.pe`)**: PE headers store pointers in Relative Virtual Addresses (RVAs). PEDep maps every RVA across COFF section headers (handling VirtualSize vs RawSize alignment) to extract the Import Directory, Delay-Load Import Directory (both RVA and legacy VA encodings), Export Address Table (EAT), and embedded Resource Directory (`RT_MANIFEST` type `24`).
2. **Live Windows API-Set Contract Resolution (`pedep.apiset`)**: Virtual names like `api-ms-win-crt-runtime-l1-1-0.dll` don't exist on disk. `parse_apiset_section()` decodes `.apiset` schema version 6, 4, or 2 headers directly from `C:\Windows\System32\apisetschema.dll` (UTF-16LE entries) to map contracts to real host DLLs (`ucrtbase.dll`, `kernelbase.dll`).
3. **Forwarded Export & ABI Graph Closure (`pedep.resolver`)**: Performs a deterministic BFS across all imported and delay-loaded DLLs following Windows search precedence (`app_dir` → `-L` dirs → `PATH` → `SysWOW64`/`System32`). When an export entry points inside the EAT range itself, it parses the `TARGET_DLL.Symbol` / `TARGET_DLL.#Ordinal` forwarder chain recursively to confirm the destination symbol truly exists.
4. **Isolated Re-Verification (`pedep.bundler`)**: Collects only `app` and (optionally) `redist` DLLs — never OS core DLLs — writes the bundle directory and optional `.zip`, then runs `verify_binary(..., use_path=False)` to prove zero reliance on host `PATH`.

> [!IMPORTANT]
> Dynamic `LoadLibrary("plugin.dll")` strings computed at runtime do not appear in static PE import tables; pass extra plugin folders via `-L` or verify plugin DLLs directly.

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/pedep

# 1. Inspect headers, imports, exports & embedded manifest
pedep inspect dist\myapp.exe

# 2. Verify transitive DLLs, architectures & symbol exports (exits 1 if broken)
pedep verify dist\myapp.exe -L third_party\bin

# 3. Create an isolated portable folder + .zip release
pedep bundle dist\myapp.exe -o release\MyApp --zip release\MyApp-win64.zip

# 4. Export dependency edges as JSON or inspect an API-Set contract
pedep graph dist\myapp.exe --json
pedep apiset api-ms-win-crt-runtime-l1-1-0.dll
```

*(If `pedep` is not on Windows `PATH`, run `python -m pedep ...` instead.)*

<details>
<summary>📋 Sample Output (<code>pedep verify</code> &amp; <code>pedep bundle</code>)</summary>

```text
Target: C:\Python312\python.exe (x64)
API-Set schema: C:\WINDOWS\System32\apisetschema.dll
  [api_set      ] api-ms-win-core-path-l1-1-0.dll    -> c:\windows\system32\kernelbase.dll
  [api_set      ] api-ms-win-crt-runtime-l1-1-0.dll  -> c:\windows\system32\ucrtbase.dll
  [app          ] python312.dll                      -> C:\Python312\python312.dll
  [redist       ] VCRUNTIME140.dll                   -> C:\Python312\VCRUNTIME140.dll
  [system       ] KERNEL32.dll                       -> c:\windows\system32\KERNEL32.dll

✓ All DLL dependencies, architectures, and exported symbols verified
✓ Bundled 3 file(s) -> release\MyApp
  + python.exe
  + python312.dll
  + VCRUNTIME140.dll
  Archive: release\MyApp-win64.zip
✓ Isolated bundle verification passed (no host PATH needed)
```

</details>

---

## 📖 CLI Reference

| Command | Options | Purpose |
|---|---|---|
| `pedep inspect <binary>` | — | Show PE type (`PE32`/`PE32+`), arch, subsystem, `.NET/CLR` flag, sections, imports, exports, and manifest deps |
| `pedep verify <binary>` | `-L <dir>`, `--no-path`, `--no-system` | Check transitive DLL closure, arch compatibility, and symbol/ordinal exports (exits `1` on error) |
| `pedep bundle <binary>` | `-o <dir>` *(req)*, `-L <dir>`, `--no-redist`, `--no-path`, `--zip <path>` | Copy binary + non-OS DLLs to `<dir>`, optionally pack `.zip`, and re-verify in isolated `--no-path` mode |
| `pedep graph <binary>` | `-L <dir>`, `--no-path`, `--json` | Emit dependency edges (`src -> dst [kind]`) as text or JSON |
| `pedep apiset <dll>` | — | Show active API-Set schema source and resolve a virtual contract DLL |

### Python API

```python
from pedep.resolver import verify_binary
from pedep.bundler import bundle_binary

report = verify_binary("dist/myapp.exe", search_dirs=["third_party/bin"])
if not report.ok:
    for issue in report.issues:
        print(f"[{issue.severity}] {issue.code}: {issue.message}")

res = bundle_binary("dist/myapp.exe", output_dir="release/MyApp", zip_output="release/MyApp-win64.zip")
print("Bundled:", res.copied_files, "Isolated OK:", res.ok)
```

---

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Verify & bundle Windows portable release
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/pedep
    pedep verify build/Release/myapp.exe -L third_party/bin
    pedep bundle build/Release/myapp.exe -o dist/myapp -L third_party/bin --zip dist/myapp-win64.zip
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Why shouldn't I copy <code>kernel32.dll</code>, <code>ntdll.dll</code>, or <code>ucrtbase.dll</code> into my release folder?</strong></summary>

Core Windows OS DLLs match the target machine's kernel/build version. Bundling host OS DLLs often crashes on different Windows 10/11 patch levels. PEDep separates `system` and resolved `api_set` DLLs from `app` and `redist` DLLs automatically.

</details>

<details>
<summary><strong>Limitations</strong></summary>

- Analyzes static import tables, delay-load tables, and `RT_MANIFEST` XML only.
- Does not create or alter Windows Authenticode signatures.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/pedep
cd pedep
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
