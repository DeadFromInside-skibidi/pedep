<div align="center">

# 🔍 PEDep

### Pure-Python Windows PE/DLL Dependency Analyzer, ABI Verifier & Portable App Bundler

*Static `ldd` + live Windows API-Set resolver + forwarded export & ordinal ABI checker + isolated `.exe`/`.pyd` bundler*

[![CI](https://github.com/DeadFromInside-skibidi/pedep/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/pedep/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Platform: Windows | Linux | macOS](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux%20%7C%20macOS-0078D6?logo=windows&logoColor=white)](#-quick-start)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Why PEDep?](#-why-pedep) · [Quick Start](#-quick-start) · [Pipeline](#-how-pedep-works) · [CLI Reference](#-cli-reference) · [Python API](#-python-api) · [CI Integration](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 💡 Why PEDep?

You compile a C, C++, Rust, Zig, MinGW, CUDA, or SDL2 `.exe` or Python `.pyd` extension on Windows. It launches cleanly on your workstation (because MSYS2, vcpkg, or compiler toolchains sit on your `PATH`), then immediately crashes on a clean user machine with:

- *"The code execution cannot proceed because `libstdc++-6.dll` / `vcruntime140_1.dll` / `SDL2.dll` was not found."*
- *"The application was unable to start correctly (`0xc000007b`)."* (`x86` vs `x64` vs `ARM64` architecture mismatch)
- *"The procedure entry point `FooBar` could not be located in the dynamic link library."*

| Classic Tooling | PEDep |
|---|---|
| Dependency Walker hangs or chokes on modern `api-ms-win-core-*` API-Set virtual DLLs | Parses `C:\Windows\System32\apisetschema.dll` (`.apiset` v2 / v4 / v6) directly, with built-in Linux/macOS fallback maps |
| Manual `dumpbin` only prints shallow first-hop imports | Walks full transitive closure (normal IAT + delay-load imports + `RT_MANIFEST` SxS deps) |
| Guesswork when bundling DLLs into a portable ZIP | Copies non-OS & redistributable DLLs, never leaks Windows OS DLLs (`kernel32.dll`, `ucrtbase.dll`), and re-verifies with `--no-path` |
| Windows-only GUI tools | Pure Python 3.10+ stdlib (`pip install` on Windows, Linux, or macOS) |

### 🎯 Who Is PEDep For?
- **Indie C/C++/Rust/Zig developers** shipping portable `.zip` Windows releases without heavy MSI installers.
- **Python wheel maintainers** checking `.pyd` C/C++ extensions for missing DLLs before distributing binaries.
- **CI pipelines & build engineers** gating releases with deterministic exit codes (`pedep verify`) and JSON dependency graphs.

---

## 🏗️ How PEDep Works

```mermaid
flowchart LR
    A["app.exe / foo.pyd"] --> B["pedep.pe<br/>Headers, IAT, Delay-Load,<br/>EAT, Forwarders, RT_MANIFEST"]
    B --> C["pedep.apiset<br/>Live apisetschema.dll v2/v4/v6<br/>+ OS/Redist Classifier"]
    C --> D["pedep.resolver<br/>BFS DLL Closure, Arch Check,<br/>Symbol & Ordinal Verification"]
    D -->|pedep verify| E["Exit 0 / Exit 1 Report"]
    D -->|pedep bundle| F["pedep.bundler<br/>Copy App/Redist DLLs + .zip<br/>+ Isolated --no-path Re-Verify"]
```

### ✨ Key Capabilities

| Area | Details |
|---|---|
| 🧠 **Full PE32 / PE32+ Parser** | Reads DOS/COFF/Optional headers, sections, `.NET/CLR` headers, normal Import Address Tables, delay-load imports (RVA & VA formats), Export tables, forwarded chains (`KERNEL32.Sleep → KERNELBASE.Sleep`), and embedded `RT_MANIFEST` XML. |
| 🧩 **Live API-Set Resolution** | Decodes `.apiset` section schemas directly on Windows and resolves virtual `api-ms-win-*` and `ext-ms-*` contracts accurately to host DLLs (`kernelbase.dll`, `ucrtbase.dll`, `advapi32.dll`, …). |
| 🛡️ **Deep ABI Verification** | Catches missing DLLs, `x86` / `x64` / `ARM64` mismatches, missing named exports, and missing `#ordinal` imports across forwarded DLL chains. |
| 📦 **Isolated Portable Bundler** | Packages your binary + non-OS dependencies + redistributables (`vcruntime*`, `msvcp*`, `libstdc++*`, `libgcc_s_*`, `libwinpthread*`) cleanly and re-verifies the output with host `PATH` disabled. |

---

## ⚡ Quick Start

### 1. Install

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/pedep
```

*(Zero external runtime packages — Python 3.10+ stdlib only. If `pedep` isn't on `PATH`, run `python -m pedep`.)*

### 2. Inspect, Verify & Bundle

```powershell
# Inspect PE headers, sections, imports, exports & manifest dependencies
pedep inspect dist\app.exe

# Verify transitive DLLs, architectures & symbol/ordinal exports (exits 1 if broken)
pedep verify dist\app.exe -L build\bin

# Bundle binary + non-OS DLLs into a portable folder & verified ZIP archive
pedep bundle dist\app.exe -o release\MyApp --zip release\MyApp-win64.zip

# Emit dependency graph as JSON for automation
pedep graph dist\app.exe --json

# Resolve an API-Set contract on your Windows host
pedep apiset api-ms-win-crt-runtime-l1-1-0.dll
```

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
| `pedep inspect <binary>` | — | Show PE type (`PE32`/`PE32+`), arch, subsystem, `.NET/CLR` status, sections, imports, exports, and manifest deps |
| `pedep verify <binary>` | `-L <dir>`, `--no-path`, `--no-system` | Check transitive DLL closure, arch compatibility, and symbol/ordinal resolution (exits `1` on error) |
| `pedep bundle <binary>` | `-o <dir>` *(req)*, `-L <dir>`, `--no-redist`, `--no-path`, `--zip <path>` | Copy binary + non-OS DLLs to `<dir>`, optionally create `.zip`, and re-verify in isolated mode (`--no-path`) |
| `pedep graph <binary>` | `-L <dir>`, `--no-path`, `--json` | Print directed DLL dependency edges (normal and `[delay]`) as text or JSON |
| `pedep apiset <dll>` | — | Inspect active API-Set schema source and resolve a contract name to host DLLs |

---

## 🐍 Python API

```python
from pedep.resolver import verify_binary
from pedep.bundler import bundle_binary

report = verify_binary("dist/myapp.exe", search_dirs=["third_party/bin"])
if not report.ok:
    for issue in report.issues:
        print(f"[{issue.severity}] {issue.code}: {issue.message}")

result = bundle_binary(
    "dist/myapp.exe",
    output_dir="release/MyApp",
    search_dirs=["third_party/bin"],
    include_redist=True,
    zip_output="release/MyApp-win64.zip",
)
print("Copied:", result.copied_files)
print("Isolated verification OK:", result.ok)
```

---

## 🤖 GitHub Actions CI Recipe

Gate every Windows build against missing DLLs before uploading release artifacts:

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

Core Windows OS DLLs are tightly coupled to the host Windows kernel and WinSxS builds. Copying them from your dev PC onto a different Windows 10/11 version frequently crashes on launch. PEDep classifies core OS DLLs (`system`) and resolved API-Set targets separately so only your application and compiler redistributable DLLs are bundled.

</details>

<details>
<summary><strong>What if a plugin DLL is loaded via <code>LoadLibrary()</code> at runtime?</strong></summary>

Static PE import tables only list load-time and delay-load imports. Pass `-L path\to\plugins` when inspecting individual plugin `.dll` / `.pyd` files directly (`pedep verify path\to\plugin.dll -L dist`).

</details>

<details>
<summary><strong>Limitations</strong></summary>

- Analyzes **static** import tables, delay-load import tables, and embedded `RT_MANIFEST` `<dependentAssembly>` XML; dynamic `LoadLibrary()` calls computed purely at runtime are outside static PE analysis.
- Does not create or modify Authenticode signatures.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/pedep
cd pedep
pip install -e .
python -m unittest discover -s tests -v
```

Tests construct real synthetic PE32/PE32+ executables & DLLs to verify imports, delay-load tables, ordinals, forwarded exports, architecture mismatches, `.apiset` v6 parsing, and isolated bundling, plus verify host Windows binaries when run on Windows.

## 📄 License

[MIT](LICENSE)
